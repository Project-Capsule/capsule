//go:build !linux

package virtio

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// confinedRoot on non-Linux hosts (used for the darwin host-side unit tests;
// the real VMM only runs on linux/amd64) wraps os.Root. os.Root performs
// component-by-component openat with O_NOFOLLOW and rejects absolute or
// escaping symlinks, giving the same share-confinement property without
// openat2. The production Linux path uses the kernel-enforced openat2 worker
// in confine_linux.go.
type confinedRoot struct {
	path string
	root *os.Root
}

func openConfinedRoot(path string) (*confinedRoot, error) {
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, normalizeConfineErr(err)
	}
	return &confinedRoot{path: path, root: r}, nil
}

func (r *confinedRoot) close() error {
	if r == nil || r.root == nil {
		return nil
	}
	root := r.root
	r.root = nil
	return root.Close()
}

func (r *confinedRoot) dupRootFD() (int, error) {
	if r.root == nil {
		return -1, syscall.EBADF
	}
	f, err := r.root.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return -1, normalizeConfineErr(err)
	}
	fd, derr := unix.Dup(int(f.Fd()))
	_ = f.Close()
	if derr != nil {
		return -1, derr
	}
	_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
	return fd, nil
}

func (r *confinedRoot) openRel(rel string, flags int, perm uint32) (int, error) {
	if r.root == nil {
		return -1, syscall.EBADF
	}
	if rel == "" || rel == "." {
		return r.dupRootFD()
	}
	f, err := r.root.OpenFile(rel, flags, os.FileMode(perm&0777))
	if err != nil {
		return -1, normalizeConfineErr(err)
	}
	fd, derr := unix.Dup(int(f.Fd()))
	_ = f.Close()
	if derr != nil {
		return -1, derr
	}
	_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
	return fd, nil
}

// normalizeConfineErr maps os.Root's non-errno escape/symlink errors onto
// syscall errors so callers can uniformly map them to EXDEV/ELOOP. The
// VMM-facing path is Linux where openat2 returns real errnos; this keeps the
// darwin unit-test backend behaving equivalently.
func normalizeConfineErr(err error) error {
	if err == nil {
		return nil
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return syscall.ENOENT
	case errors.Is(err, os.ErrExist):
		return syscall.EEXIST
	case errors.Is(err, os.ErrPermission):
		return syscall.EACCES
	case errors.Is(err, os.ErrInvalid):
		return syscall.EINVAL
	}
	// A *os.PathError with a non-errno payload from os.Root is a path that
	// leaves the root (absolute/escaping symlink) or a symlink-loop style
	// rejection. Report the POSIX analogue callers expect.
	var pe *os.PathError
	if errors.As(err, &pe) {
		if errors.Is(pe.Err, os.ErrNotExist) {
			return syscall.ENOENT
		}
		return syscall.EXDEV
	}
	return syscall.EXDEV
}

func statFromUnix(st *unix.Stat_t) confinedStat {
	return confinedStat{
		Mode:    unixModeToOS(uint32(st.Mode)),
		RawMode: uint32(st.Mode),
		Size:    st.Size,
		UID:     st.Uid,
		GID:     st.Gid,
		Nlink:   uint64(st.Nlink),
		Rdev:    uint64(st.Rdev),
		Blocks:  uint64(st.Blocks),
		Blksize: uint64(st.Blksize),
		ATime:   time.Unix(st.Atim.Sec, st.Atim.Nsec),
		MTime:   time.Unix(st.Mtim.Sec, st.Mtim.Nsec),
		CTime:   time.Unix(st.Ctim.Sec, st.Ctim.Nsec),
		Dev:     uint64(st.Dev),
		Ino:     st.Ino,
	}
}

func timevalFromTime(t time.Time) unix.Timeval {
	return unix.NsecToTimeval(t.UnixNano())
}

func mapOpenFlags(raw uint32) int {
	return int(raw) & 3
}

// mkfifoAt has no *at-based mknod on darwin; production runs on Linux. FUSE
// mknod of FIFOs is rejected on the test platform rather than falling back to
// a path-based race-prone syscall.
func mkfifoAt(dirfd int, name string, mode uint32) error {
	return syscall.ENOSYS
}

// rawDirEnt is one directory entry as delivered by the platform directory
// stream. FuseType is a FUSE dirent type value (direntType-compatible) or 0
// when the platform did not provide one and the caller must stat.
type rawDirEnt struct {
	Name     string
	FuseType uint32
}

// rewindDir resets an open directory stream to its start position.
func rewindDir(fd int) error {
	f := os.NewFile(uintptr(fd), "dir")
	if f == nil {
		return syscall.EBADF
	}
	_, err := f.Seek(0, 0)
	return err
}

// readDirPage returns up to maxEntries directory entries of the open
// directory fd starting at absolute position startIndex (0-based over the
// directory's entry sequence).
//
// Non-Linux (host test) implementation: dup the fd, read the whole directory
// in one pass and slice out the requested window. This is O(n) per call and
// is only used for unit tests on darwin; the Linux VMM path streams with
// getdents64 (confine_linux.go) so pagination is O(page). "." and ".." are
// not returned (the FUSE layer synthesises them).
func readDirPage(fd int, startIndex int, continueFrom bool, maxEntries int) ([]rawDirEnt, error) {
	dupFD, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(dupFD)
	f := os.NewFile(uintptr(dupFD), "dir")
	if f == nil {
		_ = unix.Close(dupFD)
		return nil, syscall.EBADF
	}
	defer f.Close()
	if _, err := f.Seek(0, 0); err != nil {
		return nil, err
	}
	des, err := f.ReadDir(-1)
	if err != nil && len(des) == 0 {
		return nil, err
	}
	var out []rawDirEnt
	pos := 0
	for _, de := range des {
		if de.Name() == "." || de.Name() == ".." {
			continue
		}
		if pos >= startIndex && pos-startIndex < maxEntries {
			out = append(out, rawDirEnt{Name: de.Name(), FuseType: direntType(de.Type())})
		}
		pos++
	}
	return out, nil
}

// statfsInfo and confinedRoot.statfs are the darwin (host-test) mirror of
// the Linux implementation in confine_linux.go: same shape, different
// syscall struct. Only used by unit tests on this platform.
type statfsInfo struct {
	Blocks uint64
	BFree  uint64
	BAvail uint64
	Files  uint64
	FFree  uint64
	BSize  uint32
}

func (r *confinedRoot) statfs() (statfsInfo, error) {
	if r.root == nil {
		return statfsInfo{}, syscall.EBADF
	}
	f, err := r.root.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return statfsInfo{}, normalizeConfineErr(err)
	}
	defer f.Close()
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &st); err != nil {
		return statfsInfo{}, err
	}
	return statfsInfo{
		Blocks: uint64(st.Blocks),
		BFree:  uint64(st.Bfree),
		BAvail: uint64(st.Bavail),
		Files:  uint64(st.Files),
		FFree:  uint64(st.Ffree),
		BSize:  st.Bsize,
	}, nil
}
