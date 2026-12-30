//go:build linux

package virtio

import (
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// confinedRoot on Linux is a root directory fd resolved with openat2. The
// kernel enforces RESOLVE_BENEATH (no absolute symlinks, no ".." escape) and
// RESOLVE_NO_MAGICLINKS (no /proc/self/fd/N style traversal) atomically on
// every lookup, so a racing symlink swap cannot escape the share.
type confinedRoot struct {
	path string
	fd   int
}

func openConfinedRoot(path string) (*confinedRoot, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &confinedRoot{path: path, fd: fd}, nil
}

func (r *confinedRoot) close() error {
	if r == nil || r.fd < 0 {
		return nil
	}
	fd := r.fd
	r.fd = -1
	return unix.Close(fd)
}

func (r *confinedRoot) dupRootFD() (int, error) {
	if r.fd < 0 {
		return -1, unix.EBADF
	}
	return unix.Openat(r.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

func (r *confinedRoot) openRel(rel string, flags int, perm uint32) (int, error) {
	if r.fd < 0 {
		return -1, unix.EBADF
	}
	if rel == "" || rel == "." {
		return r.dupRootFD()
	}
	if strings.HasPrefix(rel, "/") {
		return -1, unix.EXDEV
	}
	how := &unix.OpenHow{
		Flags:   uint64(flags) | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS,
	}
	if flags&(unix.O_CREAT|unix.O_TMPFILE) != 0 {
		how.Mode = uint64(perm)
	}
	fd, err := unix.Openat2(r.fd, rel, how)
	if err != nil {
		return -1, err
	}
	return fd, nil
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

// mapOpenFlags allowlists the raw open(2) flag bits a 9p/localfs client may
// pass through Tlopen/Tlcreate. Access mode, append/truncate and sync-ish
// flags are meaningful; creation/exclusive/tmpfile/direct/O_NOATIME type
// bits are stripped because Create is a separate 9p operation and the rest
// have no legitimate use on the share.
func mapOpenFlags(raw uint32) int {
	allowed := int(raw) & unix.O_ACCMODE
	allowed |= int(raw) & (unix.O_APPEND | unix.O_TRUNC | unix.O_NONBLOCK | unix.O_SYNC | unix.O_DSYNC)
	return allowed
}

func mkfifoAt(dirfd int, name string, mode uint32) error {
	return unix.Mknodat(dirfd, name, unix.S_IFIFO|(mode&07777), 0)
}
