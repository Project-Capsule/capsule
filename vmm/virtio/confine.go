package virtio

import (
	"os"
	"path"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// confinedRoot is the shared path-confinement primitive used by both the
// virtio-fs (FUSE) server and the virtio-9p backend. Every guest-supplied
// relative path is resolved beneath an already-open root directory descriptor
// instead of joining strings onto a host path and handing that to os.* calls.
//
// Why this exists: the guest speaks raw FUSE / 9P and is untrusted. Lexical
// checks (no "/", no "..", no NUL) stop "../../escape" but do nothing about a
// symlink with an absolute target or "/proc/self/fd/N" magic links: the host
// kernel would resolve those when a path-based syscall ran, letting the guest
// read, create, truncate, or delete arbitrary host files as root. Resolution
// against a root dirfd with openat2(RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS)
// makes absolute and escaping symlinks fail with EXDEV/ELOOP instead of
// touching the host target, while still allowing legitimate rootfs-internal
// relative symlinks. An honest guest kernel resolves symlinks itself and only
// asks the server to walk within the share.
//
// Link-level operations resolve the *parent* with the same confinement and
// then use the bare final component with *at syscalls; metadata updates run
// on an opened fd, never on a path string. Readdir reads from the stored
// directory fd opened at OPENDIR/Tlopen time, so swapping the directory name
// after open cannot redirect it outside the original inode.

// confinedStat is a platform-neutral snapshot of a stat result.
type confinedStat struct {
	Mode    os.FileMode
	RawMode uint32
	Size    int64
	UID     uint32
	GID     uint32
	Nlink   uint64
	Rdev    uint64
	Blocks  uint64
	Blksize uint64
	ATime   time.Time
	MTime   time.Time
	CTime   time.Time
	Dev     uint64
	Ino     uint64
}

func (s confinedStat) isDir() bool     { return s.Mode.IsDir() }
func (s confinedStat) isSymlink() bool { return s.Mode&os.ModeSymlink != 0 }

// unixModeToOS converts a raw POSIX mode word to os.FileMode. The file-type
// constants are identical across Linux and Darwin, so this stays shared.
func unixModeToOS(m uint32) os.FileMode {
	mode := os.FileMode(m & 07777)
	switch m & 0170000 {
	case 0040000:
		mode |= os.ModeDir
	case 0120000:
		mode |= os.ModeSymlink
	case 0010000:
		mode |= os.ModeNamedPipe
	case 0140000:
		mode |= os.ModeSocket
	case 0020000:
		mode |= os.ModeCharDevice
	case 0060000:
		mode |= os.ModeDevice
	}
	return mode
}

func statFromFD(fd int) (confinedStat, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return confinedStat{}, err
	}
	return statFromUnix(&st), nil
}

// statAt lstats `name` under an already-pinned parent dirfd without ever
// following a final symlink: every caller reports a directory entry's or a
// path's own stat (symlink included), never the target of a guest-planted
// link.
func statAt(dirfd int, name string) (confinedStat, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return confinedStat{}, err
	}
	return statFromUnix(&st), nil
}

// openDir opens the directory at rel (relative to the share root) as a real
// directory fd suitable for *at operations and readdir.
func (r *confinedRoot) openDir(rel string) (int, error) {
	if rel == "" {
		return r.dupRootFD()
	}
	return r.openRel(rel, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// openParent resolves the parent directory of rel with confinement and
// returns the parent dirfd plus the validated final component name. Callers
// must close the fd. The final component is never resolved here.
func (r *confinedRoot) openParent(rel string) (int, string, error) {
	if rel == "" {
		return -1, "", syscall.EINVAL
	}
	parent := parentRel(rel)
	name := path.Base(rel)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return -1, "", syscall.EINVAL
	}
	fd, err := r.openDir(parent)
	if err != nil {
		return -1, "", err
	}
	return fd, name, nil
}

// lstatRel returns metadata for rel. This is the only stat surface the share
// exposes and it is lstat-only: a getattr must never follow a final symlink,
// so a guest-planted link to a host file outside the share leaks the link's
// own metadata (target-string length, symlink mode) and never the target's
// existence, size, uid/gid or timestamps. This matches the FUSE backend, and
// 9P2000.L semantics: a fid identifies the object it walked to, and an honest
// guest kernel follows links itself via Treadlink.
func (r *confinedRoot) lstatRel(rel string) (confinedStat, error) {
	if rel == "" {
		fd, err := r.dupRootFD()
		if err != nil {
			return confinedStat{}, err
		}
		defer unix.Close(fd)
		return statFromFD(fd)
	}
	parentFD, name, err := r.openParent(rel)
	if err != nil {
		return confinedStat{}, err
	}
	defer unix.Close(parentFD)
	return statAt(parentFD, name)
}

// openRelNoFollow resolves rel's parent with confinement and opens the bare
// final component with O_NOFOLLOW. The parent dirfd pins the directory so a
// racing rename of the parent path cannot redirect the open.
func (r *confinedRoot) openRelNoFollow(rel string, flags int, perm uint32) (int, error) {
	parentFD, name, err := r.openParent(rel)
	if err != nil {
		return -1, err
	}
	defer unix.Close(parentFD)
	return unix.Openat(parentFD, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm)
}

// readlinkRel reads the symlink at rel. Only the parent is resolved through
// the confinement layer; readlinkat reads the link itself and never follows
// it.
func (r *confinedRoot) readlinkRel(rel string) (string, error) {
	parentFD, name, err := r.openParent(rel)
	if err != nil {
		return "", err
	}
	defer unix.Close(parentFD)
	for size := 256; ; size *= 2 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(parentFD, name, buf)
		if err == syscall.ERANGE || (err == nil && n == len(buf)) {
			if size >= 1<<20 {
				return "", syscall.ENAMETOOLONG
			}
			continue
		}
		if err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	}
}

// readDirNames lists the entries of an already-open directory fd. The caller
// owns any subsequent fstatat against the same fd; the fd is pinned to the
// directory inode, so renaming or replacing the path afterwards does not
// change what is read.
func readDirNames(fd int) ([]string, error) {
	// Duplicate so the file offset of the original dir fd is not disturbed if
	// callers need it; a fresh seek below still gives a consistent view.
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
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(des))
	for _, de := range des {
		names = append(names, de.Name())
	}
	return names, nil
}
