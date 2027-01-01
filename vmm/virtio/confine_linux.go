//go:build linux

package virtio

import (
	"encoding/binary"
	"strings"
	"syscall"
	"time"
	"unsafe"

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

// statfsInfo is a platform-neutral snapshot of a filesystem's statfs
// numbers, used by the share backends to report honest STATFS values
// (finding 14). All counts are in BSize blocks/files.
type statfsInfo struct {
	Blocks uint64
	BFree  uint64
	BAvail uint64
	Files  uint64
	FFree  uint64
	BSize  uint32
}

// statfs returns the filesystem numbers for the share's backing filesystem,
// taken through the root dirfd so the call is pinned to the opened share.
func (r *confinedRoot) statfs() (statfsInfo, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(r.fd, &st); err != nil {
		return statfsInfo{}, err
	}
	return statfsInfo{
		Blocks: uint64(st.Blocks),
		BFree:  uint64(st.Bfree),
		BAvail: uint64(st.Bavail),
		Files:  uint64(st.Files),
		FFree:  uint64(st.Ffree),
		BSize:  uint32(st.Bsize),
	}, nil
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

// rawDirEnt is one directory entry as delivered by the platform directory
// stream. FuseType is a FUSE dirent type value (direntType-compatible) or 0
// when the platform did not provide one and the caller must stat.
type rawDirEnt struct {
	Name     string
	FuseType uint32
}

// rewindDir resets an open directory stream to its start position.
func rewindDir(fd int) error {
	_, err := unix.Seek(fd, 0, unix.SEEK_SET)
	return err
}

// getdents64 reads one batch of raw directory entries from fd at its current
// stream position. x/sys/unix stopped exposing Getdents64, so it is issued as
// a raw syscall; SYS_GETDENTS64 is 217 on every 64-bit Linux ABI that the
// VMM supports (same number on amd64 and arm64).
func getdents64(fd int, buf []byte) (int, error) {
	n, _, errno := unix.Syscall(unix.SYS_GETDENTS64, uintptr(fd), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return int(n), errno
	}
	return int(n), nil
}

// readDirPage returns up to maxEntries directory entries of the open
// directory fd starting at absolute position startIndex (0-based over the
// directory's entry sequence). The fd's stream position is advanced by
// exactly the entries returned; the caller buffers any it does not consume.
//
// Linux implementation: getdents64 on the fd itself. When continueFrom is
// true, startIndex is expected to match the fd's current position (the
// previous READDIR stopped exactly there) and the stream is consumed without
// rewinding; otherwise the stream is rewound and startIndex entries are
// skipped. "." and ".." are not returned (the FUSE layer synthesises them).
func readDirPage(fd int, startIndex int, continueFrom bool, maxEntries int) ([]rawDirEnt, error) {
	if !continueFrom {
		if err := rewindDir(fd); err != nil {
			return nil, err
		}
	}
	skip := startIndex
	if continueFrom {
		skip = 0
	}
	buf := make([]byte, 32*1024)
	var out []rawDirEnt
	for len(out) < maxEntries {
		n, err := getdents64(fd, buf)
		if n == 0 {
			break
		}
		if err != nil {
			return out, err
		}
		for off := 0; off < n; {
			recLen := int(binary.LittleEndian.Uint16(buf[off+16:]))
			if recLen <= 0 || off+recLen > n {
				return out, syscall.EIO
			}
			nameLen := int(binary.LittleEndian.Uint16(buf[off+18:]))
			name := string(buf[off+19 : off+19+nameLen])
			dt := buf[off+19+nameLen]
			off += recLen
			if name == "." || name == ".." {
				continue
			}
			if skip > 0 {
				skip--
				continue
			}
			out = append(out, rawDirEnt{Name: name, FuseType: dtToFuseType(dt)})
		}
	}
	return out, nil
}

// dtToFuseType maps getdents64 d_type values to FUSE dirent types.
func dtToFuseType(dt byte) uint32 {
	switch dt {
	case unix.DT_DIR:
		return 4
	case unix.DT_LNK:
		return 10
	case unix.DT_FIFO:
		return 1
	case unix.DT_SOCK:
		return 12
	case unix.DT_CHR:
		return 2
	case unix.DT_BLK:
		return 6
	case unix.DT_REG:
		return 8
	default:
		return 0 // DT_UNKNOWN: caller must stat
	}
}
