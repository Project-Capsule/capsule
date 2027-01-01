package virtio

import (
	"errors"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	p9linux "github.com/hugelgupf/p9/linux"
	"github.com/hugelgupf/p9/p9"
	"golang.org/x/sys/unix"
)

// This file is Capsule's confined 9p2000.L backend for the p9 server. It
// replaces fsimpl/localfs because localfs stores a plain host path string per
// fid and resolves it with path-based syscalls: a symlink fid (Twalk to a
// symlink created with Tsymlink or present in an OCI image) makes Tsetattr
// call os.Truncate on whatever the link points at, and Txattrcreate ends in
// setxattr on the same host target. localfs also calls umask(0) process-wide
// on every Tattach.
//
// Confinement model:
//   - The share root is opened once per Attach as a root dirfd (confinedRoot).
//   - Every fid keeps a lexically-validated path relative to that root. Every
//     operation resolves its parent through the confined root (openat2 with
//     RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS on Linux; os.Root's component-wise
//     openat walker in host tests) and then uses *at syscalls with the bare
//     final name, so absolute/escaping symlinks and magic links fail instead
//     of reaching the host target.
//   - Setattr rejects symlink fids and performs truncate/times on an fd opened
//     with O_NOFOLLOW (never a path). xattr operations are rejected outright
//     (EOPNOTSUPP): the share does not need guest-controlled host xattrs, and
//     refusing them also avoids p9's txattrwalk fid-aliasing path.
//   - Open/Create return real host fds; ReadAt/WriteAt/Readdir/FSync operate
//     on those fds, not re-resolved paths.
//
// Residual TOCTOU: p9's File interface exposes string paths in Walk/Rename/
// UnlinkAt and calls us back with a parent File plus bare name. We resolve
// the parent safely and pin it with a dirfd for each *at operation, so a
// rename between resolution and syscall can only act on an entry inside the
// pinned parent directory — never escape the share. A final-component swap
// between lstat and the *at call is acted on without following symlinks
// (unlinkat/renameat/linkat/O_NOFOLLOW). Full fd-per-node identity (as the
// virtio-fs O_PATH plan does long-term) would need an interface beyond p9's
// File, so metadata refreshes remain path-based but confined.

// Per-connection 9p resource caps enforced by Capsule's backend (the p9
// dependency's fid map and the fds held by opened files are otherwise
// unbounded for the connection's lifetime). A rootfs VM needs far fewer than
// these limits in normal operation; hitting them is a clean ENFILE/EMFILE
// error rather than capsuled's RLIMIT_NOFILE exhaustion.
const (
	ninePMaxFids      = 4096
	ninePMaxOpenFiles = 1024
)

// quotaError maps a share-quota rejection to the right 9p errno: ENOSPC for
// the byte cap, ENFILE for the inode cap (finding 14).
func quotaError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errShareNoSpace):
		return p9linux.ENOSPC
	case errors.Is(err, errShareNoInodes):
		return p9linux.ENFILE
	default:
		return p9Err(err)
	}
}

// p9Limits is shared by every confinedP9File belonging to one 9p connection
// (one confinedP9Attacher/server). Each live confinedP9File corresponds to a
// fid or to a temporary walk result that the server will close; each
// l.opened file is one host fd.
type p9Limits struct {
	mu           sync.Mutex
	liveFids     int
	openFiles    int
	maxFids      int
	maxOpenFiles int
}

func newP9Limits(maxFids, maxOpenFiles int) *p9Limits {
	return &p9Limits{maxFids: maxFids, maxOpenFiles: maxOpenFiles}
}

func (l *p9Limits) acquireFid() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.liveFids >= l.maxFids {
		return false
	}
	l.liveFids++
	return true
}

func (l *p9Limits) releaseFid() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.liveFids > 0 {
		l.liveFids--
	}
	l.mu.Unlock()
}

func (l *p9Limits) acquireOpen() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.openFiles >= l.maxOpenFiles {
		return false
	}
	l.openFiles++
	return true
}

func (l *p9Limits) releaseOpen() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.openFiles > 0 {
		l.openFiles--
	}
	l.mu.Unlock()
}

type confinedP9Attacher struct {
	dir    string
	limits *p9Limits
	// quota enforces the share's byte/inode caps (finding 14); lazily
	// defaulted in setLimits like the fid caps.
	quota *shareQuota
}

func (a *confinedP9Attacher) setLimits() *p9Limits {
	if a.limits == nil {
		a.limits = newP9Limits(ninePMaxFids, ninePMaxOpenFiles)
	}
	if a.quota == nil {
		a.quota = newShareQuota(0, 0)
	}
	return a.limits
}

func (a *confinedP9Attacher) Attach() (p9.File, error) {
	limits := a.setLimits()
	root, err := openConfinedRoot(a.dir)
	if err != nil {
		return nil, p9Err(err)
	}
	if !limits.acquireFid() {
		_ = root.close()
		return nil, p9linux.ENFILE
	}
	return &confinedP9File{root: root, rel: "", ownRoot: true, limits: limits, quota: a.quota}, nil
}

type confinedP9File struct {
	p9.DefaultWalkGetAttr
	root    *confinedRoot
	rel     string
	ownRoot bool
	opened  *os.File
	limits  *p9Limits
	quota   *shareQuota
	closed  bool
}

var _ p9.File = (*confinedP9File)(nil)

// p9Err normalises host errors to 9P2000.L Linux errno values. Errors above
// 34 differ between Darwin (where host tests run) and Linux, so map the ones
// the backend can produce explicitly.
func p9Err(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, syscall.EXDEV):
		return p9linux.EXDEV
	case errors.Is(err, syscall.ELOOP):
		return p9linux.ELOOP
	case errors.Is(err, syscall.ENAMETOOLONG):
		return p9linux.ENAMETOOLONG
	case errors.Is(err, syscall.ENOTEMPTY):
		return p9linux.ENOTEMPTY
	case errors.Is(err, syscall.EOPNOTSUPP), errors.Is(err, syscall.ENOTSUP):
		return p9linux.EOPNOTSUPP
	case errors.Is(err, syscall.ENOSYS):
		return p9linux.ENOSYS
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if errno <= 34 {
			return p9linux.Errno(errno)
		}
		return p9linux.EIO
	}
	return p9linux.EIO
}

func p9SafeName(name string) error {
	if name == "" || name == "." || name == ".." {
		return p9linux.EINVAL
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '/' || name[i] == 0 {
			return p9linux.EINVAL
		}
	}
	return nil
}

func p9QID(st confinedStat) p9.QID {
	mode := p9.ModeFromOS(st.Mode)
	return p9.QID{
		Type: mode.QIDType(),
		Path: st.Ino ^ (st.Dev * 0x9e3779b97f4a7c15),
	}
}

func p9Attr(st confinedStat) p9.Attr {
	return p9.Attr{
		Mode:             p9.ModeFromOS(st.Mode),
		UID:              p9.UID(st.UID),
		GID:              p9.GID(st.GID),
		NLink:            p9.NLink(st.Nlink),
		RDev:             p9.Dev(st.Rdev),
		Size:             uint64(st.Size),
		BlockSize:        st.Blksize,
		Blocks:           st.Blocks,
		ATimeSeconds:     uint64(st.ATime.Unix()),
		ATimeNanoSeconds: uint64(st.ATime.Nanosecond()),
		MTimeSeconds:     uint64(st.MTime.Unix()),
		MTimeNanoSeconds: uint64(st.MTime.Nanosecond()),
		CTimeSeconds:     uint64(st.CTime.Unix()),
		CTimeNanoSeconds: uint64(st.CTime.Nanosecond()),
	}
}

func (l *confinedP9File) Walk(names []string) ([]p9.QID, p9.File, error) {
	if len(names) == 0 {
		if !l.limits.acquireFid() {
			return nil, nil, p9linux.ENFILE
		}
		return nil, &confinedP9File{root: l.root, rel: l.rel, limits: l.limits, quota: l.quota}, nil
	}
	rel := l.rel
	var qids []p9.QID
	for _, name := range names {
		if err := p9SafeName(name); err != nil {
			return nil, nil, err
		}
		child, ok := childRel(rel, name)
		if !ok {
			return nil, nil, p9linux.EINVAL
		}
		st, err := l.root.lstatRel(child)
		if err != nil {
			return nil, nil, p9Err(err)
		}
		qids = append(qids, p9QID(st))
		rel = child
	}
	if !l.limits.acquireFid() {
		return nil, nil, p9linux.ENFILE
	}
	return qids, &confinedP9File{root: l.root, rel: rel, limits: l.limits, quota: l.quota}, nil
}

func (l *confinedP9File) StatFS() (p9.FSStat, error) {
	return p9.FSStat{}, p9linux.ENOSYS
}

func (l *confinedP9File) GetAttr(req p9.AttrMask) (p9.QID, p9.AttrMask, p9.Attr, error) {
	st, err := l.root.lstatRel(l.rel)
	if err != nil {
		return p9.QID{}, p9.AttrMask{}, p9.Attr{}, p9Err(err)
	}
	return p9QID(st), req, p9Attr(st), nil
}

func (l *confinedP9File) SetAttr(valid p9.SetAttrMask, attr p9.SetAttr) error {
	st, err := l.root.lstatRel(l.rel)
	if err != nil {
		return p9Err(err)
	}
	// Never follow a symlink fid: localfs's path-based setattr let a guest
	// create a symlink to /etc/shadow and truncate it through this call.
	if st.isSymlink() {
		return p9linux.EPERM
	}
	supported := p9.SetAttrMask{Size: true, MTime: true, CTime: true, ATime: true}
	if !valid.IsSubsetOf(supported) {
		return p9linux.ENOSYS
	}
	if valid.Size {
		const maxInt64 = uint64(1<<63 - 1)
		if attr.Size > maxInt64 {
			return p9linux.EINVAL
		}
		fd, err := l.root.openRelNoFollow(l.rel, unix.O_WRONLY, 0)
		if err != nil {
			return p9Err(err)
		}
		// Share quota (finding 14): charge a truncate-extend against the
		// byte cap (st.Size was lstat'd above) and refund if the truncate
		// fails; a shrink refunds the freed bytes.
		charged := int64(0)
		if delta := int64(attr.Size) - st.Size; delta > 0 {
			if qerr := l.quota.chargeFile(delta); qerr != nil {
				_ = unix.Close(fd)
				return p9linux.ENOSPC
			}
			charged = delta
		} else if delta < 0 {
			l.quota.releaseFile(uint64(-delta))
		}
		err = unix.Ftruncate(fd, int64(attr.Size))
		_ = unix.Close(fd)
		if err != nil {
			if charged > 0 {
				l.quota.releaseFile(uint64(charged))
			}
			return p9Err(err)
		}
	}
	if valid.ATime || valid.MTime {
		atime := st.ATime
		mtime := st.MTime
		if valid.ATime {
			atime = time.Unix(int64(attr.ATimeSeconds), int64(attr.ATimeNanoSeconds))
		}
		if valid.MTime {
			mtime = time.Unix(int64(attr.MTimeSeconds), int64(attr.MTimeNanoSeconds))
		}
		fd, err := l.root.openRelNoFollow(l.rel, unix.O_RDONLY, 0)
		if err != nil {
			return p9Err(err)
		}
		tvs := []unix.Timeval{timevalFromTime(atime), timevalFromTime(mtime)}
		err = unix.Futimes(fd, tvs)
		_ = unix.Close(fd)
		if err != nil {
			return p9Err(err)
		}
	}
	return nil
}

func (l *confinedP9File) Close() error {
	if l.closed {
		return nil
	}
	l.closed = true
	var err error
	if l.opened != nil {
		err = l.opened.Close()
		l.opened = nil
		l.limits.releaseOpen()
	}
	if l.ownRoot && l.root != nil {
		if cerr := l.root.close(); err == nil {
			err = cerr
		}
		l.root = nil
	}
	l.limits.releaseFid()
	return err
}

func (l *confinedP9File) Open(mode p9.OpenFlags) (p9.QID, uint32, error) {
	if l.opened != nil {
		return p9.QID{}, 0, p9linux.EBUSY
	}
	if !l.limits.acquireOpen() {
		return p9.QID{}, 0, p9linux.EMFILE
	}
	flags := mapOpenFlags(uint32(mode)) | unix.O_CLOEXEC
	fd, err := l.root.openRel(l.rel, flags, 0)
	if err != nil {
		l.limits.releaseOpen()
		return p9.QID{}, 0, p9Err(err)
	}
	f := os.NewFile(uintptr(fd), l.rel)
	if f == nil {
		_ = unix.Close(fd)
		l.limits.releaseOpen()
		return p9.QID{}, 0, p9linux.EBADF
	}
	st, err := statFromFD(fd)
	if err != nil {
		_ = f.Close()
		l.limits.releaseOpen()
		return p9.QID{}, 0, p9Err(err)
	}
	l.opened = f
	return p9QID(st), 0, nil
}

func (l *confinedP9File) ReadAt(p []byte, offset int64) (int, error) {
	if l.opened == nil {
		return 0, p9linux.EBADF
	}
	n, err := l.opened.ReadAt(p, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, p9Err(err)
	}
	return n, err
}

func (l *confinedP9File) WriteAt(p []byte, offset int64) (int, error) {
	if l.opened == nil {
		return 0, p9linux.EBADF
	}
	// Share quota (finding 14): charge the grow this write would cause
	// before performing it, refund if it fails. Rewrites within the
	// current size are free.
	target := offset + int64(len(p))
	charged := int64(0)
	if cur, err := statFromFD(int(l.opened.Fd())); err == nil && target > cur.Size {
		delta := target - cur.Size
		if qerr := l.quota.chargeFile(delta); qerr != nil {
			return 0, p9linux.ENOSPC
		}
		charged = delta
	}
	n, err := l.opened.WriteAt(p, offset)
	if err != nil {
		if charged > 0 {
			l.quota.releaseFile(uint64(charged))
		}
		return n, p9Err(err)
	}
	if charged > 0 && int64(n) < charged {
		l.quota.releaseFile(uint64(charged - int64(n)))
	}
	return n, nil
}

// Xattr operations are refused: no guest-controlled host xattrs (which
// otherwise permitted security.capability writes through a symlink fid), and
// refusing also avoids p9's txattrwalk fid-aliasing bug where the shared File
// is closed under the original fid.
func (l *confinedP9File) SetXattr(attr string, data []byte, flags p9.XattrFlags) error {
	return p9linux.EOPNOTSUPP
}
func (l *confinedP9File) GetXattr(attr string) ([]byte, error) {
	return nil, p9linux.EOPNOTSUPP
}
func (l *confinedP9File) ListXattrs() ([]string, error) {
	return nil, p9linux.EOPNOTSUPP
}
func (l *confinedP9File) RemoveXattr(attr string) error {
	return p9linux.EOPNOTSUPP
}

func (l *confinedP9File) FSync() error {
	if l.opened == nil {
		return p9linux.EBADF
	}
	return p9Err(l.opened.Sync())
}

// ninePLockWaitTimeout bounds a blocking Tlock (LockFlagsBlock). POSIX
// F_SETLKW waits unboundedly, but the p9 server runs requests concurrently
// while its connection state is per-connection — an unbounded wait here is
// how a two-fid lock contention used to wedge the whole device and hang
// Close() (finding 24a). After the timeout the reply reports LockStatus
// "blocked", which the kernel client maps to EAGAIN-style behaviour; a
// caller that really wants the lock retries. It is a var only so tests can
// shrink it.
var ninePLockWaitTimeout = 5 * time.Second

// ninePLockPollInterval is how often a waiting lock retries the non-blocking
// flock attempt.
const ninePLockPollInterval = 20 * time.Millisecond

// Lock implements POSIX byte-range-style locks for Tlock using flock(2).
//
// Semantics and simplifications, documented honestly:
//   - locktype ReadLock → LOCK_SH, WriteLock → LOCK_EX, Unlock → LOCK_UN.
//   - Without LockFlagsBlock the lock is attempted once; on contention the
//     reply is LockStatusBlocked with no error, exactly what a POSIX
//     F_SETLK caller expects.
//   - With LockFlagsBlock the lock retries until the lock is acquired or
//     ninePLockWaitTimeout elapses, then reports blocked. This deviates from
//     unbounded POSIX F_SETLKW on purpose: the honest guest uses flock
//     between VM processes and seconds-scale waits, and an unbounded host
//     wait is the wedge from finding 24a.
//   - flock(2) is per open-file-description rather than byte-range, so two
//     fids opened separately do contend (which is what the wedge test needs)
//     but byte ranges inside one open are not distinguished. Good enough for
//     the share's single-VM use and strictly safer than the dependency's
//     unconditional blocking LOCK_EX for every request type.
func (l *confinedP9File) Lock(pid int, locktype p9.LockType, flags p9.LockFlags, start, length uint64, client string) (p9.LockStatus, error) {
	if l.opened == nil {
		return p9.LockStatusError, p9linux.EBADF
	}
	fd := int(l.opened.Fd())
	switch locktype {
	case p9.Unlock:
		if err := unix.Flock(fd, unix.LOCK_UN); err != nil {
			return p9.LockStatusError, p9Err(err)
		}
		return p9.LockStatusOK, nil
	case p9.ReadLock, p9.WriteLock:
	default:
		return p9.LockStatusError, p9linux.EINVAL
	}
	how := unix.LOCK_SH
	if locktype == p9.WriteLock {
		how = unix.LOCK_EX
	}
	how |= unix.LOCK_NB
	deadline := time.Now().Add(ninePLockWaitTimeout)
	for {
		err := unix.Flock(fd, how)
		if err == nil {
			return p9.LockStatusOK, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			return p9.LockStatusError, p9Err(err)
		}
		// Contended. Non-blocking callers (and blocking callers past the
		// cap) get the POSIX-style "would block" status instead of hanging
		// the server pipeline.
		if flags&p9.LockFlagsBlock == 0 || !time.Now().Before(deadline) {
			return p9.LockStatusBlocked, nil
		}
		time.Sleep(ninePLockPollInterval)
	}
}

func (l *confinedP9File) Create(name string, mode p9.OpenFlags, permissions p9.FileMode, uid p9.UID, gid p9.GID) (p9.File, p9.QID, uint32, error) {
	if err := p9SafeName(name); err != nil {
		return nil, p9.QID{}, 0, err
	}
	newRel, ok := childRel(l.rel, name)
	if !ok {
		return nil, p9.QID{}, 0, p9linux.EINVAL
	}
	if !l.limits.acquireFid() {
		return nil, p9.QID{}, 0, p9linux.ENFILE
	}
	if !l.limits.acquireOpen() {
		l.limits.releaseFid()
		return nil, p9.QID{}, 0, p9linux.EMFILE
	}
	// Share quota (finding 14): the created entry consumes an inode slot;
	// ENFILE when the share's inode cap is exhausted.
	if err := l.quota.chargeInode(); err != nil {
		l.limits.releaseOpen()
		l.limits.releaseFid()
		return nil, p9.QID{}, 0, p9linux.ENFILE
	}
	dirFD, err := l.root.openDir(l.rel)
	if err != nil {
		l.quota.releaseInode(1)
		l.limits.releaseOpen()
		l.limits.releaseFid()
		return nil, p9.QID{}, 0, p9Err(err)
	}
	flags := mapOpenFlags(uint32(mode)) | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(dirFD, name, flags, uint32(permissions&07777))
	_ = unix.Close(dirFD)
	if err != nil {
		l.quota.releaseInode(1)
		l.limits.releaseOpen()
		l.limits.releaseFid()
		return nil, p9.QID{}, 0, p9Err(err)
	}
	f := os.NewFile(uintptr(fd), newRel)
	if f == nil {
		_ = unix.Close(fd)
		l.quota.releaseInode(1)
		l.limits.releaseOpen()
		l.limits.releaseFid()
		return nil, p9.QID{}, 0, p9linux.EBADF
	}
	st, err := statFromFD(fd)
	if err != nil {
		_ = f.Close()
		l.quota.releaseInode(1)
		l.limits.releaseOpen()
		l.limits.releaseFid()
		return nil, p9.QID{}, 0, p9Err(err)
	}
	nf := &confinedP9File{root: l.root, rel: newRel, opened: f, limits: l.limits, quota: l.quota}
	return nf, p9QID(st), 0, nil
}

func (l *confinedP9File) Mkdir(name string, permissions p9.FileMode, uid p9.UID, gid p9.GID) (p9.QID, error) {
	if err := p9SafeName(name); err != nil {
		return p9.QID{}, err
	}
	newRel, ok := childRel(l.rel, name)
	if !ok {
		return p9.QID{}, p9linux.EINVAL
	}
	dirFD, err := l.root.openDir(l.rel)
	if err != nil {
		return p9.QID{}, p9Err(err)
	}
	if qerr := l.quota.chargeInode(); qerr != nil {
		_ = unix.Close(dirFD)
		return p9.QID{}, p9linux.ENFILE
	}
	err = unix.Mkdirat(dirFD, name, uint32(permissions&07777))
	_ = unix.Close(dirFD)
	if err != nil {
		l.quota.releaseInode(1)
		return p9.QID{}, p9Err(err)
	}
	st, err := l.root.lstatRel(newRel)
	if err != nil {
		return p9.QID{}, p9Err(err)
	}
	return p9QID(st), nil
}

func (l *confinedP9File) Symlink(oldName string, newName string, uid p9.UID, gid p9.GID) (p9.QID, error) {
	if err := p9SafeName(newName); err != nil {
		return p9.QID{}, err
	}
	newRel, ok := childRel(l.rel, newName)
	if !ok {
		return p9.QID{}, p9linux.EINVAL
	}
	dirFD, err := l.root.openDir(l.rel)
	if err != nil {
		return p9.QID{}, p9Err(err)
	}
	if qerr := l.quota.chargeInode(); qerr != nil {
		_ = unix.Close(dirFD)
		return p9.QID{}, p9linux.ENFILE
	}
	err = unix.Symlinkat(oldName, dirFD, newName)
	_ = unix.Close(dirFD)
	if err != nil {
		l.quota.releaseInode(1)
		return p9.QID{}, p9Err(err)
	}
	st, err := l.root.lstatRel(newRel)
	if err != nil {
		return p9.QID{}, p9Err(err)
	}
	return p9QID(st), nil
}

func (l *confinedP9File) Link(target p9.File, newName string) error {
	if err := p9SafeName(newName); err != nil {
		return err
	}
	tf, ok := target.(*confinedP9File)
	if !ok || tf.root != l.root {
		return p9linux.EXDEV
	}
	if tf.rel == "" {
		return p9linux.EINVAL
	}
	oldDirFD, oldBase, err := l.root.openParent(tf.rel)
	if err != nil {
		return p9Err(err)
	}
	newDirFD, err := l.root.openDir(l.rel)
	if err != nil {
		_ = unix.Close(oldDirFD)
		return p9Err(err)
	}
	if qerr := l.quota.chargeInode(); qerr != nil {
		_ = unix.Close(oldDirFD)
		_ = unix.Close(newDirFD)
		return p9linux.ENFILE
	}
	err = unix.Linkat(oldDirFD, oldBase, newDirFD, newName, 0)
	_ = unix.Close(oldDirFD)
	_ = unix.Close(newDirFD)
	if err != nil {
		l.quota.releaseInode(1)
		return p9Err(err)
	}
	return nil
}

func (l *confinedP9File) Mknod(name string, mode p9.FileMode, major uint32, minor uint32, uid p9.UID, gid p9.GID) (p9.QID, error) {
	return p9.QID{}, p9linux.ENOSYS
}

func (l *confinedP9File) Rename(newDir p9.File, newName string) error {
	return p9linux.ENOSYS
}

func (l *confinedP9File) RenameAt(oldName string, newDir p9.File, newName string) error {
	if err := p9SafeName(oldName); err != nil {
		return err
	}
	if err := p9SafeName(newName); err != nil {
		return err
	}
	nd, ok := newDir.(*confinedP9File)
	if !ok || nd.root != l.root {
		return p9linux.EXDEV
	}
	oldDirFD, err := l.root.openDir(l.rel)
	if err != nil {
		return p9Err(err)
	}
	newDirFD, err := l.root.openDir(nd.rel)
	if err != nil {
		_ = unix.Close(oldDirFD)
		return p9Err(err)
	}
	err = unix.Renameat(oldDirFD, oldName, newDirFD, newName)
	_ = unix.Close(oldDirFD)
	_ = unix.Close(newDirFD)
	return p9Err(err)
}

func (l *confinedP9File) UnlinkAt(name string, flags uint32) error {
	if err := p9SafeName(name); err != nil {
		return err
	}
	dirFD, err := l.root.openDir(l.rel)
	if err != nil {
		return p9Err(err)
	}
	// Quota refunds (finding 14): lstat the entry before removing it so
	// the inode slot and file bytes it occupied are released.
	st, serr := statAt(dirFD, name)
	err = unix.Unlinkat(dirFD, name, int(flags))
	_ = unix.Close(dirFD)
	if err == nil && serr == nil {
		l.quota.releaseInode(1)
		l.quota.releaseFile(uint64(st.Size))
	}
	return p9Err(err)
}

func (l *confinedP9File) Readdir(offset uint64, count uint32) (p9.Dirents, error) {
	if l.opened == nil {
		return nil, p9linux.EBADF
	}
	if count == 0 {
		return nil, nil
	}
	dirFD := int(l.opened.Fd())
	names, err := readDirNames(dirFD)
	if err != nil {
		return nil, p9Err(err)
	}
	var out p9.Dirents
	used := 0
	cursor := uint64(0)
	for _, name := range names {
		cursor++
		if cursor <= offset {
			continue
		}
		st, serr := statAt(dirFD, name)
		if serr != nil {
			continue
		}
		est := 24 + len(name)
		if used+est > int(count) {
			break
		}
		// Bound entries per reply so a huge directory cannot turn one
		// readdir into millions of stats/allocations.
		if len(out) >= 4096 {
			break
		}
		q := p9QID(st)
		out = append(out, p9.Dirent{QID: q, Offset: cursor, Type: q.Type, Name: name})
		used += est
	}
	return out, nil
}

func (l *confinedP9File) Readlink() (string, error) {
	target, err := l.root.readlinkRel(l.rel)
	if err != nil {
		return "", p9Err(err)
	}
	return target, nil
}

func (l *confinedP9File) Renamed(parent p9.File, newName string) {
	pf, ok := parent.(*confinedP9File)
	if !ok {
		return
	}
	if rel, okc := childRel(pf.rel, newName); okc {
		l.rel = rel
	}
}
