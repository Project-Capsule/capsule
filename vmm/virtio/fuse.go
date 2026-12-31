package virtio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Linux FUSE opcodes used by the virtio-fs server (include/uapi/linux/fuse.h).
const (
	fuseOpLookup      = 1
	fuseOpForget      = 2
	fuseOpGetattr     = 3
	fuseOpSetattr     = 4
	fuseOpReadlink    = 5
	fuseOpSymlink     = 6
	fuseOpMknod       = 8
	fuseOpMkdir       = 9
	fuseOpUnlink      = 10
	fuseOpRmdir       = 11
	fuseOpRename      = 12
	fuseOpLink        = 13
	fuseOpOpen        = 14
	fuseOpRead        = 15
	fuseOpWrite       = 16
	fuseOpStatfs      = 17
	fuseOpRelease     = 18
	fuseOpFsync       = 20
	fuseOpFlush       = 25
	fuseOpInit        = 26
	fuseOpOpendir     = 27
	fuseOpReaddir     = 28
	fuseOpReleasedir  = 29
	fuseOpAccess      = 34
	fuseOpCreate      = 35
	fuseOpInterrupt   = 36
	fuseOpDestroy     = 38
	fuseOpBatchForget = 42
	fuseOpRename2     = 45
)

// FUSE init flags we advertise. Keep conservative: big writes only; no DAX,
// no writeback cache, no readdirplus, no ACLs.
const (
	fuseFlagAsyncRead = 1 << 0
	fuseFlagBigWrites = 1 << 5
	fuseFlagMaxPages  = 1 << 22
)

// Linux errno numbers (kept as constants so the server behaves identically
// on any host architecture for unit tests).
const (
	fuseErrPerm        = 1
	fuseErrNoEnt       = 2
	fuseErrIO          = 5
	fuseErrBadF        = 9
	fuseErrAcces       = 13
	fuseErrExist       = 17
	fuseErrNotDir      = 20
	fuseErrIsDir       = 21
	fuseErrInval       = 22
	fuseErrNoFile      = 23
	fuseErrMFile       = 24
	fuseErrNoSpc       = 28
	fuseErrROFS        = 30
	fuseErrNameTooLong = 36
	fuseErrLoop        = 40
	fuseErrCrossDev    = 18
	fuseErrNotSup      = 95
	fuseErrNotPerm     = 1
)

// FUSE setattr valid-mask bits (include/uapi/linux/fuse.h).
const (
	fuseAttrMode     = 1 << 0
	fuseAttrUID      = 1 << 1
	fuseAttrGID      = 1 << 2
	fuseAttrSize     = 1 << 3
	fuseAttrATime    = 1 << 4
	fuseAttrMTime    = 1 << 5
	fuseAttrFH       = 1 << 6
	fuseAttrATimeNow = 1 << 7
	fuseAttrMTimeNow = 1 << 8
)

// fuseAttrLen is sizeof(struct fuse_attr) on x86_64.
const fuseAttrLen = 88

// fuseMaxOpenHandles caps concurrently open file/dir handles per virtio-fs
// device. Each handle owns a real host fd in capsuled; without a cap a guest
// could open one file in a loop until EMFILE breaks every other workload and
// the control API. Exceeding the cap returns EMFILE on OPEN/CREATE.
const fuseMaxOpenHandles = 1024

// fuseServer implements the host side of the FUSE protocol over a local
// directory. It is pure Go and independent of the virtqueue transport so the
// encode/decode logic can be unit-tested on any host.
type fuseServer struct {
	mu      sync.Mutex
	root    string
	rootDir *confinedRoot
	initErr error
	nodes   map[uint64]*fuseNode
	paths   map[string]uint64
	nextID  uint64
	nextFH  uint64
	opens   map[uint64]*fuseOpen
	// maxOpens is the per-server open-handle cap (fuseMaxOpenHandles in
	// production; overridable in tests to avoid opening 1024 real fds).
	maxOpens int
}

type fuseNode struct {
	id  uint64
	rel string // slash-separated path relative to root; "" is the root
}

type fuseOpen struct {
	file  *os.File
	rel   string
	isDir bool
}

func newFuseServer(root string) *fuseServer {
	s := &fuseServer{
		root:     root,
		nodes:    map[uint64]*fuseNode{},
		paths:    map[string]uint64{},
		nextID:   2,
		nextFH:   1,
		opens:    map[uint64]*fuseOpen{},
		maxOpens: fuseMaxOpenHandles,
	}
	s.nodes[1] = &fuseNode{id: 1, rel: ""}
	s.paths[""] = 1
	// Open the share root once; every later operation resolves relative to
	// this dirfd so host-side path resolution can never walk outside the
	// share. See confine.go for the full rationale.
	s.rootDir, s.initErr = openConfinedRoot(root)
	return s
}

// close releases the root dirfd and all open file/dir handles. Called from
// VirtioFSDevice.Replace/Close; safe to call when open failed.
func (s *fuseServer) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for fh, op := range s.opens {
		if op.file != nil {
			_ = op.file.Close()
		}
		delete(s.opens, fh)
	}
	if s.rootDir != nil {
		_ = s.rootDir.close()
		s.rootDir = nil
	}
}

// handle processes one raw FUSE request (fuse_in_header + body) and returns
// the complete reply (fuse_out_header + body), or nil when no reply is
// expected (FORGET/INTERRUPT).
func (s *fuseServer) handle(req []byte) []byte {
	if len(req) < 40 {
		return nil
	}
	reqLen := binary.LittleEndian.Uint32(req[0:4])
	opcode := binary.LittleEndian.Uint32(req[4:8])
	unique := binary.LittleEndian.Uint64(req[8:16])
	nodeid := binary.LittleEndian.Uint64(req[16:24])
	end := int(reqLen)
	if end < 40 || end > len(req) {
		end = len(req)
	}
	payload := req[40:end]

	s.mu.Lock()
	if s.rootDir == nil {
		s.mu.Unlock()
		return fuseOutHeader(unique, -fuseErrIO, nil)
	}
	body, errno, noReply := s.dispatch(opcode, nodeid, payload)
	s.mu.Unlock()

	if noReply {
		return nil
	}
	if errno != 0 {
		return fuseOutHeader(unique, -errno, nil)
	}
	return fuseOutHeader(unique, 0, body)
}

func (s *fuseServer) dispatch(opcode uint32, nodeid uint64, in []byte) (out []byte, errno int32, noReply bool) {
	switch opcode {
	case fuseOpForget, fuseOpBatchForget, fuseOpInterrupt:
		return nil, 0, true
	case fuseOpInit:
		return s.doInit(in), 0, false
	case fuseOpLookup:
		return s.doLookup(nodeid, in)
	case fuseOpGetattr:
		return s.doGetattr(nodeid)
	case fuseOpSetattr:
		return s.doSetattr(nodeid, in)
	case fuseOpReadlink:
		return s.doReadlink(nodeid)
	case fuseOpOpen:
		return s.doOpen(nodeid, false, in)
	case fuseOpOpendir:
		return s.doOpen(nodeid, true, in)
	case fuseOpRelease:
		return s.doRelease(in)
	case fuseOpReleasedir:
		return s.doRelease(in)
	case fuseOpRead:
		return s.doRead(in)
	case fuseOpWrite:
		return s.doWrite(in)
	case fuseOpCreate:
		return s.doCreate(nodeid, in)
	case fuseOpMkdir:
		return s.doMkdir(nodeid, in)
	case fuseOpUnlink:
		return s.doRemove(nodeid, in, false)
	case fuseOpRmdir:
		return s.doRemove(nodeid, in, true)
	case fuseOpRename:
		return s.doRename(nodeid, in, false)
	case fuseOpRename2:
		return s.doRename(nodeid, in, true)
	case fuseOpSymlink:
		return s.doSymlink(nodeid, in)
	case fuseOpMknod:
		return s.doMknod(nodeid, in)
	case fuseOpLink:
		return s.doLink(nodeid, in)
	case fuseOpReaddir:
		return s.doReaddir(in)
	case fuseOpFlush:
		return s.doFlush(in)
	case fuseOpFsync:
		return s.doFsync(in)
	case fuseOpStatfs:
		return s.doStatfs(), 0, false
	case fuseOpAccess:
		return nil, 0, false
	case fuseOpDestroy:
		return nil, 0, false
	default:
		return nil, fuseErrNotSup, false
	}
}

func (s *fuseServer) doInit(in []byte) []byte {
	major := uint32(7)
	minor := uint32(37)
	maxReadAhead := uint32(128 * 1024)
	if len(in) >= 8 {
		major = binary.LittleEndian.Uint32(in[0:4])
		minor = binary.LittleEndian.Uint32(in[4:8])
	}
	if len(in) >= 12 {
		maxReadAhead = binary.LittleEndian.Uint32(in[8:12])
	}
	if major != 7 {
		return nil
	}
	if minor > 37 {
		minor = 37
	}
	out := make([]byte, 64)
	putU32(out[0:4], 7)
	putU32(out[4:8], minor)
	putU32(out[8:12], maxReadAhead)
	putU32(out[12:16], fuseFlagAsyncRead|fuseFlagBigWrites)
	putU16(out[16:18], 64)       // max_background
	putU16(out[18:20], 48)       // congestion_threshold
	putU32(out[20:24], 128*1024) // max_write
	putU32(out[24:28], 1)        // time_gran
	putU16(out[28:30], 32)       // max_pages
	putU16(out[30:32], 0)        // map_alignment
	putU32(out[32:36], 0)        // flags2
	return out
}

// --- node/path bookkeeping ------------------------------------------------

func cleanRel(rel string) string {
	if rel == "" || rel == "." {
		return ""
	}
	return path.Clean("/" + rel)[1:]
}

func (s *fuseServer) internLocked(rel string) uint64 {
	rel = cleanRel(rel)
	if id, ok := s.paths[rel]; ok {
		return id
	}
	id := s.nextID
	s.nextID++
	s.nodes[id] = &fuseNode{id: id, rel: rel}
	s.paths[rel] = id
	return id
}

func (s *fuseServer) nodeLocked(id uint64) (*fuseNode, bool) {
	n, ok := s.nodes[id]
	return n, ok
}

// fuseStat is the subset of stat data FUSE attribute replies need.
type fuseStat struct {
	mode  os.FileMode
	size  int64
	mtime time.Time
}

func fuseStatOf(cs confinedStat) fuseStat {
	return fuseStat{mode: cs.Mode, size: cs.Size, mtime: cs.MTime}
}

func parentRel(rel string) string {
	if rel == "" {
		return ""
	}
	p := path.Dir(rel)
	if p == "." || p == "/" {
		return ""
	}
	return p
}

func childRel(parent, name string) (string, bool) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return "", false
	}
	if parent == "" {
		return name, true
	}
	return parent + "/" + name, true
}

func (s *fuseServer) forgetPathLocked(rel string) {
	rel = cleanRel(rel)
	prefix := rel + "/"
	for p, id := range s.paths {
		if p == rel || strings.HasPrefix(p, prefix) {
			delete(s.paths, p)
			delete(s.nodes, id)
		}
	}
}

// --- operations -----------------------------------------------------------

// openNodeNoFollow opens the node named by rel with its parent resolved
// through the confined root and the final component with O_NOFOLLOW. This is
// used for metadata operations so a final-component swap to a symlink can
// never redirect the call to a host target outside the share.
func (s *fuseServer) openNodeNoFollow(rel string, flags int) (int, error) {
	parentFD, name, err := s.rootDir.openParent(rel)
	if err != nil {
		return -1, err
	}
	defer unix.Close(parentFD)
	return unix.Openat(parentFD, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

func (s *fuseServer) doLookup(parentID uint64, in []byte) ([]byte, int32, bool) {
	parent, ok := s.nodeLocked(parentID)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	name := cstring(in)
	if name == "" {
		return nil, fuseErrInval, false
	}
	var rel string
	switch name {
	case ".":
		rel = parent.rel
	case "..":
		rel = parentRel(parent.rel)
	default:
		var ok2 bool
		rel, ok2 = childRel(parent.rel, name)
		if !ok2 {
			return nil, fuseErrInval, false
		}
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	return fuseEntryOut(id, fuseStatOf(st)), 0, false
}

func (s *fuseServer) doGetattr(nodeid uint64) ([]byte, int32, bool) {
	n, ok := s.nodeLocked(nodeid)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	st, err := s.rootDir.lstatRel(n.rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	return fuseAttrOut(nodeid, fuseStatOf(st)), 0, false
}

func (s *fuseServer) doSetattr(nodeid uint64, in []byte) ([]byte, int32, bool) {
	if len(in) < 88 {
		return nil, fuseErrInval, false
	}
	valid := binary.LittleEndian.Uint32(in[0:4])

	// Always operate on an fd, never on a path: the fd is either the open
	// file handle supplied with FATTR_FH or one opened through confined
	// resolution with O_NOFOLLOW on the final component. A guest swapping
	// the final component to a symlink after OPEN therefore cannot redirect
	// truncate/chmod/chown/utimens onto an outside file.
	fd := -1
	closeFD := false
	if valid&fuseAttrFH != 0 {
		fh := binary.LittleEndian.Uint64(in[8:16])
		op, ok := s.opens[fh]
		if !ok || op == nil || op.file == nil {
			return nil, fuseErrBadF, false
		}
		fd = int(op.file.Fd())
	} else {
		n, ok := s.nodeLocked(nodeid)
		if !ok {
			return nil, fuseErrNoEnt, false
		}
		flags := unix.O_RDONLY | unix.O_CLOEXEC
		if valid&fuseAttrSize != 0 {
			flags = unix.O_WRONLY | unix.O_CLOEXEC
		}
		opened, err := s.openNodeNoFollow(n.rel, flags)
		if err != nil {
			return nil, errnoFor(err), false
		}
		fd = opened
		closeFD = true
	}
	if closeFD {
		defer unix.Close(fd)
	}

	if valid&fuseAttrSize != 0 {
		size := int64(binary.LittleEndian.Uint64(in[16:24]))
		if size < 0 {
			return nil, fuseErrInval, false
		}
		if err := unix.Ftruncate(fd, size); err != nil {
			return nil, errnoFor(err), false
		}
	}
	if valid&fuseAttrMode != 0 {
		mode := binary.LittleEndian.Uint32(in[68:72]) & 07777
		if err := unix.Fchmod(fd, mode); err != nil {
			return nil, errnoFor(err), false
		}
	}
	if valid&(fuseAttrUID|fuseAttrGID) != 0 {
		uid, gid := -1, -1
		if valid&fuseAttrUID != 0 {
			uid = int(binary.LittleEndian.Uint32(in[76:80]))
		}
		if valid&fuseAttrGID != 0 {
			gid = int(binary.LittleEndian.Uint32(in[80:84]))
		}
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return nil, errnoFor(err), false
		}
	}
	atimeNow := valid&fuseAttrATimeNow != 0
	mtimeNow := valid&fuseAttrMTimeNow != 0
	if valid&(fuseAttrATime|fuseAttrMTime) != 0 || atimeNow || mtimeNow {
		cur, err := statFromFD(fd)
		if err != nil {
			return nil, errnoFor(err), false
		}
		atime := cur.ATime
		mtime := cur.MTime
		if atimeNow {
			atime = time.Now()
		} else if valid&fuseAttrATime != 0 {
			sec := int64(binary.LittleEndian.Uint64(in[32:40]))
			nsec := int64(binary.LittleEndian.Uint32(in[56:60]))
			atime = time.Unix(sec, nsec)
		}
		if mtimeNow {
			mtime = time.Now()
		} else if valid&fuseAttrMTime != 0 {
			sec := int64(binary.LittleEndian.Uint64(in[40:48]))
			nsec := int64(binary.LittleEndian.Uint32(in[60:64]))
			mtime = time.Unix(sec, nsec)
		}
		tvs := []unix.Timeval{timevalFromTime(atime), timevalFromTime(mtime)}
		if err := unix.Futimes(fd, tvs); err != nil {
			return nil, errnoFor(err), false
		}
	}
	st, err := statFromFD(fd)
	if err != nil {
		return nil, errnoFor(err), false
	}
	return fuseAttrOut(nodeid, fuseStatOf(st)), 0, false
}

func (s *fuseServer) doReadlink(nodeid uint64) ([]byte, int32, bool) {
	n, ok := s.nodeLocked(nodeid)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	target, err := s.rootDir.readlinkRel(n.rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	return []byte(target), 0, false
}

func (s *fuseServer) doSymlink(parentID uint64, in []byte) ([]byte, int32, bool) {
	parent, ok := s.nodeLocked(parentID)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	name, rest := splitCString(in)
	target := cstring(rest)
	rel, ok2 := childRel(parent.rel, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	parentFD, base, err := s.rootDir.openParent(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	err = unix.Symlinkat(target, parentFD, base)
	_ = unix.Close(parentFD)
	if err != nil {
		return nil, errnoFor(err), false
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	return fuseEntryOut(id, fuseStatOf(st)), 0, false
}

func (s *fuseServer) doMknod(parentID uint64, in []byte) ([]byte, int32, bool) {
	parent, ok := s.nodeLocked(parentID)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if len(in) < 16 {
		return nil, fuseErrInval, false
	}
	mode := binary.LittleEndian.Uint32(in[0:4])
	name := cstring(in[16:])
	rel, ok2 := childRel(parent.rel, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	parentFD, base, err := s.rootDir.openParent(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	perm := mode & 07777
	switch mode & 0170000 {
	case 0100000, 0:
		fd, oerr := unix.Openat(parentFD, base,
			unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm)
		_ = unix.Close(parentFD)
		if oerr != nil {
			return nil, errnoFor(oerr), false
		}
		_ = unix.Close(fd)
	case 0010000:
		oerr := mkfifoAt(parentFD, base, perm)
		_ = unix.Close(parentFD)
		if oerr != nil {
			return nil, errnoFor(oerr), false
		}
	default:
		_ = unix.Close(parentFD)
		return nil, fuseErrNotSup, false
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	return fuseEntryOut(id, fuseStatOf(st)), 0, false
}

func (s *fuseServer) doMkdir(parentID uint64, in []byte) ([]byte, int32, bool) {
	parent, ok := s.nodeLocked(parentID)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if len(in) < 8 {
		return nil, fuseErrInval, false
	}
	mode := binary.LittleEndian.Uint32(in[0:4]) & 07777
	name := cstring(in[8:])
	rel, ok2 := childRel(parent.rel, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	parentFD, base, err := s.rootDir.openParent(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	err = unix.Mkdirat(parentFD, base, mode)
	_ = unix.Close(parentFD)
	if err != nil {
		return nil, errnoFor(err), false
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	return fuseEntryOut(id, fuseStatOf(st)), 0, false
}

func (s *fuseServer) doRemove(parentID uint64, in []byte, wantDir bool) ([]byte, int32, bool) {
	parent, ok := s.nodeLocked(parentID)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	name := cstring(in)
	rel, ok2 := childRel(parent.rel, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	parentFD, base, err := s.rootDir.openParent(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	st, err := statAt(parentFD, base, false)
	if err != nil {
		_ = unix.Close(parentFD)
		return nil, errnoFor(err), false
	}
	if wantDir && !st.isDir() {
		_ = unix.Close(parentFD)
		return nil, fuseErrNotDir, false
	}
	if !wantDir && st.isDir() {
		_ = unix.Close(parentFD)
		return nil, fuseErrIsDir, false
	}
	flags := 0
	if wantDir {
		flags = unix.AT_REMOVEDIR
	}
	err = unix.Unlinkat(parentFD, base, flags)
	_ = unix.Close(parentFD)
	if err != nil {
		return nil, errnoFor(err), false
	}
	s.forgetPathLocked(rel)
	return nil, 0, false
}

func (s *fuseServer) doRename(oldParentID uint64, in []byte, rename2 bool) ([]byte, int32, bool) {
	oldParent, ok := s.nodeLocked(oldParentID)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	hdrLen := 8
	if rename2 {
		hdrLen = 16
	}
	if len(in) < hdrLen {
		return nil, fuseErrInval, false
	}
	newParentID := binary.LittleEndian.Uint64(in[0:8])
	newParent, ok := s.nodeLocked(newParentID)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	oldName, rest := splitCString(in[hdrLen:])
	newName := cstring(rest)
	oldRel, ok2 := childRel(oldParent.rel, oldName)
	newRel, ok3 := childRel(newParent.rel, newName)
	if !ok2 || !ok3 {
		return nil, fuseErrInval, false
	}
	oldParentFD, oldBase, err := s.rootDir.openParent(oldRel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	newParentFD, newBase, err := s.rootDir.openParent(newRel)
	if err != nil {
		_ = unix.Close(oldParentFD)
		return nil, errnoFor(err), false
	}
	err = unix.Renameat(oldParentFD, oldBase, newParentFD, newBase)
	_ = unix.Close(oldParentFD)
	_ = unix.Close(newParentFD)
	if err != nil {
		return nil, errnoFor(err), false
	}
	// Update path bookkeeping for the moved node and any descendants.
	prefix := oldRel + "/"
	updates := map[string]uint64{}
	for p, id := range s.paths {
		if p == oldRel || strings.HasPrefix(p, prefix) {
			updates[p] = id
		}
	}
	for p, id := range updates {
		delete(s.paths, p)
		suffix := strings.TrimPrefix(p, oldRel)
		np := newRel + suffix
		s.paths[np] = id
		if n, okn := s.nodes[id]; okn {
			n.rel = np
		}
	}
	return nil, 0, false
}

func (s *fuseServer) doLink(parentID uint64, in []byte) ([]byte, int32, bool) {
	parent, ok := s.nodeLocked(parentID)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if len(in) < 8 {
		return nil, fuseErrInval, false
	}
	oldID := binary.LittleEndian.Uint64(in[0:8])
	oldNode, ok := s.nodeLocked(oldID)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	name := cstring(in[8:])
	rel, ok2 := childRel(parent.rel, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	oldParentFD, oldBase, err := s.rootDir.openParent(oldNode.rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	newParentFD, newBase, err := s.rootDir.openParent(rel)
	if err != nil {
		_ = unix.Close(oldParentFD)
		return nil, errnoFor(err), false
	}
	err = unix.Linkat(oldParentFD, oldBase, newParentFD, newBase, 0)
	_ = unix.Close(oldParentFD)
	_ = unix.Close(newParentFD)
	if err != nil {
		return nil, errnoFor(err), false
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	return fuseEntryOut(id, fuseStatOf(st)), 0, false
}

func (s *fuseServer) allocOpenLocked(rel string, file *os.File, isDir bool) uint64 {
	fh := s.nextFH
	s.nextFH++
	s.opens[fh] = &fuseOpen{file: file, rel: rel, isDir: isDir}
	return fh
}

// openCapReachedLocked reports whether another open handle would exceed the
// per-device cap. Caller holds s.mu.
func (s *fuseServer) openCapReachedLocked() bool {
	limit := s.maxOpens
	if limit <= 0 {
		limit = fuseMaxOpenHandles
	}
	return len(s.opens) >= limit
}

func (s *fuseServer) doOpen(nodeid uint64, isDir bool, in []byte) ([]byte, int32, bool) {
	n, ok := s.nodeLocked(nodeid)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if s.openCapReachedLocked() {
		return nil, fuseErrMFile, false
	}
	var fd int
	var err error
	if isDir {
		fd, err = s.rootDir.openRel(n.rel,
			unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, errnoFor(err), false
		}
	} else {
		fd, err = s.rootDir.openRel(n.rel, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			fd, err = s.rootDir.openRel(n.rel, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		}
		if err != nil {
			return nil, errnoFor(err), false
		}
		st, serr := statFromFD(fd)
		if serr != nil {
			_ = unix.Close(fd)
			return nil, errnoFor(serr), false
		}
		if st.isDir() && !isDir {
			_ = unix.Close(fd)
			return nil, fuseErrIsDir, false
		}
	}
	f := os.NewFile(uintptr(fd), n.rel)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fuseErrIO, false
	}
	fh := s.allocOpenLocked(n.rel, f, isDir)
	return fuseOpenOut(fh), 0, false
}

func (s *fuseServer) doCreate(parentID uint64, in []byte) ([]byte, int32, bool) {
	parent, ok := s.nodeLocked(parentID)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if len(in) < 16 {
		return nil, fuseErrInval, false
	}
	if s.openCapReachedLocked() {
		return nil, fuseErrMFile, false
	}
	mode := binary.LittleEndian.Uint32(in[4:8]) & 07777
	name := cstring(in[16:])
	rel, ok2 := childRel(parent.rel, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	parentFD, base, err := s.rootDir.openParent(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	fd, err := unix.Openat(parentFD, base,
		unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	_ = unix.Close(parentFD)
	if err != nil {
		return nil, errnoFor(err), false
	}
	f := os.NewFile(uintptr(fd), rel)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fuseErrIO, false
	}
	st, err := statFromFD(fd)
	if err != nil {
		_ = f.Close()
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	fh := s.allocOpenLocked(rel, f, false)
	entry := fuseEntryOut(id, fuseStatOf(st))
	return append(entry, fuseOpenOut(fh)...), 0, false
}

func (s *fuseServer) doRelease(in []byte) ([]byte, int32, bool) {
	if len(in) < 8 {
		return nil, fuseErrInval, false
	}
	fh := binary.LittleEndian.Uint64(in[0:8])
	if op, ok := s.opens[fh]; ok {
		if op.file != nil {
			_ = op.file.Close()
		}
		delete(s.opens, fh)
	}
	return nil, 0, false
}

func (s *fuseServer) doRead(in []byte) ([]byte, int32, bool) {
	if len(in) < 40 {
		return nil, fuseErrInval, false
	}
	fh := binary.LittleEndian.Uint64(in[0:8])
	offset := int64(binary.LittleEndian.Uint64(in[8:16]))
	size := int(binary.LittleEndian.Uint32(in[16:20]))
	if size < 0 || size > 16<<20 {
		return nil, fuseErrInval, false
	}
	op, ok := s.opens[fh]
	if !ok || op.isDir || op.file == nil {
		return nil, fuseErrBadF, false
	}
	buf := make([]byte, size)
	n, err := op.file.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, errnoFor(err), false
	}
	return buf[:n], 0, false
}

func (s *fuseServer) doWrite(in []byte) ([]byte, int32, bool) {
	if len(in) < 40 {
		return nil, fuseErrInval, false
	}
	fh := binary.LittleEndian.Uint64(in[0:8])
	offset := int64(binary.LittleEndian.Uint64(in[8:16]))
	size := int(binary.LittleEndian.Uint32(in[16:20]))
	if size < 0 || 40+size > len(in) {
		return nil, fuseErrInval, false
	}
	op, ok := s.opens[fh]
	if !ok || op.isDir || op.file == nil {
		return nil, fuseErrBadF, false
	}
	data := in[40 : 40+size]
	n, err := op.file.WriteAt(data, offset)
	if err != nil {
		return nil, errnoFor(err), false
	}
	out := make([]byte, 8)
	putU32(out[0:4], uint32(n))
	return out, 0, false
}

func (s *fuseServer) doReaddir(in []byte) ([]byte, int32, bool) {
	if len(in) < 40 {
		return nil, fuseErrInval, false
	}
	fh := binary.LittleEndian.Uint64(in[0:8])
	offset := int(binary.LittleEndian.Uint64(in[8:16]))
	size := int(binary.LittleEndian.Uint32(in[16:20]))
	if size <= 0 || size > 16<<20 {
		return nil, fuseErrInval, false
	}
	op, ok := s.opens[fh]
	if !ok || !op.isDir || op.file == nil {
		return nil, fuseErrBadF, false
	}
	// Read from the directory fd stored at OPENDIR time. If the guest (or
	// host) renamed the directory and replaced its path with a symlink, the
	// fd still refers to the original inode; readdir never re-resolves a path.
	dirFD := int(op.file.Fd())
	names, err := readDirNames(dirFD)
	if err != nil {
		return nil, errnoFor(err), false
	}

	type dirEnt struct {
		name string
		rel  string
		st   confinedStat
	}
	ents := make([]dirEnt, 0, len(names)+2)
	if st, serr := statFromFD(dirFD); serr == nil {
		ents = append(ents, dirEnt{name: ".", rel: op.rel, st: st})
	}
	if st, serr := s.rootDir.lstatRel(parentRel(op.rel)); serr == nil {
		ents = append(ents, dirEnt{name: "..", rel: parentRel(op.rel), st: st})
	}
	for _, name := range names {
		if name == "." || name == ".." {
			continue
		}
		rel, okc := childRel(op.rel, name)
		if !okc {
			continue
		}
		st, serr := statAt(dirFD, name, false)
		if serr != nil {
			continue
		}
		ents = append(ents, dirEnt{name: name, rel: rel, st: st})
	}
	if offset < 0 {
		offset = 0
	}
	out := make([]byte, 0, size)
	for i := offset; i < len(ents); i++ {
		e := ents[i]
		id := s.internLocked(e.rel)
		nameLen := len(e.name)
		recLen := (24 + nameLen + 7) &^ 7
		if len(out)+recLen > size {
			if len(out) == 0 {
				return nil, fuseErrInval, false
			}
			break
		}
		rec := make([]byte, recLen)
		putU64(rec[0:8], id)
		putU64(rec[8:16], uint64(i+1))
		putU32(rec[16:20], uint32(nameLen))
		putU32(rec[20:24], direntType(e.st.Mode))
		copy(rec[24:], e.name)
		out = append(out, rec...)
	}
	return out, 0, false
}

func (s *fuseServer) doFlush(in []byte) ([]byte, int32, bool) {
	if len(in) >= 8 {
		fh := binary.LittleEndian.Uint64(in[0:8])
		if op, ok := s.opens[fh]; ok && op.file != nil {
			_ = op.file.Sync()
		}
	}
	return nil, 0, false
}

func (s *fuseServer) doFsync(in []byte) ([]byte, int32, bool) {
	return s.doFlush(in)
}

func (s *fuseServer) doStatfs() []byte {
	out := make([]byte, 80)
	putU64(out[0:8], 1<<20)  // blocks
	putU64(out[8:16], 1<<19) // bfree
	putU64(out[16:24], 1<<19)
	putU64(out[24:32], 1<<18) // files
	putU64(out[32:40], 1<<17)
	putU32(out[40:44], 4096) // bsize
	putU32(out[44:48], 255)  // namelen
	putU32(out[48:52], 4096) // frsize
	return out
}

// --- encode helpers -------------------------------------------------------

func fuseOutHeader(unique uint64, errno int32, body []byte) []byte {
	out := make([]byte, 16+len(body))
	putU32(out[0:4], uint32(len(out)))
	putU32(out[4:8], uint32(errno))
	putU64(out[8:16], unique)
	copy(out[16:], body)
	return out
}

func fillFuseAttr(dst []byte, nodeid uint64, fi fuseStat) {
	clear(dst[:fuseAttrLen])
	mode := uint32(fi.mode.Perm())
	switch {
	case fi.mode.IsDir():
		mode |= 0040000
	case fi.mode&os.ModeSymlink != 0:
		mode |= 0120000
	case fi.mode&os.ModeNamedPipe != 0:
		mode |= 0010000
	case fi.mode&os.ModeSocket != 0:
		mode |= 0140000
	case fi.mode&os.ModeCharDevice != 0:
		mode |= 0020000
	case fi.mode&os.ModeDevice != 0:
		mode |= 0060000
	default:
		mode |= 0100000
	}
	size := uint64(fi.size)
	blocks := (size + 511) / 512
	mt := fi.mtime
	sec := uint64(mt.Unix())
	nsec := uint32(mt.Nanosecond())
	putU64(dst[0:8], nodeid)
	putU64(dst[8:16], size)
	putU64(dst[16:24], blocks)
	putU64(dst[24:32], sec)
	putU64(dst[32:40], sec)
	putU64(dst[40:48], sec)
	putU32(dst[48:52], nsec)
	putU32(dst[52:56], nsec)
	putU32(dst[56:60], nsec)
	putU32(dst[60:64], mode)
	nlink := uint32(1)
	if fi.mode.IsDir() {
		nlink = 2
	}
	putU32(dst[64:68], nlink)
	putU32(dst[68:72], 0) // uid
	putU32(dst[72:76], 0) // gid
	putU32(dst[76:80], 0) // rdev
	putU32(dst[80:84], 4096)
	putU32(dst[84:88], 0)
}

func fuseEntryOut(nodeid uint64, fi fuseStat) []byte {
	out := make([]byte, 128)
	putU64(out[0:8], nodeid)
	putU64(out[8:16], 0) // generation
	putU64(out[16:24], 1)
	putU64(out[24:32], 1)
	putU32(out[32:36], 0)
	putU32(out[36:40], 0)
	fillFuseAttr(out[40:128], nodeid, fi)
	return out
}

func fuseAttrOut(nodeid uint64, fi fuseStat) []byte {
	out := make([]byte, 104)
	putU64(out[0:8], 1) // attr_valid
	putU32(out[8:12], 0)
	putU32(out[12:16], 0)
	fillFuseAttr(out[16:104], nodeid, fi)
	return out
}

func fuseOpenOut(fh uint64) []byte {
	out := make([]byte, 16)
	putU64(out[0:8], fh)
	return out
}

func direntType(m os.FileMode) uint32 {
	switch {
	case m.IsDir():
		return 4
	case m&os.ModeSymlink != 0:
		return 10
	case m&os.ModeNamedPipe != 0:
		return 1
	case m&os.ModeSocket != 0:
		return 12
	case m&os.ModeCharDevice != 0:
		return 2
	case m&os.ModeDevice != 0:
		return 6
	default:
		return 8
	}
}

func errnoFor(err error) int32 {
	if err == nil {
		return 0
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fuseErrNoEnt
	case errors.Is(err, fs.ErrExist):
		return fuseErrExist
	case errors.Is(err, fs.ErrPermission):
		return fuseErrAcces
	case errors.Is(err, syscall.EISDIR):
		return fuseErrIsDir
	case errors.Is(err, syscall.ENOTDIR):
		return fuseErrNotDir
	case errors.Is(err, syscall.ENOTEMPTY):
		return 39 // ENOTEMPTY
	case errors.Is(err, syscall.EINVAL):
		return fuseErrInval
	case errors.Is(err, syscall.EXDEV):
		return fuseErrCrossDev
	case errors.Is(err, syscall.ELOOP):
		return fuseErrLoop
	case errors.Is(err, syscall.EPERM):
		return fuseErrPerm
	case errors.Is(err, syscall.ENOSYS), errors.Is(err, syscall.EOPNOTSUPP):
		return fuseErrNotSup
	case errors.Is(err, syscall.ENOTSUP):
		return fuseErrNotSup
	case errors.Is(err, syscall.EMFILE):
		return fuseErrMFile
	case errors.Is(err, syscall.ENFILE):
		return fuseErrNoFile
	default:
		return fuseErrIO
	}
}

func cstring(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func splitCString(b []byte) (string, []byte) {
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), b[i+1:]
		}
	}
	return string(b), nil
}

func putU16(b []byte, v uint16) { binary.LittleEndian.PutUint16(b, v) }
func putU32(b []byte, v uint32) { binary.LittleEndian.PutUint32(b, v) }
func putU64(b []byte, v uint64) { binary.LittleEndian.PutUint64(b, v) }

var _ = fmt.Sprintf
