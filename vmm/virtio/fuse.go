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
//
// Permission model (finding 20): there is deliberately no
// FUSE_DEFAULT_PERMISSIONS bit here because it is not part of the modern
// /dev/fuse INIT protocol — it is a mount option of the FUSE filesystem
// itself (fs/fuse/inode.c parse_fuse_opt: OPT_DEFAULT_PERMISSIONS), which
// makes the guest KERNEL enforce mode/uid/gid against the requester uid from
// the request header. capsule-guest therefore mounts the virtiofs share with
// -o default_permissions, and this server's job is to answer with truthful
// attributes (real host uid/gid/mode below) rather than fabricating uid 0
// for everything. See the fuseServer doc comment for the raw-FUSE caveats.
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
	fuseErrCrossDev    = 18
	fuseErrNotDir      = 20
	fuseErrIsDir       = 21
	fuseErrInval       = 22
	fuseErrNoFile      = 23 // ENFILE
	fuseErrMFile       = 24 // EMFILE
	fuseErrNoSpc       = 28
	fuseErrROFS        = 30
	fuseErrNameTooLong = 36
	fuseErrLoop        = 40
	fuseErrNotSup      = 95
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

// fuseSetuidBit/fuseSetgidBit are the setuid/setgid mode bits stripped from
// guest-supplied create/chmod modes (finding 20): the share is exported by
// capsuled running as host root, so a guest could otherwise mint setuid-root
// executables on the host filesystem.
const (
	fuseSetuidBit uint32 = 04000
	fuseSetgidBit uint32 = 02000
)

// fuseAttrLen is sizeof(struct fuse_attr) on x86_64.
const fuseAttrLen = 88

// fuseMaxOpenHandles caps concurrently open file/dir handles per virtio-fs
// device. Each handle owns a real host fd in capsuled; without a cap a guest
// could open one file in a loop until EMFILE breaks every other workload and
// the control API. Exceeding the cap returns EMFILE on OPEN/CREATE.
const fuseMaxOpenHandles = 1024

// fuseMaxNodes caps the node table (both maps; one entry each per node).
// Without it, LOOKUP/READDIR of a large tree grows the table without bound
// for the server's lifetime (finding 19). 65536 entries (~10 MiB worst case
// with path strings) is far beyond any honest rootfs working set; hitting
// the cap returns ENFILE, and the guest's FORGETs release entries.
const fuseMaxNodes = 65536

// fuseServer implements the host side of the FUSE protocol over a local
// directory. It is pure Go and independent of the virtqueue transport so the
// encode/decode logic can be unit-tested on any host.
//
// Node identity (finding 19): nodes map FUSE nodeids to confined relative
// paths. LOOKUP/CREATE/MKDIR/SYMLINK/MKNOD/LINK hand the guest a lookup
// reference (like the FUSE protocol's nlookup accounting); FORGET /
// BATCH_FORGET decrement it and the node is evicted at zero. Unlink and
// rename-overwrite invalidate eagerly instead: a node whose path no longer
// resolves to the file the guest looked up is destroyed immediately, so a
// stale nodeid can never alias a different file (operations on it return
// ENOENT; the kernel-side FORGETs for the dead ids are ignored).
//
// Permission model (finding 20): see the INIT comment above. Server-side,
// attribute replies carry the real host file's uid/gid/mode (confined-root
// semantics: the guest sees the host's modes; everything is host-root-owned
// today, and the honest guest mount runs as root — which the kernel-side
// default_permissions check then always passes, matching the previous
// fabricated-uid-0 behaviour for the boot path), ACCESS requires the node to
// exist and defers the actual decision to the kernel check, and
// create/setattr modes have setuid/setgid stripped.
//
// Concurrency (finding 21): s.mu guards only the node/open-handle tables.
// Host filesystem I/O (stat/open/read/write/readdir/fsync) runs WITHOUT s.mu
// held — ops snapshot the node path or handle pointer under the lock, do the
// I/O outside, and re-take the lock briefly for table updates. Races between
// concurrent ops resolve through the confined layer's *at semantics, which
// never follow symlinks and never resolve outside the share.
type fuseServer struct {
	mu      sync.Mutex
	root    string
	rootDir *confinedRoot
	// quota enforces the share's byte/inode caps (finding 14): charged on
	// write/truncate-extend/create, refunded on failure and on unlink.
	quota *shareQuota
	initErr error
	nodes   map[uint64]*fuseNode
	paths   map[string]uint64
	nextID  uint64
	nextFH  uint64
	opens   map[uint64]*fuseOpen
	// maxOpens is the per-server open-handle cap (fuseMaxOpenHandles in
	// production; overridable in tests to avoid opening 1024 real fds).
	maxOpens int
	// maxNodes is the node-table cap (fuseMaxNodes in production).
	maxNodes int
	// evictables is a FIFO of node ids that hold no lookup references
	// (currently only READDIR internings). When the table is full, the
	// oldest unreferenced node is evicted to make room.
	evictables []uint64
}

type fuseNode struct {
	id  uint64
	rel string // slash-separated path relative to root; "" is the root
	// refs counts lookup references held by the guest kernel. Zero means
	// the node is only known from READDIR and is evictable.
	refs uint64
}

type fuseOpen struct {
	file  *os.File
	rel   string
	isDir bool
	// dirIno/dirDev pin the directory the handle was opened on. READDIR
	// verifies op.rel still resolves to the same inode before interning
	// entries under paths derived from op.rel, so a directory swapped
	// underneath a stale path cannot make readdir alias different files.
	dirIno uint64
	dirDev uint64
	// dirIndex is the next RAW entry index to serve (0-based over the
	// getdents output; raw r sits at guest position r+2 because "." and
	// ".." are synthesised at positions 0 and 1) and dirCookie the last
	// resume cookie handed to the guest. dirPending holds entries read
	// from the stream but not yet encoded (read-ahead beyond the last
	// page's byte budget). All three are updated under s.mu.
	dirIndex   int
	dirCookie  uint64
	dirPending []rawDirEnt
}

func newFuseServer(root string) *fuseServer {
	return newFuseServerQuota(root, 0, 0)
}

// newFuseServerQuota is newFuseServer with explicit share caps; zero values
// select the package defaults (8 GiB / 100k inodes). Tests pass small caps
// to exercise ENOSPC/ENFILE.
func newFuseServerQuota(root string, maxBytes, maxInodes uint64) *fuseServer {
	s := &fuseServer{
		root:     root,
		quota:    newShareQuota(maxBytes, maxInodes),
		nodes:    map[uint64]*fuseNode{},
		paths:    map[string]uint64{},
		nextID:   2,
		nextFH:   1,
		opens:    map[uint64]*fuseOpen{},
		maxOpens: fuseMaxOpenHandles,
		maxNodes: fuseMaxNodes,
	}
	s.nodes[1] = &fuseNode{id: 1, rel: "", refs: 1}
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
// expected (FORGET/INTERRUPT/BATCH_FORGET).
//
// s.mu is NOT held across the dispatch: host filesystem I/O runs outside the
// node-table lock (finding 21). dispatch re-takes the lock for each table
// access it needs.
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
	rootOK := s.rootDir != nil
	s.mu.Unlock()
	if !rootOK {
		return fuseOutHeader(unique, -fuseErrIO, nil)
	}
	body, errno, noReply := s.dispatch(opcode, nodeid, payload)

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
	case fuseOpForget:
		if len(in) >= 8 {
			s.doForget(nodeid, binary.LittleEndian.Uint64(in[0:8]))
		}
		return nil, 0, true
	case fuseOpBatchForget:
		s.doBatchForget(in)
		return nil, 0, true
	case fuseOpInterrupt:
		// INTERRUPT is advisory and we process each request synchronously
		// to completion; there is no request to cancel mid-flight. The
		// kernel treats a missing INTERRUPT reply as "operation already
		// finished".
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
		return s.doAccess(nodeid)
	case fuseOpDestroy:
		return s.doDestroy(), 0, false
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

// nodeRelLocked returns the node's confined path, or ok=false when the nodeid
// is unknown (stale/never interned/forgotten). Caller holds s.mu.
func (s *fuseServer) nodeRelLocked(nodeid uint64) (string, bool) {
	n, ok := s.nodes[nodeid]
	if !ok || n == nil {
		return "", false
	}
	return n.rel, true
}

// internLocked returns the node id for rel, creating it (subject to the
// table cap) if no node maps to that path yet. lookupRef grants one FUSE
// lookup reference — the guest kernel holds it and will eventually FORGET
// it. Repeated lookups of the same path take further references on the same
// node. Caller holds s.mu.
func (s *fuseServer) internLocked(rel string, lookupRef bool) (uint64, error) {
	rel = cleanRel(rel)
	ref := uint64(0)
	if lookupRef {
		ref = 1
	}
	if id, ok := s.paths[rel]; ok {
		if n := s.nodes[id]; n != nil {
			n.refs += ref
		}
		return id, nil
	}
	if len(s.nodes) >= s.maxNodes && !s.evictUnreferencedLocked() {
		return 0, syscall.ENFILE
	}
	id := s.nextID
	s.nextID++
	n := &fuseNode{id: id, rel: rel, refs: ref}
	s.nodes[id] = n
	s.paths[rel] = id
	if ref == 0 {
		s.evictables = append(s.evictables, id)
	}
	return id, nil
}

// evictUnreferencedLocked drops the oldest unreferenced node to make room in
// the table. Returns false when every node still holds a lookup reference —
// the guest must FORGET before the table can shrink (that is the ENFILE
// case: hard-capped and nothing forgotten).
func (s *fuseServer) evictUnreferencedLocked() bool {
	for len(s.evictables) > 0 {
		id := s.evictables[0]
		s.evictables = s.evictables[1:]
		n, ok := s.nodes[id]
		if !ok || n == nil || n.refs != 0 {
			continue // already evicted or since referenced: lazily skipped
		}
		if cur, okp := s.paths[n.rel]; okp && cur == id {
			delete(s.paths, n.rel)
		}
		delete(s.nodes, id)
		return true
	}
	return false
}

// dropNodeLocked removes a node and its path mapping immediately (eager
// invalidation for unlink/rename-overwrite). Stale nodeids later fail
// nodeRelLocked with ENOENT, and their eventual FORGETs are ignored. If the
// node held no lookup refs it must also be removed from the evictables FIFO
// — that happens lazily in evictUnreferencedLocked.
func (s *fuseServer) dropNodeLocked(id uint64, rel string) {
	if cur, okp := s.paths[rel]; okp && cur == id {
		delete(s.paths, rel)
	}
	delete(s.nodes, id)
}

// invalidateSubtreeLocked removes the node/path records for rel and every
// path beneath it (directory overwrite/removal).
func (s *fuseServer) invalidateSubtreeLocked(rel string) {
	prefix := rel + "/"
	for p, id := range s.paths {
		if p == rel || strings.HasPrefix(p, prefix) {
			delete(s.paths, p)
			delete(s.nodes, id)
		}
	}
}

// doForget applies one FORGET: the kernel releases nlookup references on
// nodeid; at zero the node is evicted. Unknown ids (already eagerly
// invalidated) are ignored. No reply is sent.
func (s *fuseServer) doForget(nodeid uint64, nlookup uint64) {
	if nlookup == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.nodes[nodeid]
	if !ok || n == nil {
		return
	}
	if nlookup > n.refs {
		nlookup = n.refs
	}
	n.refs -= nlookup
	if n.refs == 0 && nodeid != 1 {
		if cur, okp := s.paths[n.rel]; okp && cur == nodeid {
			delete(s.paths, n.rel)
		}
		delete(s.nodes, nodeid)
	}
}

// doBatchForget processes a fuse_batch_forget_in followed by count
// fuse_forget_one records (nodeid, nlookup pairs). No reply is sent.
func (s *fuseServer) doBatchForget(in []byte) {
	if len(in) < 8 {
		return
	}
	count := int(binary.LittleEndian.Uint32(in[0:4]))
	if count < 0 || count > len(in)/16 {
		count = len(in) / 16
	}
	for i := 0; i < count; i++ {
		rec := in[8+i*16:]
		if len(rec) < 16 {
			return
		}
		s.doForget(binary.LittleEndian.Uint64(rec[0:8]), binary.LittleEndian.Uint64(rec[8:16]))
	}
}

// fuseStat is the subset of stat data FUSE attribute replies need.
type fuseStat struct {
	mode    os.FileMode
	rawMode uint32
	size    int64
	mtime   time.Time
	uid     uint32
	gid     uint32
}

func fuseStatOf(cs confinedStat) fuseStat {
	return fuseStat{
		mode:    cs.Mode,
		rawMode: cs.RawMode,
		size:    cs.Size,
		mtime:   cs.MTime,
		uid:     cs.UID,
		gid:     cs.GID,
	}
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
	// Snapshot the parent path under the lock, then stat and intern
	// outside it. The final intern re-takes the lock.
	s.mu.Lock()
	parentRelPath, ok := s.nodeRelLocked(parentID)
	s.mu.Unlock()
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
		rel = parentRelPath
	case "..":
		rel = parentRel(parentRelPath)
	default:
		var ok2 bool
		rel, ok2 = childRel(parentRelPath, name)
		if !ok2 {
			return nil, fuseErrInval, false
		}
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	s.mu.Lock()
	id, ierr := s.internLocked(rel, true)
	s.mu.Unlock()
	if ierr != nil {
		return nil, fuseErrNoFile, false
	}
	return fuseEntryOut(id, fuseStatOf(st)), 0, false
}

func (s *fuseServer) doGetattr(nodeid uint64) ([]byte, int32, bool) {
	s.mu.Lock()
	rel, ok := s.nodeRelLocked(nodeid)
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	return fuseAttrOut(nodeid, fuseStatOf(st)), 0, false
}

// doAccess implements FUSE ACCESS (finding 20): the node must exist; the
// actual permission decision is made by the guest kernel via
// default_permissions (see doInit). A raw-FUSE guest that never negotiates
// kernel-side checks only learns whether a node exists — it is root inside
// its own VM either way.
func (s *fuseServer) doAccess(nodeid uint64) ([]byte, int32, bool) {
	s.mu.Lock()
	rel, ok := s.nodeRelLocked(nodeid)
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if _, err := s.rootDir.lstatRel(rel); err != nil {
		return nil, errnoFor(err), false
	}
	return nil, 0, false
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
		s.mu.Lock()
		op, ok := s.opens[fh]
		s.mu.Unlock()
		if !ok || op == nil || op.file == nil {
			return nil, fuseErrBadF, false
		}
		fd = int(op.file.Fd())
	} else {
		s.mu.Lock()
		rel, ok := s.nodeRelLocked(nodeid)
		s.mu.Unlock()
		if !ok {
			return nil, fuseErrNoEnt, false
		}
		flags := unix.O_RDONLY | unix.O_CLOEXEC
		if valid&fuseAttrSize != 0 {
			flags = unix.O_WRONLY | unix.O_CLOEXEC
		}
		opened, err := s.openNodeNoFollow(rel, flags)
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
		// Share quota (finding 14): a truncate-extend charges the grow
		// against the byte cap before it happens and refunds if the
		// truncate fails; a truncate-shrink refunds the freed bytes.
		charged := int64(0)
		if cur, serr := statFromFD(fd); serr == nil {
			if delta := size - cur.Size; delta > 0 {
				if qerr := s.quota.chargeFile(delta); qerr != nil {
					return nil, fuseErrNoSpc, false
				}
				charged = delta
			} else if delta < 0 {
				s.quota.releaseFile(uint64(-delta))
			}
		}
		if err := unix.Ftruncate(fd, size); err != nil {
			if charged > 0 {
				s.quota.releaseFile(uint64(charged))
			}
			return nil, errnoFor(err), false
		}
	}
	if valid&fuseAttrMode != 0 {
		mode := binary.LittleEndian.Uint32(in[68:72]) & 07777
		// Strip setuid/setgid: the guest must not mint setuid-root host
		// files through chmod either (finding 20).
		mode &^= fuseSetuidBit | fuseSetgidBit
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
	s.mu.Lock()
	rel, ok := s.nodeRelLocked(nodeid)
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	target, err := s.rootDir.readlinkRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	return []byte(target), 0, false
}

func (s *fuseServer) doSymlink(parentID uint64, in []byte) ([]byte, int32, bool) {
	s.mu.Lock()
	parentRelPath, ok := s.nodeRelLocked(parentID)
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	name, rest := splitCString(in)
	target := cstring(rest)
	rel, ok2 := childRel(parentRelPath, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	parentFD, base, err := s.rootDir.openParent(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	// Charge the inode slot before the create so a full table fails
	// cleanly (ENFILE) rather than creating outside the quota and hoping
	// to claw it back (finding 14).
	if qerr := s.quota.chargeInode(); qerr != nil {
		return nil, fuseErrNoFile, false
	}
	err = unix.Symlinkat(target, parentFD, base)
	_ = unix.Close(parentFD)
	if err != nil {
		s.quota.releaseInode(1)
		return nil, errnoFor(err), false
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	s.mu.Lock()
	id, ierr := s.internLocked(rel, true)
	s.mu.Unlock()
	if ierr != nil {
		return nil, fuseErrNoFile, false
	}
	return fuseEntryOut(id, fuseStatOf(st)), 0, false
}

func (s *fuseServer) doMknod(parentID uint64, in []byte) ([]byte, int32, bool) {
	s.mu.Lock()
	parentRelPath, ok := s.nodeRelLocked(parentID)
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if len(in) < 16 {
		return nil, fuseErrInval, false
	}
	mode := binary.LittleEndian.Uint32(in[0:4])
	name := cstring(in[16:])
	rel, ok2 := childRel(parentRelPath, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	parentFD, base, err := s.rootDir.openParent(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	perm := mode & 07777 &^ (fuseSetuidBit | fuseSetgidBit)
	if qerr := s.quota.chargeInode(); qerr != nil {
		return nil, fuseErrNoFile, false
	}
	switch mode & 0170000 {
	case 0100000, 0:
		fd, oerr := unix.Openat(parentFD, base,
			unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm)
		_ = unix.Close(parentFD)
		if oerr != nil {
			s.quota.releaseInode(1)
			return nil, errnoFor(oerr), false
		}
		_ = unix.Close(fd)
	case 0010000:
		oerr := mkfifoAt(parentFD, base, perm)
		_ = unix.Close(parentFD)
		if oerr != nil {
			s.quota.releaseInode(1)
			return nil, errnoFor(oerr), false
		}
	default:
		s.quota.releaseInode(1)
		_ = unix.Close(parentFD)
		return nil, fuseErrNotSup, false
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	s.mu.Lock()
	id, ierr := s.internLocked(rel, true)
	s.mu.Unlock()
	if ierr != nil {
		return nil, fuseErrNoFile, false
	}
	return fuseEntryOut(id, fuseStatOf(st)), 0, false
}

func (s *fuseServer) doMkdir(parentID uint64, in []byte) ([]byte, int32, bool) {
	s.mu.Lock()
	parentRelPath, ok := s.nodeRelLocked(parentID)
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if len(in) < 8 {
		return nil, fuseErrInval, false
	}
	mode := binary.LittleEndian.Uint32(in[0:4]) & 07777 &^ (fuseSetuidBit | fuseSetgidBit)
	name := cstring(in[8:])
	rel, ok2 := childRel(parentRelPath, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	parentFD, base, err := s.rootDir.openParent(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	if qerr := s.quota.chargeInode(); qerr != nil {
		_ = unix.Close(parentFD)
		return nil, fuseErrNoFile, false
	}
	err = unix.Mkdirat(parentFD, base, mode)
	_ = unix.Close(parentFD)
	if err != nil {
		s.quota.releaseInode(1)
		return nil, errnoFor(err), false
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	s.mu.Lock()
	id, ierr := s.internLocked(rel, true)
	s.mu.Unlock()
	if ierr != nil {
		return nil, fuseErrNoFile, false
	}
	return fuseEntryOut(id, fuseStatOf(st)), 0, false
}

func (s *fuseServer) doRemove(parentID uint64, in []byte, wantDir bool) ([]byte, int32, bool) {
	s.mu.Lock()
	parentRelPath, ok := s.nodeRelLocked(parentID)
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	name := cstring(in)
	rel, ok2 := childRel(parentRelPath, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	parentFD, base, err := s.rootDir.openParent(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	st, err := statAt(parentFD, base)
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
	// Quota refunds (finding 14): the removed entry releases its inode
	// slot and its file content bytes. st was lstat'd above, before the
	// unlink, so the size is the file's last observed size (best-effort:
	// over-counting only makes the quota stricter).
	s.quota.releaseInode(1)
	s.quota.releaseFile(uint64(st.Size))
	// The path no longer resolves to the file the guest looked up:
	// invalidate the node (and the subtree for a removed directory) so a
	// stale nodeid cannot alias whatever is created at that path next
	// (finding 19).
	s.mu.Lock()
	s.invalidateSubtreeLocked(rel)
	s.mu.Unlock()
	return nil, 0, false
}

func (s *fuseServer) doRename(oldParentID uint64, in []byte, rename2 bool) ([]byte, int32, bool) {
	// Snapshot the affected paths under the lock (the I/O below runs without
	// s.mu and must not read live table state), then do the rename, then
	// re-take the lock for the bookkeeping update.
	s.mu.Lock()
	oldParentRel, ok := s.nodeRelLocked(oldParentID)
	newParentRel := ""
	if ok && len(in) >= 8 {
		newParentRel, ok = s.nodeRelLocked(binary.LittleEndian.Uint64(in[0:8]))
	}
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	nameOff := 8
	if rename2 {
		nameOff = 16
	}
	if len(in) < nameOff {
		return nil, fuseErrInval, false
	}
	oldName, rest := splitCString(in[nameOff:])
	newName, _ := splitCString(rest)
	oldRel, ok2 := childRel(oldParentRel, oldName)
	newRel, ok3 := childRel(newParentRel, newName)
	if !ok2 || !ok3 {
		return nil, fuseErrInval, false
	}
	return s.renameIO(oldRel, newRel)
}

// renameIO performs the rename syscall outside any lock and then re-homes
// the path bookkeeping under the lock (finding 19):
//  1. the node (and subtree) that previously occupied newRel is
//     invalidated — a rename overwrite means its nodeid would alias
//     the moved file;
//  2. the moved node's subtree paths are re-homed from oldRel to newRel;
//  3. open dir handles whose rel was inside the moved subtree are re-homed
//     too, so READDIR's op.rel stays accurate (READDIR additionally
//     verifies the inode).
func (s *fuseServer) renameIO(oldRel, newRel string) ([]byte, int32, bool) {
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
	s.mu.Lock()
	s.invalidateSubtreeLocked(newRel)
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
	for _, op := range s.opens {
		if op.rel == oldRel || strings.HasPrefix(op.rel+"/", prefix) {
			suffix := strings.TrimPrefix(op.rel, oldRel)
			op.rel = newRel + suffix
		}
	}
	s.mu.Unlock()
	return nil, 0, false
}

func (s *fuseServer) doLink(parentID uint64, in []byte) ([]byte, int32, bool) {
	s.mu.Lock()
	parentRelPath, ok := s.nodeRelLocked(parentID)
	oldRel := ""
	if ok && len(in) >= 8 {
		oldID := binary.LittleEndian.Uint64(in[0:8])
		oldRel, ok = s.nodeRelLocked(oldID)
	}
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if len(in) < 8 {
		return nil, fuseErrInval, false
	}
	name := cstring(in[8:])
	rel, ok2 := childRel(parentRelPath, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	oldParentFD, oldBase, err := s.rootDir.openParent(oldRel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	newParentFD, newBase, err := s.rootDir.openParent(rel)
	if err != nil {
		_ = unix.Close(oldParentFD)
		return nil, errnoFor(err), false
	}
	if qerr := s.quota.chargeInode(); qerr != nil {
		_ = unix.Close(oldParentFD)
		_ = unix.Close(newParentFD)
		return nil, fuseErrNoFile, false
	}
	err = unix.Linkat(oldParentFD, oldBase, newParentFD, newBase, 0)
	_ = unix.Close(oldParentFD)
	_ = unix.Close(newParentFD)
	if err != nil {
		s.quota.releaseInode(1)
		return nil, errnoFor(err), false
	}
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	s.mu.Lock()
	id, ierr := s.internLocked(rel, true)
	s.mu.Unlock()
	if ierr != nil {
		return nil, fuseErrNoFile, false
	}
	return fuseEntryOut(id, fuseStatOf(st)), 0, false
}

func (s *fuseServer) allocOpenLocked(rel string, file *os.File, isDir bool, st confinedStat) uint64 {
	fh := s.nextFH
	s.nextFH++
	op := &fuseOpen{file: file, rel: rel, isDir: isDir}
	if isDir {
		op.dirIno = st.Ino
		op.dirDev = st.Dev
	}
	s.opens[fh] = op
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

// fuseOpenAccessMode extracts the access mode (O_RDONLY/O_WRONLY/O_RDWR) the
// guest asked for. Values above O_RDWR (O_PATH & friends) are rejected: the
// share has no use for them and they used to silently turn into O_RDWR.
func fuseOpenAccessMode(flags uint32) (int, int32) {
	switch flags & 3 {
	case 0:
		return unix.O_RDONLY, 0
	case 1:
		return unix.O_WRONLY, 0
	case 2:
		return unix.O_RDWR, 0
	default:
		return 0, fuseErrInval
	}
}

// doOpen opens a file or directory honoring the requested access mode
// (finding 20). The fd is opened OUTSIDE s.mu; the handle is registered on
// re-acquiring the lock, re-checking the cap so concurrent opens cannot
// overshoot it.
func (s *fuseServer) doOpen(nodeid uint64, isDir bool, in []byte) ([]byte, int32, bool) {
	s.mu.Lock()
	rel, ok := s.nodeRelLocked(nodeid)
	capReached := s.openCapReachedLocked()
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if capReached {
		return nil, fuseErrMFile, false
	}
	access := unix.O_RDONLY
	if !isDir {
		if len(in) < 4 {
			return nil, fuseErrInval, false
		}
		var e int32
		access, e = fuseOpenAccessMode(binary.LittleEndian.Uint32(in[0:4]))
		if e != 0 {
			return nil, e, false
		}
	}
	var fd int
	var err error
	var st confinedStat
	if isDir {
		fd, err = s.rootDir.openRel(rel,
			unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, errnoFor(err), false
		}
	} else {
		fd, err = s.rootDir.openRel(rel, access|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, errnoFor(err), false
		}
		st, serr := statFromFD(fd)
		if serr != nil {
			_ = unix.Close(fd)
			return nil, errnoFor(serr), false
		}
		if st.isDir() {
			_ = unix.Close(fd)
			return nil, fuseErrIsDir, false
		}
	}
	f := os.NewFile(uintptr(fd), rel)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fuseErrIO, false
	}
	s.mu.Lock()
	if s.openCapReachedLocked() {
		s.mu.Unlock()
		_ = f.Close()
		return nil, fuseErrMFile, false
	}
	if isDir {
		if dst, derr := statFromFD(fd); derr == nil {
			st = dst
		}
	}
	fh := s.allocOpenLocked(rel, f, isDir, st)
	s.mu.Unlock()
	return fuseOpenOut(fh), 0, false
}

func (s *fuseServer) doCreate(parentID uint64, in []byte) ([]byte, int32, bool) {
	s.mu.Lock()
	parentRelPath, ok := s.nodeRelLocked(parentID)
	capReached := s.openCapReachedLocked()
	s.mu.Unlock()
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if capReached {
		return nil, fuseErrMFile, false
	}
	if len(in) < 16 {
		return nil, fuseErrInval, false
	}
	access, e := fuseOpenAccessMode(binary.LittleEndian.Uint32(in[0:4]))
	if e != 0 {
		return nil, e, false
	}
	mode := binary.LittleEndian.Uint32(in[4:8]) & 07777 &^ (fuseSetuidBit | fuseSetgidBit)
	name := cstring(in[16:])
	rel, ok2 := childRel(parentRelPath, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	parentFD, base, err := s.rootDir.openParent(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	if qerr := s.quota.chargeInode(); qerr != nil {
		_ = unix.Close(parentFD)
		return nil, fuseErrNoFile, false
	}
	fd, err := unix.Openat(parentFD, base,
		unix.O_CREAT|unix.O_EXCL|access|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	_ = unix.Close(parentFD)
	if err != nil {
		s.quota.releaseInode(1)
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
	s.mu.Lock()
	if s.openCapReachedLocked() {
		s.mu.Unlock()
		_ = f.Close()
		s.quota.releaseInode(1)
		return nil, fuseErrMFile, false
	}
	id, ierr := s.internLocked(rel, true)
	if ierr != nil {
		s.mu.Unlock()
		_ = f.Close()
		s.quota.releaseInode(1)
		return nil, fuseErrNoFile, false
	}
	fh := s.allocOpenLocked(rel, f, false, st)
	s.mu.Unlock()
	entry := fuseEntryOut(id, fuseStatOf(st))
	return append(entry, fuseOpenOut(fh)...), 0, false
}

func (s *fuseServer) doRelease(in []byte) ([]byte, int32, bool) {
	if len(in) < 8 {
		return nil, fuseErrInval, false
	}
	fh := binary.LittleEndian.Uint64(in[0:8])
	s.mu.Lock()
	op, ok := s.opens[fh]
	delete(s.opens, fh)
	s.mu.Unlock()
	if ok && op != nil && op.file != nil {
		// Closing outside the lock: a blocked file release must not pin
		// the whole node table (finding 21).
		_ = op.file.Close()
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
	s.mu.Lock()
	op, ok := s.opens[fh]
	s.mu.Unlock()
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
	s.mu.Lock()
	op, ok := s.opens[fh]
	s.mu.Unlock()
	if !ok || op.isDir || op.file == nil {
		return nil, fuseErrBadF, false
	}
	data := in[40 : 40+size]
	// Share quota (finding 14): charge the grow the write would cause
	// before performing it, refund if it fails. Rewrites within the
	// current file size are free.
	target := offset + int64(size)
	charged := int64(0)
	if cur, serr := statFromFD(int(op.file.Fd())); serr == nil && target > cur.Size {
		delta := target - cur.Size
		if qerr := s.quota.chargeFile(delta); qerr != nil {
			return nil, fuseErrNoSpc, false
		}
		charged = delta
	}
	n, err := op.file.WriteAt(data, offset)
	if err != nil {
		if charged > 0 {
			s.quota.releaseFile(uint64(charged))
		}
		return nil, errnoFor(err), false
	}
	if charged > 0 && int64(n) < charged {
		s.quota.releaseFile(uint64(charged - int64(n)))
	}
	out := make([]byte, 8)
	putU32(out[0:4], uint32(n))
	return out, 0, false
}

// dirEntLite is one entry ready to encode into a READDIR page: the confined
// path to intern and the dirent type. Real entries carry the d_type-derived
// type; synthetic "."/".." are always directories.
type dirEntLite struct {
	name     string
	rel      string
	fuseType uint32
}

// doReaddir serves one page of directory entries from the fd pinned at
// OPENDIR time (finding 21). Pagination is O(page): the fd's stream position
// carries over between sequential calls (and read-ahead is buffered between
// pages), so only the entries that fit in the requested byte budget are read
// — not the whole directory.
//
// Offset/cookie semantics: guest-visible positions are 0-based over the
// sequence [".", "..", <real entries>...]; each record advertises cookie =
// position+1 as the resume point. Internally the stream is indexed by RAW
// entry number (real entries only — getdents output, where "." and ".." do
// not appear); raw r sits at guest position r+2. Offset 0 (first call /
// restart) or an exact continuation of the last served page streams without
// a rewind; any other offset rewinds and skips to the requested position
// (rare: the kernel restarts directory iteration at 0 after invalidation,
// and honest drivers never seek into the middle).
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
	const dirChunkEntries = 1024
	s.mu.Lock()
	op, ok := s.opens[fh]
	var (
		opIsDir      bool
		rel          string
		dirFD        int
		dirIno       uint64
		dirDev       uint64
		startRaw     int // raw (real-entry) index to start the page at
		continueFrom bool
		withSynth    bool // page begins at the very start: emit "." and ".."
		pending      []rawDirEnt
	)
	if ok && op != nil && op.file != nil {
		opIsDir = op.isDir
		rel = op.rel
		dirFD = int(op.file.Fd())
		dirIno = op.dirIno
		dirDev = op.dirDev
		switch {
		case offset <= 0:
			startRaw, continueFrom, withSynth = 0, false, true
		case uint64(offset) == op.dirCookie:
			// Exact continuation of the last served page (or its
			// buffered read-ahead): the stream/pending is already
			// positioned at op.dirIndex.
			startRaw, continueFrom, withSynth = op.dirIndex, true, false
		default:
			// cookie C resumes at guest position C-1 = raw C-3.
			startRaw, continueFrom, withSynth = offset-3, false, false
		}
		pending = op.dirPending
	}
	s.mu.Unlock()
	if !ok || !opIsDir || dirFD < 0 {
		return nil, fuseErrBadF, false
	}
	if startRaw < 0 {
		startRaw = 0
	}
	if !continueFrom {
		// A restart (offset 0 or a seek into the middle) discards any
		// buffered read-ahead: the stream is rewound inside readDirPage.
		pending = nil
	}

	// Aliasing guard: op.rel must still resolve to the directory the
	// handle was opened on. If it was replaced (rename away + recreate,
	// typically host-side), the fd still correctly reads the ORIGINAL
	// directory — that is the dirfd-pinning guarantee — but paths derived
	// from op.rel would resolve elsewhere, so the page is served WITHOUT
	// interning node ids (ino 0 is informational in plain FUSE READDIR).
	// Renaming the directory through FUSE itself is handled by doRename
	// re-homing op.rel, so the honest guest path never hits this.
	st, err := s.rootDir.lstatRel(rel)
	if err != nil {
		return nil, errnoFor(err), false
	}
	internOK := st.Ino == dirIno && st.Dev == dirDev

	// Stream entries until we have at least enough to fill the requested
	// byte budget (a record is at least 24 bytes) or the directory ends.
	// Entries read beyond the encoded page are buffered in op.dirPending
	// for the next call, so nothing read from the stream is ever lost —
	// pagination stays O(entries served), never a full rescan.
	available := append([]rawDirEnt(nil), pending...)
	needed := size/24 + 2
	if withSynth {
		needed -= 2 // "." and ".." come out of the same budget
	}
	streamContinue := continueFrom
	for len(available) < needed {
		chunk, cerr := readDirPage(dirFD, startRaw+len(available), streamContinue, dirChunkEntries)
		// After the first refill the stream is positioned exactly where
		// it stopped, so further refills always continue.
		streamContinue = true
		if len(chunk) == 0 {
			if cerr != nil && len(available) == 0 && len(pending) == 0 {
				return nil, errnoFor(cerr), false
			}
			break
		}
		available = append(available, chunk...)
	}

	entsOut := make([]dirEntLite, 0, len(available)+2)
	if withSynth {
		// "." and ".." are synthesized so the guest sees the conventional
		// directory cursor entries; the parent lookup is confined like
		// every other path resolution.
		entsOut = append(entsOut, dirEntLite{name: ".", rel: rel, fuseType: 4})
		entsOut = append(entsOut, dirEntLite{name: "..", rel: parentRel(rel), fuseType: 4})
	}
	for _, e := range available {
		crel, okc := childRel(rel, e.Name)
		if !okc {
			continue
		}
		ft := e.FuseType
		if ft == 0 {
			// d_type unknown on this filesystem: fall back to a stat.
			cst, serr := statAt(dirFD, e.Name)
			if serr != nil {
				// Entry vanished mid-page: skip it; its position slot
				// disappears, matching POSIX readdir semantics for
				// concurrent modification.
				continue
			}
			ft = direntType(cst.Mode)
		}
		entsOut = append(entsOut, dirEntLite{name: e.Name, rel: crel, fuseType: ft})
	}

	// Guest positions: raw r sits at position r+2; when the page includes
	// the synthetic prefix, position = index within entsOut (rawBase 0).
	posBase := startRaw + 2
	if withSynth {
		posBase = 0
	}
	out, rawEncoded, ferr := s.encodeDirPage(entsOut, posBase, size, internOK)
	if ferr != 0 {
		return nil, ferr, false
	}
	// Buffer the entries read but not consumed so the next sequential
	// page continues the stream instead of re-reading (and possibly
	// losing) them.
	if rawEncoded < 0 {
		rawEncoded = 0
	}
	nextRaw := startRaw + rawEncoded
	s.mu.Lock()
	op.dirIndex = nextRaw
	op.dirCookie = uint64(nextRaw + 2) // cookie the next sequential page resumes at
	if rawEncoded < len(available) {
		op.dirPending = available[rawEncoded:]
	} else {
		op.dirPending = nil
	}
	s.mu.Unlock()
	return out, 0, false
}

// encodeDirPage turns directory entries into FUSE records, bounded by the
// requested byte size, and returns the number of REAL entries encoded
// (synthetic "."/".." records do not count against the stream position).
// posBase is the guest position of ents[0]; for pages with the synthetic
// prefix that is 0, otherwise raw+2.
//
// With internOK the records carry real node ids: each path is interned in
// the node table WITHOUT a lookup reference (READDIR does not grant lookup
// refs in the FUSE protocol), so those nodes are evictable under the table
// cap (finding 19). Without it (stale directory path, see doReaddir) the
// ino fields are 0 — plain FUSE READDIR inode numbers are informational and
// the guest cannot operate on them as nodeids.
func (s *fuseServer) encodeDirPage(ents []dirEntLite, posBase int, size int, internOK bool) ([]byte, int, int32) {
	ids := make([]uint64, len(ents))
	if internOK {
		s.mu.Lock()
		for i, e := range ents {
			id, ierr := s.internLocked(e.rel, false)
			if ierr != nil {
				// Node table full and nothing forgettable: fail the page
				// rather than return a truncated-but-successful readdir
				// whose inode numbers the guest cannot use.
				s.mu.Unlock()
				return nil, 0, fuseErrNoFile
			}
			ids[i] = id
		}
		s.mu.Unlock()
	}
	out := make([]byte, 0, size)
	realEncoded := 0
	for i, e := range ents {
		pos := posBase + i
		nameLen := len(e.name)
		recLen := (24 + nameLen + 7) &^ 7
		if len(out)+recLen > size {
			if len(out) == 0 {
				return nil, 0, fuseErrInval
			}
			return out, realEncoded, 0
		}
		rec := make([]byte, recLen)
		putU64(rec[0:8], ids[i])
		putU64(rec[8:16], uint64(pos+1))
		putU32(rec[16:20], uint32(nameLen))
		putU32(rec[20:24], e.fuseType)
		copy(rec[24:], e.name)
		out = append(out, rec...)
		if !(i < 2 && posBase == 0) {
			// Count only real entries toward the stream position; the
			// first two records of a posBase-0 page are "." and "..".
			realEncoded++
		}
	}
	return out, realEncoded, 0
}

func (s *fuseServer) doFlush(in []byte) ([]byte, int32, bool) {
	if len(in) >= 8 {
		fh := binary.LittleEndian.Uint64(in[0:8])
		s.mu.Lock()
		op, ok := s.opens[fh]
		s.mu.Unlock()
		if ok && op.file != nil {
			// Sync outside the lock (finding 21).
			_ = op.file.Sync()
		}
	}
	return nil, 0, false
}

func (s *fuseServer) doFsync(in []byte) ([]byte, int32, bool) {
	return s.doFlush(in)
}

// doStatfs reports the REAL backing-directory statfs intersected with the
// applied share caps (finding 14). Before this the server reported
// fabricated constants, so an honest guest had no way to know the share was
// filling up. When a byte cap is configured the block totals are the cap,
// not the physical device — the guest sees a filesystem that ends exactly
// where the share's quota does, and free blocks are the cap minus the
// accounted usage. Without a cap the real numbers pass through (they
// already reflect the share's files since they come from the backing
// filesystem itself).
func (s *fuseServer) doStatfs() []byte {
	out := make([]byte, 80)
	bsize := uint64(4096)
	var totalBlocks, freeBlocks, totalFiles, freeFiles uint64
	if si, err := s.rootDir.statfs(); err == nil {
		if si.BSize >= 512 {
			bsize = uint64(si.BSize)
		}
		totalBlocks, freeBlocks = si.Blocks, si.BAvail
		totalFiles, freeFiles = si.Files, si.FFree
	}
	usedBytes, usedInodes := s.quota.used()
	maxBytes, maxInodes := s.quota.caps()
	if maxBytes > 0 {
		capBlocks := maxBytes / bsize
		if totalBlocks == 0 || totalBlocks > capBlocks {
			totalBlocks = capBlocks
		}
		usedBlocks := (usedBytes + bsize - 1) / bsize
		if usedBlocks > totalBlocks {
			usedBlocks = totalBlocks
		}
		freeBlocks = totalBlocks - usedBlocks
	}
	if maxInodes > 0 {
		if totalFiles == 0 || totalFiles > maxInodes {
			totalFiles = maxInodes
		}
		if usedInodes > totalFiles {
			usedInodes = totalFiles
		}
		freeFiles = totalFiles - usedInodes
	}
	putU64(out[0:8], totalBlocks)
	putU64(out[8:16], freeBlocks)
	putU64(out[16:24], freeBlocks) // bavail
	putU64(out[24:32], totalFiles)
	putU64(out[32:40], freeFiles)
	putU32(out[40:44], uint32(bsize))
	putU32(out[44:48], 255) // namelen
	putU32(out[48:52], uint32(bsize))
	return out
}

// doDestroy clears the node table when the guest unmounts. Open handles are
// left to their RELEASEs (the kernel sends them before DESTROY); anything
// left is closed with the server.
func (s *fuseServer) doDestroy() []byte {
	s.mu.Lock()
	s.nodes = map[uint64]*fuseNode{1: {id: 1, rel: "", refs: 1}}
	s.paths = map[string]uint64{"": 1}
	s.evictables = nil
	s.mu.Unlock()
	return nil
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
	// Permission/type bits come from the real host stat: the mode's type
	// field is reconstructed for the FUSE encoding, and the permission
	// bits (including setuid/setgid/sticky, which os.FileMode's Perm()
	// drops) are reported verbatim so the guest's kernel-side
	// default_permissions checks run against the truth.
	perm := fi.rawMode & 07777
	if fi.rawMode == 0 {
		perm = uint32(fi.mode.Perm())
	}
	switch {
	case fi.mode.IsDir():
		perm |= 0040000
	case fi.mode&os.ModeSymlink != 0:
		perm |= 0120000
	case fi.mode&os.ModeNamedPipe != 0:
		perm |= 0010000
	case fi.mode&os.ModeSocket != 0:
		perm |= 0140000
	case fi.mode&os.ModeCharDevice != 0:
		perm |= 0020000
	case fi.mode&os.ModeDevice != 0:
		perm |= 0060000
	default:
		perm |= 0100000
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
	putU32(dst[60:64], perm)
	nlink := uint32(1)
	if fi.mode.IsDir() {
		nlink = 2
	}
	putU32(dst[64:68], nlink)
	// Real host uid/gid instead of fabricated 0 (finding 20). Everything
	// in the share is host-root-owned today, so this matches the old
	// fabricated values on the boot path while staying truthful for
	// anything else the operator puts in the share.
	putU32(dst[68:72], fi.uid)
	putU32(dst[72:76], fi.gid)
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
	case errors.Is(err, syscall.EBADF):
		return fuseErrBadF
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
