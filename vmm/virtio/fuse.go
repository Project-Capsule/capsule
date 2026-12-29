package virtio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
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
	fuseErrNoSpc       = 28
	fuseErrROFS        = 30
	fuseErrNameTooLong = 36
	fuseErrNotSup      = 95
	fuseErrNotPerm     = 1
)

// fuseAttrLen is sizeof(struct fuse_attr) on x86_64.
const fuseAttrLen = 88

// fuseServer implements the host side of the FUSE protocol over a local
// directory. It is pure Go and independent of the virtqueue transport so the
// encode/decode logic can be unit-tested on any host.
type fuseServer struct {
	mu     sync.Mutex
	root   string
	nodes  map[uint64]*fuseNode
	paths  map[string]uint64
	nextID uint64
	nextFH uint64
	opens  map[uint64]*fuseOpen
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
		root:   root,
		nodes:  map[uint64]*fuseNode{},
		paths:  map[string]uint64{},
		nextID: 2,
		nextFH: 1,
		opens:  map[uint64]*fuseOpen{},
	}
	s.nodes[1] = &fuseNode{id: 1, rel: ""}
	s.paths[""] = 1
	return s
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

func (s *fuseServer) fullPath(rel string) string {
	if rel == "" {
		return s.root
	}
	return filepath.Join(s.root, filepath.FromSlash(rel))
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
	full := s.fullPath(rel)
	fi, err := os.Lstat(full)
	if err != nil {
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	return fuseEntryOut(id, fi), 0, false
}

func (s *fuseServer) doGetattr(nodeid uint64) ([]byte, int32, bool) {
	n, ok := s.nodeLocked(nodeid)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	fi, err := os.Lstat(s.fullPath(n.rel))
	if err != nil {
		return nil, errnoFor(err), false
	}
	return fuseAttrOut(nodeid, fi), 0, false
}

func (s *fuseServer) doSetattr(nodeid uint64, in []byte) ([]byte, int32, bool) {
	n, ok := s.nodeLocked(nodeid)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	if len(in) < 88 {
		return nil, fuseErrInval, false
	}
	valid := binary.LittleEndian.Uint32(in[0:4])
	full := s.fullPath(n.rel)
	if valid&(1<<3) != 0 { // FATTR_SIZE
		size := int64(binary.LittleEndian.Uint64(in[16:24]))
		if err := os.Truncate(full, size); err != nil {
			return nil, errnoFor(err), false
		}
	}
	if valid&(1<<0) != 0 { // FATTR_MODE
		mode := binary.LittleEndian.Uint32(in[68:72]) & 07777
		if err := os.Chmod(full, os.FileMode(mode)); err != nil {
			return nil, errnoFor(err), false
		}
	}
	atimeNow := valid&(1<<7) != 0
	mtimeNow := valid&(1<<8) != 0
	atimeSet := valid&(1<<4) != 0 || atimeNow
	mtimeSet := valid&(1<<5) != 0 || mtimeNow
	if atimeSet || mtimeSet {
		fi, err := os.Lstat(full)
		if err != nil {
			return nil, errnoFor(err), false
		}
		atime := fi.ModTime()
		mtime := fi.ModTime()
		if atimeSet && !atimeNow {
			sec := int64(binary.LittleEndian.Uint64(in[32:40]))
			nsec := int64(binary.LittleEndian.Uint32(in[56:60]))
			atime = time.Unix(sec, nsec)
		}
		if mtimeSet && !mtimeNow {
			sec := int64(binary.LittleEndian.Uint64(in[40:48]))
			nsec := int64(binary.LittleEndian.Uint32(in[60:64]))
			mtime = time.Unix(sec, nsec)
		}
		if err := os.Chtimes(full, atime, mtime); err != nil {
			return nil, errnoFor(err), false
		}
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return nil, errnoFor(err), false
	}
	return fuseAttrOut(nodeid, fi), 0, false
}

func (s *fuseServer) doReadlink(nodeid uint64) ([]byte, int32, bool) {
	n, ok := s.nodeLocked(nodeid)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	target, err := os.Readlink(s.fullPath(n.rel))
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
	full := s.fullPath(rel)
	if err := os.Symlink(target, full); err != nil {
		return nil, errnoFor(err), false
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	return fuseEntryOut(id, fi), 0, false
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
	full := s.fullPath(rel)
	perm := os.FileMode(mode & 07777)
	switch mode & 0170000 {
	case 0100000, 0:
		f, err := os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_RDWR, perm)
		if err != nil {
			return nil, errnoFor(err), false
		}
		_ = f.Close()
	case 0010000:
		if err := syscall.Mkfifo(full, uint32(perm)); err != nil {
			return nil, errnoFor(err), false
		}
	default:
		return nil, fuseErrNotSup, false
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	return fuseEntryOut(id, fi), 0, false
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
	full := s.fullPath(rel)
	if err := os.Mkdir(full, os.FileMode(mode)); err != nil {
		return nil, errnoFor(err), false
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	return fuseEntryOut(id, fi), 0, false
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
	full := s.fullPath(rel)
	fi, err := os.Lstat(full)
	if err != nil {
		return nil, errnoFor(err), false
	}
	if wantDir && !fi.IsDir() {
		return nil, fuseErrNotDir, false
	}
	if !wantDir && fi.IsDir() {
		return nil, fuseErrIsDir, false
	}
	if err := os.Remove(full); err != nil {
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
	oldFull := s.fullPath(oldRel)
	newFull := s.fullPath(newRel)
	if err := os.Rename(oldFull, newFull); err != nil {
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
	if err := os.Link(s.fullPath(oldNode.rel), s.fullPath(rel)); err != nil {
		return nil, errnoFor(err), false
	}
	fi, err := os.Lstat(s.fullPath(rel))
	if err != nil {
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	return fuseEntryOut(id, fi), 0, false
}

func (s *fuseServer) allocOpenLocked(rel string, file *os.File, isDir bool) uint64 {
	fh := s.nextFH
	s.nextFH++
	s.opens[fh] = &fuseOpen{file: file, rel: rel, isDir: isDir}
	return fh
}

func (s *fuseServer) doOpen(nodeid uint64, isDir bool, in []byte) ([]byte, int32, bool) {
	n, ok := s.nodeLocked(nodeid)
	if !ok {
		return nil, fuseErrNoEnt, false
	}
	full := s.fullPath(n.rel)
	var f *os.File
	if isDir {
		fi, err := os.Stat(full)
		if err != nil {
			return nil, errnoFor(err), false
		}
		if !fi.IsDir() {
			return nil, fuseErrNotDir, false
		}
	} else {
		fi, err := os.Stat(full)
		if err != nil {
			return nil, errnoFor(err), false
		}
		if fi.IsDir() {
			return nil, fuseErrIsDir, false
		}
		f, err = os.OpenFile(full, os.O_RDWR, 0)
		if err != nil {
			f, err = os.OpenFile(full, os.O_RDONLY, 0)
		}
		if err != nil {
			return nil, errnoFor(err), false
		}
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
	mode := binary.LittleEndian.Uint32(in[4:8]) & 07777
	name := cstring(in[16:])
	rel, ok2 := childRel(parent.rel, name)
	if !ok2 {
		return nil, fuseErrInval, false
	}
	full := s.fullPath(rel)
	f, err := os.OpenFile(full, os.O_CREATE|os.O_EXCL|os.O_RDWR, os.FileMode(mode))
	if err != nil {
		return nil, errnoFor(err), false
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, errnoFor(err), false
	}
	id := s.internLocked(rel)
	fh := s.allocOpenLocked(rel, f, false)
	entry := fuseEntryOut(id, fi)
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
	if !ok || !op.isDir {
		return nil, fuseErrBadF, false
	}
	dirFull := s.fullPath(op.rel)
	des, err := os.ReadDir(dirFull)
	if err != nil {
		return nil, errnoFor(err), false
	}

	type dirEnt struct {
		name string
		rel  string
	}
	ents := make([]dirEnt, 0, len(des)+2)
	ents = append(ents, dirEnt{name: ".", rel: op.rel}, dirEnt{name: "..", rel: parentRel(op.rel)})
	for _, de := range des {
		rel := de.Name()
		if op.rel != "" {
			rel = op.rel + "/" + de.Name()
		}
		ents = append(ents, dirEnt{name: de.Name(), rel: rel})
	}
	if offset < 0 {
		offset = 0
	}
	out := make([]byte, 0, size)
	for i := offset; i < len(ents); i++ {
		e := ents[i]
		full := s.fullPath(e.rel)
		fi, lerr := os.Lstat(full)
		if lerr != nil {
			continue
		}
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
		putU32(rec[20:24], direntType(fi.Mode()))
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

func fillFuseAttr(dst []byte, nodeid uint64, fi os.FileInfo) {
	clear(dst[:fuseAttrLen])
	mode := uint32(fi.Mode().Perm())
	switch {
	case fi.IsDir():
		mode |= 0040000
	case fi.Mode()&os.ModeSymlink != 0:
		mode |= 0120000
	case fi.Mode()&os.ModeNamedPipe != 0:
		mode |= 0010000
	case fi.Mode()&os.ModeSocket != 0:
		mode |= 0140000
	case fi.Mode()&os.ModeCharDevice != 0:
		mode |= 0020000
	case fi.Mode()&os.ModeDevice != 0:
		mode |= 0060000
	default:
		mode |= 0100000
	}
	size := uint64(fi.Size())
	blocks := (size + 511) / 512
	mt := fi.ModTime()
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
	if fi.IsDir() {
		nlink = 2
	}
	putU32(dst[64:68], nlink)
	putU32(dst[68:72], 0) // uid
	putU32(dst[72:76], 0) // gid
	putU32(dst[76:80], 0) // rdev
	putU32(dst[80:84], 4096)
	putU32(dst[84:88], 0)
}

func fuseEntryOut(nodeid uint64, fi os.FileInfo) []byte {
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

func fuseAttrOut(nodeid uint64, fi os.FileInfo) []byte {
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
