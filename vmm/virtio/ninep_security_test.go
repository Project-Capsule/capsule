package virtio

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// p9RawClient is a minimal raw 9P2000.L wire client used to drive
// newNinePServer directly without the p9 client library. Keeping the test
// client raw lets the regression tests send the exact adversarial sequences
// a malicious guest can put on the wire.
type p9RawClient struct {
	conn net.Conn
	tag  uint16
}

func startRawNinePServer(t *testing.T, root string) (*p9RawClient, func()) {
	t.Helper()
	clientSide, serverSide := net.Pipe()
	srv := newNinePServer(root)
	done := make(chan struct{})
	go func() {
		_ = srv.Handle(serverSide, serverSide)
		close(done)
	}()
	c := &p9RawClient{conn: clientSide}
	// Do Tversion like a real guest mount so the connection has a negotiated
	// msize before any exploit request.
	rtyp, rbody, err := c.call(100, p9StrBody(nil, 65536, "9P2000.L"))
	if err != nil {
		t.Fatalf("Tversion: %v", err)
	}
	if rtyp != 101 || len(rbody) < 6 {
		t.Fatalf("Rversion type=%d body=%x", rtyp, rbody)
	}
	return c, func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

func (c *p9RawClient) call(typ byte, body []byte) (byte, []byte, error) {
	c.tag++
	msg := make([]byte, 7+len(body))
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	msg[4] = typ
	binary.LittleEndian.PutUint16(msg[5:7], c.tag)
	copy(msg[7:], body)
	_ = c.conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.conn.Write(msg); err != nil {
		return 0, nil, err
	}
	var szBuf [4]byte
	if _, err := io.ReadFull(c.conn, szBuf[:]); err != nil {
		return 0, nil, err
	}
	sz := binary.LittleEndian.Uint32(szBuf[:])
	if sz < 7 || sz > 4<<20 {
		return 0, nil, fmt.Errorf("bad reply size %d", sz)
	}
	rest := make([]byte, sz-4)
	if _, err := io.ReadFull(c.conn, rest); err != nil {
		return 0, nil, err
	}
	return rest[0], rest[3:], nil
}

func p9StrBody(prefix []byte, u32 uint32, s string) []byte {
	b := make([]byte, 0, len(prefix)+4+2+len(s))
	b = append(b, prefix...)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], u32)
	b = append(b, tmp[:]...)
	return p9AppendString(b, s)
}

func p9AppendString(b []byte, s string) []byte {
	var l [2]byte
	binary.LittleEndian.PutUint16(l[:], uint16(len(s)))
	b = append(b, l[:]...)
	return append(b, []byte(s)...)
}

func (c *p9RawClient) attach(t *testing.T, fid uint32) {
	t.Helper()
	body := make([]byte, 0, 18)
	var tmp [8]byte
	binary.LittleEndian.PutUint32(tmp[0:4], fid)
	binary.LittleEndian.PutUint32(tmp[4:8], 0xffffffff) // NOFID
	body = append(body, tmp[:8]...)
	body = p9AppendString(body, "")
	body = p9AppendString(body, "")
	binary.LittleEndian.PutUint32(tmp[0:4], 0)
	body = append(body, tmp[0:4]...)
	rtyp, rbody, err := c.call(104, body)
	if err != nil {
		t.Fatalf("Tattach: %v", err)
	}
	if rtyp != 105 {
		t.Fatalf("Tattach reply type=%d body=%x", rtyp, rbody)
	}
}

func (c *p9RawClient) rlerrorErrno(rtyp byte, rbody []byte) (uint32, bool) {
	if rtyp == 7 && len(rbody) >= 4 {
		return binary.LittleEndian.Uint32(rbody[0:4]), true
	}
	return 0, false
}

func TestNinePSymlinkEscapeConfirmation(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "target")
	const sentinel = "host target must remain intact"
	if err := os.WriteFile(target, []byte(sentinel), 0o644); err != nil {
		t.Fatal(err)
	}

	c, stop := startRawNinePServer(t, root)
	defer stop()
	c.attach(t, 1)

	// Tsymlink in the share pointing at an absolute host path outside it.
	body := make([]byte, 4)
	binary.LittleEndian.PutUint32(body[0:4], 1) // root dir fid
	body = p9AppendString(body, "evil")
	body = p9AppendString(body, target)
	var gid [4]byte
	body = append(body, gid[:]...)
	rtyp, rbody, err := c.call(16, body)
	if err != nil {
		t.Fatalf("Tsymlink: %v", err)
	}
	if rtyp != 17 {
		t.Logf("Tsymlink result: type=%d body=%x", rtyp, rbody)
	}

	// Twalk root -> evil yields a fid whose path is the symlink itself.
	walk := make([]byte, 10)
	binary.LittleEndian.PutUint32(walk[0:4], 1) // fid
	binary.LittleEndian.PutUint32(walk[4:8], 2) // newfid
	binary.LittleEndian.PutUint16(walk[8:10], 1)
	walk = p9AppendString(walk, "evil")
	rtyp, rbody, err = c.call(110, walk)
	if err != nil {
		t.Fatalf("Twalk: %v", err)
	}
	if rtyp != 111 {
		t.Fatalf("Twalk failed: type=%d body=%x", rtyp, rbody[0:min(4, len(rbody))])
	}
	if len(rbody) < 2 || binary.LittleEndian.Uint16(rbody[0:2]) != 1 {
		t.Fatalf("Twalk returned no qid: %x", rbody)
	}

	// Tsetattr(fid=2, size=0) used to follow the symlink and truncate the
	// host target. Record the wire result honestly; the regression
	// assertion below checks the observable security property (host target
	// untouched AND the request fails).
	setattr := make([]byte, 0, 60)
	var b [8]byte
	binary.LittleEndian.PutUint32(b[0:4], 2) // fid
	binary.LittleEndian.PutUint32(b[4:8], 8) // valid = SETATTR_SIZE
	setattr = append(setattr, b[:]...)
	// mode, uid, gid = 0
	setattr = append(setattr, make([]byte, 12)...)
	// size = 0
	setattr = append(setattr, make([]byte, 8)...)
	// atime/mtime sec/nsec = 0
	setattr = append(setattr, make([]byte, 32)...)
	if len(setattr) != 60 {
		t.Fatalf("test bug: setattr body len = %d", len(setattr))
	}
	rtyp, rbody, err = c.call(26, setattr)
	if err != nil {
		t.Fatalf("Tsetattr: %v", err)
	}
	setattrErrno, setattrFailed := c.rlerrorErrno(rtyp, rbody)

	got, readErr := os.ReadFile(target)
	if readErr != nil {
		t.Fatalf("read host target after Tsetattr: %v", readErr)
	}
	truncated := string(got) != sentinel

	// Txattrcreate on the symlink fid, then Twrite values, then Tclunk
	// (which commits the xattr in the p9 server).
	xattrName := "user.capsule_escape_test"
	xattr := make([]byte, 4)
	binary.LittleEndian.PutUint32(xattr[0:4], 2) // symlink fid
	xattr = p9AppendString(xattr, xattrName)
	binary.LittleEndian.PutUint64(b[0:8], 3) // attr size
	xattr = append(xattr, b[:]...)
	binary.LittleEndian.PutUint32(b[0:4], 0) // flags
	xattr = append(xattr, b[0:4]...)
	xattrCreateType, xattrCreateBody, err := c.call(32, xattr)
	if err != nil {
		t.Fatalf("Txattrcreate: %v", err)
	}
	write := make([]byte, 4+8+4+3)
	binary.LittleEndian.PutUint32(write[0:4], 2) // fid
	// offset 0
	binary.LittleEndian.PutUint32(write[12:16], 3)
	copy(write[16:], "abc")
	xattrWriteType, xattrWriteBody, err := c.call(118, write)
	if err != nil {
		t.Fatalf("Twrite: %v", err)
	}
	clunk := make([]byte, 4)
	binary.LittleEndian.PutUint32(clunk, 2)
	xattrClunkType, xattrClunkBody, err := c.call(120, clunk)
	if err != nil {
		t.Fatalf("Tclunk: %v", err)
	}
	targetHasXattr := false
	if xb, xerr := getxattrPath(target, xattrName); xerr == nil && string(xb) == "abc" {
		targetHasXattr = true
	}

	t.Logf("CONFIRMATION setattr: reply type=%d errno=%d failed=%v target_truncated=%v target=%q",
		rtyp, setattrErrno, setattrFailed, truncated, got)
	t.Logf("CONFIRMATION xattr: create(type=%d errno=%d) write(type=%d errno=%d) clunk(type=%d errno=%d) target_has_xattr=%v",
		xattrCreateType, errnoOf(c, xattrCreateType, xattrCreateBody),
		xattrWriteType, errnoOf(c, xattrWriteType, xattrWriteBody),
		xattrClunkType, errnoOf(c, xattrClunkType, xattrClunkBody),
		targetHasXattr)

	if truncated || targetHasXattr {
		t.Fatalf("9p symlink escape confirmed: host target truncated=%v xattr=%v", truncated, targetHasXattr)
	}
	if !setattrFailed {
		t.Fatalf("Tsetattr on symlink fid succeeded (reply type %d); expected an error", rtyp)
	}
}

func errnoOf(c *p9RawClient, typ byte, body []byte) uint32 {
	if e, ok := c.rlerrorErrno(typ, body); ok {
		return e
	}
	return 0
}

// TestNinePAttachDoesNotTouchProcessUmask boots the 9p backend through the
// same newNinePServer path the virtio adapter uses, issues Tattach, and
// verifies the process umask is unchanged. The old localfs backend called
// umask(0) process-wide on every attach.
func TestNinePAttachDoesNotTouchProcessUmask(t *testing.T) {
	root := t.TempDir()
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)

	c, stop := startRawNinePServer(t, root)
	defer stop()
	c.attach(t, 1)

	// Probe the current mask by setting and restoring it.
	probe := syscall.Umask(0)
	syscall.Umask(probe)
	if probe != 0o077 {
		t.Fatalf("process umask after 9p Tattach = %#o, want 0o077", probe)
	}
}

func TestNinePConfinedBackendBasicOps(t *testing.T) {
	root := t.TempDir()
	c, stop := startRawNinePServer(t, root)
	defer stop()
	c.attach(t, 1)

	// Clone root fid 1 -> fid 2 for create.
	walkClone := make([]byte, 10)
	binary.LittleEndian.PutUint32(walkClone[0:4], 1)
	binary.LittleEndian.PutUint32(walkClone[4:8], 2)
	rtyp, rbody, err := c.call(110, walkClone)
	if err != nil || rtyp != 111 {
		t.Fatalf("Twalk clone: type=%d err=%v body=%x", rtyp, err, rbody)
	}

	// Tlcreate fid=2 "f.txt" flags=O_RDWR(2) mode=0644 gid=0.
	create := make([]byte, 4)
	binary.LittleEndian.PutUint32(create[0:4], 2)
	create = p9AppendString(create, "f.txt")
	var b4 [4]byte
	binary.LittleEndian.PutUint32(b4[:], 2)
	create = append(create, b4[:]...)
	binary.LittleEndian.PutUint32(b4[:], 0o644)
	create = append(create, b4[:]...)
	create = append(create, make([]byte, 4)...)
	rtyp, rbody, err = c.call(14, create)
	if err != nil || rtyp != 15 {
		t.Fatalf("Tlcreate: type=%d err=%v body=%x", rtyp, err, rbody)
	}

	// Twrite "hello".
	write := make([]byte, 16)
	binary.LittleEndian.PutUint32(write[0:4], 2)
	binary.LittleEndian.PutUint32(write[12:16], 5)
	write = append(write, []byte("hello")...)
	rtyp, rbody, err = c.call(118, write)
	if err != nil || rtyp != 119 || len(rbody) < 4 || binary.LittleEndian.Uint32(rbody[0:4]) != 5 {
		t.Fatalf("Twrite: type=%d err=%v body=%x", rtyp, err, rbody)
	}

	// Tread back.
	read := make([]byte, 16)
	binary.LittleEndian.PutUint32(read[0:4], 2)
	binary.LittleEndian.PutUint32(read[12:16], 5)
	rtyp, rbody, err = c.call(116, read)
	if err != nil || rtyp != 117 || len(rbody) < 9 || string(rbody[4:9]) != "hello" {
		t.Fatalf("Tread: type=%d err=%v body=%x", rtyp, err, rbody)
	}

	// Clunk created fid.
	clunk := make([]byte, 4)
	binary.LittleEndian.PutUint32(clunk, 2)
	if rtyp, rbody, err = c.call(120, clunk); err != nil || rtyp != 121 {
		t.Fatalf("Tclunk fid2: type=%d err=%v body=%x", rtyp, err, rbody)
	}

	// Walk root -> f.txt on fid 3 and truncate to 3 bytes via Tsetattr.
	walkFile := make([]byte, 10)
	binary.LittleEndian.PutUint32(walkFile[0:4], 1)
	binary.LittleEndian.PutUint32(walkFile[4:8], 3)
	binary.LittleEndian.PutUint16(walkFile[8:10], 1)
	walkFile = p9AppendString(walkFile, "f.txt")
	if rtyp, rbody, err = c.call(110, walkFile); err != nil || rtyp != 111 {
		t.Fatalf("Twalk f.txt: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	setattr := make([]byte, 0, 60)
	binary.LittleEndian.PutUint32(b4[:], 3)
	setattr = append(setattr, b4[:]...)
	binary.LittleEndian.PutUint32(b4[:], 8) // size
	setattr = append(setattr, b4[:]...)
	setattr = append(setattr, make([]byte, 12)...)
	var b8 [8]byte
	binary.LittleEndian.PutUint64(b8[:], 3)
	setattr = append(setattr, b8[:]...)
	setattr = append(setattr, make([]byte, 32)...)
	if rtyp, rbody, err = c.call(26, setattr); err != nil || rtyp != 27 {
		t.Fatalf("Tsetattr size=3: type=%d err=%v body=%x", rtyp, err, rbody)
	}

	// Mkdir + Tsymlink + Treadlink + Trenameat + Tunlinkat.
	mkdir := make([]byte, 4)
	binary.LittleEndian.PutUint32(mkdir[0:4], 1)
	mkdir = p9AppendString(mkdir, "sub")
	binary.LittleEndian.PutUint32(b4[:], 0o755)
	mkdir = append(mkdir, b4[:]...)
	mkdir = append(mkdir, make([]byte, 4)...)
	if rtyp, rbody, err = c.call(72, mkdir); err != nil || rtyp != 73 {
		t.Fatalf("Tmkdir: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	sym := make([]byte, 4)
	binary.LittleEndian.PutUint32(sym[0:4], 1)
	sym = p9AppendString(sym, "link")
	sym = p9AppendString(sym, "f.txt")
	sym = append(sym, make([]byte, 4)...)
	if rtyp, rbody, err = c.call(16, sym); err != nil || rtyp != 17 {
		t.Fatalf("Tsymlink internal: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	walkLink := make([]byte, 10)
	binary.LittleEndian.PutUint32(walkLink[0:4], 1)
	binary.LittleEndian.PutUint32(walkLink[4:8], 4)
	binary.LittleEndian.PutUint16(walkLink[8:10], 1)
	walkLink = p9AppendString(walkLink, "link")
	if rtyp, rbody, err = c.call(110, walkLink); err != nil || rtyp != 111 {
		t.Fatalf("Twalk link: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	rl := make([]byte, 4)
	binary.LittleEndian.PutUint32(rl, 4)
	rtyp, rbody, err = c.call(22, rl)
	if err != nil || rtyp != 23 || len(rbody) < 2 {
		t.Fatalf("Treadlink: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	if l := binary.LittleEndian.Uint16(rbody[:2]); int(l) != len("f.txt") || string(rbody[2:2+l]) != "f.txt" {
		t.Fatalf("Treadlink body=%x", rbody)
	}
	rename := make([]byte, 4)
	binary.LittleEndian.PutUint32(rename[0:4], 1)
	rename = p9AppendString(rename, "f.txt")
	binary.LittleEndian.PutUint32(b4[:], 1)
	rename = append(rename, b4[:]...)
	rename = p9AppendString(rename, "g.txt")
	if rtyp, rbody, err = c.call(74, rename); err != nil || rtyp != 75 {
		t.Fatalf("Trenameat: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	unlink := make([]byte, 4)
	binary.LittleEndian.PutUint32(unlink[0:4], 1)
	unlink = p9AppendString(unlink, "g.txt")
	unlink = append(unlink, make([]byte, 4)...)
	if rtyp, rbody, err = c.call(76, unlink); err != nil || rtyp != 77 {
		t.Fatalf("Tunlinkat: type=%d err=%v body=%x", rtyp, err, rbody)
	}

	if _, statErr := os.Stat(filepath.Join(root, "sub")); statErr != nil {
		t.Fatalf("mkdir did not create sub: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(root, "g.txt")); statErr == nil {
		t.Fatalf("unlinkat did not remove g.txt")
	}
	_ = rl
}

func getxattrPath(path, attr string) ([]byte, error) {
	sz, err := unix.Getxattr(path, attr, nil)
	if err != nil {
		return nil, err
	}
	if sz == 0 {
		return nil, nil
	}
	buf := make([]byte, sz)
	sz, err = unix.Getxattr(path, attr, buf)
	if err != nil {
		return nil, err
	}
	return buf[:sz], nil
}

var _ = io.EOF

func startRawNinePServerWithLimits(t *testing.T, root string, maxFids, maxOpen int) (*p9RawClient, func()) {
	t.Helper()
	clientSide, serverSide := net.Pipe()
	srv := newNinePServerWithLimits(root, maxFids, maxOpen)
	done := make(chan struct{})
	go func() {
		_ = srv.Handle(serverSide, serverSide)
		close(done)
	}()
	c := &p9RawClient{conn: clientSide}
	rtyp, _, err := c.call(100, p9StrBody(nil, 65536, "9P2000.L"))
	if err != nil || rtyp != 101 {
		t.Fatalf("Tversion: type=%d err=%v", rtyp, err)
	}
	return c, func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

func ninePSetupQueue(mem []byte, dev *NinePDevice) {
	const descAddr = 0x1000
	const availAddr = 0x2000
	const usedAddr = 0x3000
	q := dev.Queues()[0]
	q.DescAddr, q.AvailAddr, q.UsedAddr = descAddr, availAddr, usedAddr
	q.Size = 8
	q.Ready = true
	q.InitIndices()
}

func TestNinePOversizedRequestRejectedBeforeAllocation(t *testing.T) {
	root := t.TempDir()
	mem := make([]byte, 0x40000)
	dev := NewNinePDevice(SliceMemory(mem), "tag", root, 0, 0)
	dev.Activate()
	defer dev.Close()
	ninePSetupQueue(mem, dev)

	const descAddr, availAddr, usedAddr = 0x1000, 0x2000, 0x3000
	const reqAddr, repAddr = 0x10000, 0x20000
	// Guest header prefix in memory so the device can parse the tag for its
	// Rlerror reply without copying the 64 MiB descriptor payload.
	mem[reqAddr+4] = 100 // Tversion
	binary.LittleEndian.PutUint16(mem[reqAddr+5:], 0x1234)
	// Descriptor 0 claims 64 MiB readable pointing into our 256 KiB memory.
	binary.LittleEndian.PutUint64(mem[descAddr:], reqAddr)
	binary.LittleEndian.PutUint32(mem[descAddr+8:], 64<<20)
	binary.LittleEndian.PutUint16(mem[descAddr+12:], DescFlagNext)
	binary.LittleEndian.PutUint16(mem[descAddr+14:], 1)
	binary.LittleEndian.PutUint64(mem[descAddr+16:], repAddr)
	binary.LittleEndian.PutUint32(mem[descAddr+24:], 4096)
	binary.LittleEndian.PutUint16(mem[descAddr+28:], DescFlagWrite)
	binary.LittleEndian.PutUint16(mem[descAddr+30:], 0)
	binary.LittleEndian.PutUint16(mem[availAddr+4:], 0)
	binary.LittleEndian.PutUint16(mem[availAddr+2:], 1)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	dev.Notify(0)
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated >= 8<<20 {
		t.Fatalf("oversized 9p request allocated %d bytes; must be rejected before copying", allocated)
	}
	if used := binary.LittleEndian.Uint16(mem[usedAddr+2:]); used != 1 {
		t.Fatalf("used idx = %d, want 1", used)
	}
	usedLen := binary.LittleEndian.Uint32(mem[usedAddr+8:])
	if usedLen != 11 {
		t.Fatalf("used len = %d, want 11-byte Rlerror", usedLen)
	}
	reply := mem[repAddr : repAddr+usedLen]
	if reply[4] != 7 {
		t.Fatalf("reply type = %d, want Rlerror(7)", reply[4])
	}
	if tag := binary.LittleEndian.Uint16(reply[5:7]); tag != 0x1234 {
		t.Fatalf("Rlerror tag = %#x, want 0x1234", tag)
	}
	if errno := binary.LittleEndian.Uint32(reply[7:11]); errno != 90 { // EMSGSIZE
		t.Fatalf("Rlerror errno = %d, want EMSGSIZE(90)", errno)
	}
}

func TestNinePNegotiatedMsizeRejectsOversizedRequest(t *testing.T) {
	root := t.TempDir()
	mem := make([]byte, 0x40000)
	dev := NewNinePDevice(SliceMemory(mem), "tag", root, 0, 0)
	dev.Activate()
	defer dev.Close()
	ninePSetupQueue(mem, dev)

	const descAddr, availAddr, usedAddr = 0x1000, 0x2000, 0x3000
	const reqAddr, repAddr = 0x10000, 0x20000

	// First request: Tversion with msize=4096.
	version := "9P2000.L"
	verLen := 4 + 1 + 2 + 4 + 2 + len(version)
	ver := make([]byte, verLen)
	binary.LittleEndian.PutUint32(ver[0:4], uint32(verLen))
	ver[4] = 100
	binary.LittleEndian.PutUint16(ver[5:7], 1)
	binary.LittleEndian.PutUint32(ver[7:11], 4096)
	binary.LittleEndian.PutUint16(ver[11:13], uint16(len(version)))
	copy(ver[13:], version)
	copy(mem[reqAddr:], ver)
	binary.LittleEndian.PutUint64(mem[descAddr:], reqAddr)
	binary.LittleEndian.PutUint32(mem[descAddr+8:], uint32(len(ver)))
	binary.LittleEndian.PutUint16(mem[descAddr+12:], DescFlagNext)
	binary.LittleEndian.PutUint16(mem[descAddr+14:], 1)
	binary.LittleEndian.PutUint64(mem[descAddr+16:], repAddr)
	binary.LittleEndian.PutUint32(mem[descAddr+24:], 4096)
	binary.LittleEndian.PutUint16(mem[descAddr+28:], DescFlagWrite)
	binary.LittleEndian.PutUint16(mem[descAddr+30:], 0)
	binary.LittleEndian.PutUint16(mem[availAddr+4:], 0)
	binary.LittleEndian.PutUint16(mem[availAddr+2:], 1)
	dev.Notify(0)
	deadline := time.Now().Add(2 * time.Second)
	for {
		dev.mu.Lock()
		used := binary.LittleEndian.Uint16(mem[usedAddr+2:])
		dev.mu.Unlock()
		if used != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for Rversion")
		}
		time.Sleep(time.Millisecond)
	}
	dev.mu.Lock()
	firstUsedLen := binary.LittleEndian.Uint32(mem[usedAddr+8:])
	firstReply := append([]byte(nil), mem[repAddr:repAddr+firstUsedLen]...)
	dev.mu.Unlock()
	if firstReply[4] != 101 {
		t.Fatalf("expected Rversion, got type=%d", firstReply[4])
	}

	// Second request: 8192 readable bytes exceeds negotiated msize 4096.
	const req2Addr, rep2Addr = 0x12000, 0x24000
	binary.LittleEndian.PutUint32(mem[req2Addr:], 8192)
	mem[req2Addr+4] = 100
	binary.LittleEndian.PutUint16(mem[req2Addr+5:], 0x3344)
	const desc2 = descAddr + 32
	const desc3 = descAddr + 48
	binary.LittleEndian.PutUint64(mem[desc2:], req2Addr)
	binary.LittleEndian.PutUint32(mem[desc2+8:], 8192)
	binary.LittleEndian.PutUint16(mem[desc2+12:], DescFlagNext)
	binary.LittleEndian.PutUint16(mem[desc2+14:], 3)
	binary.LittleEndian.PutUint64(mem[desc3:], rep2Addr)
	binary.LittleEndian.PutUint32(mem[desc3+8:], 4096)
	binary.LittleEndian.PutUint16(mem[desc3+12:], DescFlagWrite)
	binary.LittleEndian.PutUint16(mem[desc3+14:], 0)
	binary.LittleEndian.PutUint16(mem[availAddr+4+2:], 2)
	binary.LittleEndian.PutUint16(mem[availAddr+2:], 2)
	dev.Notify(0)
	if used := binary.LittleEndian.Uint16(mem[usedAddr+2:]); used != 2 {
		t.Fatalf("used idx = %d, want 2", used)
	}
	reply2 := mem[rep2Addr : rep2Addr+11]
	if reply2[4] != 7 || binary.LittleEndian.Uint32(reply2[7:11]) != 90 {
		t.Fatalf("oversized request reply type=%d errno=%d, want Rlerror/EMSGSIZE", reply2[4], binary.LittleEndian.Uint32(reply2[7:11]))
	}
	if tag := binary.LittleEndian.Uint16(reply2[5:7]); tag != 0x3344 {
		t.Fatalf("tag = %#x, want 0x3344", tag)
	}
}

func TestNinePQueueByteCapRejectsNewRequest(t *testing.T) {
	root := t.TempDir()
	mem := make([]byte, 0x40000)
	dev := NewNinePDevice(SliceMemory(mem), "tag", root, 0, 0)
	dev.Activate()
	defer dev.Close()
	dev.maxQueuedBytes = 4 // smaller than the minimal 9p message
	ninePSetupQueue(mem, dev)

	const descAddr, availAddr, usedAddr = 0x1000, 0x2000, 0x3000
	const reqAddr, repAddr = 0x10000, 0x20000
	req := make([]byte, 13)
	binary.LittleEndian.PutUint32(req[0:4], 13)
	req[4] = 100
	binary.LittleEndian.PutUint16(req[5:7], 0x7788)
	copy(mem[reqAddr:], req)
	binary.LittleEndian.PutUint64(mem[descAddr:], reqAddr)
	binary.LittleEndian.PutUint32(mem[descAddr+8:], uint32(len(req)))
	binary.LittleEndian.PutUint16(mem[descAddr+12:], DescFlagNext)
	binary.LittleEndian.PutUint16(mem[descAddr+14:], 1)
	binary.LittleEndian.PutUint64(mem[descAddr+16:], repAddr)
	binary.LittleEndian.PutUint32(mem[descAddr+24:], 4096)
	binary.LittleEndian.PutUint16(mem[descAddr+28:], DescFlagWrite)
	binary.LittleEndian.PutUint16(mem[availAddr+4:], 0)
	binary.LittleEndian.PutUint16(mem[availAddr+2:], 1)
	dev.Notify(0)

	usedLen := binary.LittleEndian.Uint32(mem[usedAddr+8:])
	if usedLen != 11 {
		t.Fatalf("used len = %d, want 11-byte Rlerror", usedLen)
	}
	reply := mem[repAddr : repAddr+usedLen]
	if reply[4] != 7 {
		t.Fatalf("reply type = %d, want Rlerror", reply[4])
	}
	if errno := binary.LittleEndian.Uint32(reply[7:11]); errno != 11 { // EAGAIN
		t.Fatalf("Rlerror errno = %d, want EAGAIN(11)", errno)
	}
}

func (c *p9RawClient) twalk(t *testing.T, fid, newfid uint32, names ...string) (byte, []byte, error) {
	t.Helper()
	body := make([]byte, 10)
	binary.LittleEndian.PutUint32(body[0:4], fid)
	binary.LittleEndian.PutUint32(body[4:8], newfid)
	binary.LittleEndian.PutUint16(body[8:10], uint16(len(names)))
	for _, n := range names {
		body = p9AppendString(body, n)
	}
	return c.call(110, body)
}

func (c *p9RawClient) tclunk(t *testing.T, fid uint32) (byte, []byte, error) {
	t.Helper()
	body := make([]byte, 4)
	binary.LittleEndian.PutUint32(body, fid)
	return c.call(120, body)
}

func (c *p9RawClient) tlopen(t *testing.T, fid uint32) (byte, []byte, error) {
	t.Helper()
	body := make([]byte, 8)
	binary.LittleEndian.PutUint32(body[0:4], fid)
	return c.call(12, body)
}

func TestNinePFidCapReturnsENFILE(t *testing.T) {
	const maxFids = 4
	root := t.TempDir()
	c, stop := startRawNinePServerWithLimits(t, root, maxFids, 16)
	defer stop()
	c.attach(t, 1) // live fid #1
	for fid := uint32(2); fid <= maxFids; fid++ {
		rtyp, rbody, err := c.twalk(t, 1, fid)
		if err != nil || rtyp != 111 {
			t.Fatalf("clone to fid %d: type=%d err=%v body=%x", fid, rtyp, err, rbody)
		}
	}
	// Next clone exceeds the per-connection fid cap.
	rtyp, rbody, err := c.twalk(t, 1, maxFids+1)
	if err != nil {
		t.Fatalf("Twalk over cap: %v", err)
	}
	if errno, ok := c.rlerrorErrno(rtyp, rbody); !ok || errno != 23 { // ENFILE
		t.Fatalf("Twalk over fid cap: type=%d errno=%d ok=%v, want Rlerror ENFILE(23)", rtyp, errno, ok)
	}
	// Clunking one fid frees a slot.
	if rtyp, rbody, err = c.tclunk(t, 2); err != nil || rtyp != 121 {
		t.Fatalf("Tclunk: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	rtyp, rbody, err = c.twalk(t, 1, maxFids+1)
	if err != nil || rtyp != 111 {
		t.Fatalf("Twalk after clunk: type=%d err=%v body=%x", rtyp, err, rbody)
	}
}

func TestNinePOpenFileCapReturnsEMFILE(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, stop := startRawNinePServerWithLimits(t, root, 16, 2)
	defer stop()
	c.attach(t, 1)
	// Walk root to three separate fids for the same file.
	for fid := uint32(2); fid <= 4; fid++ {
		rtyp, rbody, err := c.twalk(t, 1, fid, "f.txt")
		if err != nil || rtyp != 111 {
			t.Fatalf("walk f.txt to fid %d: type=%d err=%v body=%x", fid, rtyp, err, rbody)
		}
	}
	if rtyp, rbody, err := c.tlopen(t, 2); err != nil || rtyp != 13 {
		t.Fatalf("Tlopen fid2: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	if rtyp, rbody, err := c.tlopen(t, 3); err != nil || rtyp != 13 {
		t.Fatalf("Tlopen fid3: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	rtyp, rbody, err := c.tlopen(t, 4)
	if err != nil {
		t.Fatalf("Tlopen fid4: %v", err)
	}
	if errno, ok := c.rlerrorErrno(rtyp, rbody); !ok || errno != 24 { // EMFILE
		t.Fatalf("Tlopen over open cap: type=%d errno=%d ok=%v, want Rlerror EMFILE(24)", rtyp, errno, ok)
	}
	// Clunking an open fid releases its host fd slot; the next open succeeds.
	if rtyp, rbody, err = c.tclunk(t, 2); err != nil || rtyp != 121 {
		t.Fatalf("Tclunk fid2: type=%d err=%v body=%x", rtyp, err, rbody)
	}
	if rtyp, rbody, err = c.tlopen(t, 4); err != nil || rtyp != 13 {
		t.Fatalf("Tlopen fid4 after clunk: type=%d err=%v body=%x", rtyp, err, rbody)
	}
}

// rgetattrFields parses the fields of an Rgetattr body (after the reply
// type/tag have been stripped): valid(8) qid(13) mode(4) uid(4) gid(4)
// nlink(8) rdev(8) size(8) atimesec(8) atimens(8) mtimesec(8) mtimens(8)...
type rgetattrFields struct {
	Mode      uint32
	UID       uint32
	Size      uint64
	MTimeSec  uint64
	MTimeNSec uint64
}

func parseRgetattr(t *testing.T, rtyp byte, rbody []byte) rgetattrFields {
	t.Helper()
	if rtyp == 7 {
		t.Fatalf("Tgetattr returned Rlerror errno=%d", binary.LittleEndian.Uint32(rbody[0:4]))
	}
	if rtyp != 25 { // Rgetattr (DotL message type)
		t.Fatalf("Tgetattr reply type=%d body=%x", rtyp, rbody)
	}
	if len(rbody) < 21+4 {
		t.Fatalf("short Rgetattr: %d bytes", len(rbody))
	}
	return rgetattrFields{
		Mode:      binary.LittleEndian.Uint32(rbody[21:25]),
		UID:       binary.LittleEndian.Uint32(rbody[25:29]),
		Size:      binary.LittleEndian.Uint64(rbody[49:57]),
		MTimeSec:  binary.LittleEndian.Uint64(rbody[89:97]),
		MTimeNSec: binary.LittleEndian.Uint64(rbody[97:105]),
	}
}

func ninePGetattrPath(t *testing.T, c *p9RawClient, name string) rgetattrFields {
	t.Helper()
	rtyp, _, err := c.twalk(t, 1, 2, name)
	if err != nil || rtyp != 111 {
		t.Fatalf("walk %s: type=%d err=%v", name, rtyp, err)
	}
	body := make([]byte, 12)
	binary.LittleEndian.PutUint32(body[0:4], 2)      // fid
	binary.LittleEndian.PutUint64(body[4:12], 0x2ff) // request mask: mode/uid/gid/nlink/rdev/size/atime/mtime/ctime
	rtyp, rbody, err := c.call(24, body)             // Tgetattr (DotL message type)
	if err != nil {
		t.Fatalf("Tgetattr %s: %v", name, err)
	}
	f := parseRgetattr(t, rtyp, rbody)
	// Clunk the walk fid so the test can be re-run per path.
	if rtyp, rbody, err = c.tclunk(t, 2); err != nil || rtyp != 121 {
		t.Fatalf("Tclunk after getattr %s: type=%d err=%v body=%x", name, rtyp, err, rbody)
	}
	return f
}

// TestNinePGetattrSymlinkIsLstatOnly pins the follow-up-review residual:
// getattr on a guest-planted symlink must be lstat of the link itself, never
// a stat of the host target it points at. Before the confinement backend the
// stat path resolved the final component with follow semantics, so a share
// symlink to e.g. /etc/shadow leaked the target's existence, size, mode,
// uid/gid and mtime through Tgetattr. Contents stay unreadable either way;
// this test pins the metadata boundary.
func TestNinePGetattrSymlinkIsLstatOnly(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	// Case 1: absolute link to a sensitive host path outside the share.
	const shadowPath = "/etc/shadow"
	shadow := filepath.Join(root, "shadowlink")
	if err := os.Symlink(shadowPath, shadow); err != nil {
		t.Fatal(err)
	}

	// Case 2: link to an existing file with a distinctive mode/mtime. The
	// target is empty (size 0), chmod 0600 and stamped with a fixed mtime —
	// none of which may appear in the link's getattr reply.
	target := filepath.Join(outside, "secret0600")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	distinct := time.Unix(1700000000, 123456789)
	if err := os.Chtimes(target, distinct, distinct); err != nil {
		t.Fatal(err)
	}
	var hostTarget unix.Stat_t
	if err := unix.Lstat(target, &hostTarget); err != nil {
		t.Fatal(err)
	}
	var hostShadow unix.Stat_t
	haveShadowTarget := unix.Lstat(shadowPath, &hostShadow) == nil

	link := filepath.Join(root, "leakme")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	c, stop := startRawNinePServer(t, root)
	defer stop()
	c.attach(t, 1)

	for _, tc := range []struct {
		name   string
		linkTo string
	}{
		{name: "leakme", linkTo: target},
		{name: "shadowlink", linkTo: shadowPath},
	} {
		got := ninePGetattrPath(t, c, tc.name)

		// The reply must describe the symlink itself.
		if got.Mode&0o170000 != 0o120000 {
			t.Errorf("%s: getattr mode %o lacks the symlink bit (target stat followed?)", tc.name, got.Mode)
		}
		if got.Size != uint64(len(tc.linkTo)) {
			t.Errorf("%s: getattr size %d, want the link's own target-string length %d", tc.name, got.Size, len(tc.linkTo))
		}

		// And it must not describe the host target. The target here is a
		// regular 0600 file with a fixed mtime, so a followed stat would
		// differ from the link's own stat in every field below.
		if got.Size == uint64(hostTarget.Size) && got.Mode == uint32(hostTarget.Mode) {
			t.Errorf("%s: getattr leaked the host target's stat (size/mode match)", tc.name)
		}
		if got.MTimeSec == uint64(distinct.Unix()) && got.MTimeNSec == uint64(distinct.Nanosecond()) {
			t.Errorf("%s: getattr leaked the host target's mtime (%d.%d)", tc.name, got.MTimeSec, got.MTimeNSec)
		}
		if tc.linkTo == shadowPath && haveShadowTarget &&
			got.Size == uint64(hostShadow.Size) && got.Mode == uint32(hostShadow.Mode) {
			t.Errorf("%s: getattr leaked /etc/shadow's stat", tc.name)
		}
	}

	// The absolute-symlink target also stays unreachable for content: an
	// open of the shadow-link fid must fail instead of handing out a fd to
	// the host target.
	rtyp, _, err := c.twalk(t, 1, 3, "shadowlink")
	if err != nil || rtyp != 111 {
		t.Fatalf("walk shadowlink to fid3: type=%d err=%v", rtyp, err)
	}
	if rtyp, rbody, err := c.tlopen(t, 3); err == nil && rtyp == 13 {
		t.Fatalf("Tlopen on symlink-to-/etc/shadow fid succeeded; expected Rlerror")
	} else if _, ok := c.rlerrorErrno(rtyp, rbody); !ok {
		t.Fatalf("Tlopen on symlink fid: type=%d body=%x err=%v, want Rlerror", rtyp, rbody, err)
	}
}
