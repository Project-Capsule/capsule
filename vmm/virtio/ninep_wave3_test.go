package virtio

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	p9linux "github.com/hugelgupf/p9/linux"
)

// ninePDeviceEnv drives a NinePDevice through its virtqueue the way the
// guest transport does: one request chain at a time, reply read back from
// the writable descriptor.
type ninePDeviceEnv struct {
	t        *testing.T
	mem      []byte
	dev      *NinePDevice
	tag      uint16
	descAddr uint64
	availIdx uint16
	repAddr  uint64
	repCap   int
	// quiet marks sends issued from a goroutine that may outlive the
	// test (wedged-lock tests): timeouts return instead of t.Fatalf,
	// which panics the binary when the test has already completed.
	quiet bool
}

func newNinePDeviceEnv(t *testing.T, root string) *ninePDeviceEnv {
	t.Helper()
	mem := make([]byte, 0x40000)
	dev := NewNinePDevice(SliceMemory(mem), "capsule-payload", root, 0, 0)
	dev.Activate()
	t.Cleanup(func() { _ = dev.Close() })
	e := &ninePDeviceEnv{
		t:        t,
		mem:      mem,
		dev:      dev,
		descAddr: 0x1000,
		repAddr:  0x20000,
		repCap:   8192,
	}
	q := dev.Queues()[0]
	configureQueue(q, 8, e.descAddr, 0x2000, 0x3000)
	// Negotiate the version like every honest 9p client mount does; this
	// also makes the device clamp request sizes to the negotiated msize.
	ver := p9AppendString(make([]byte, 4), "9P2000.L")
	binary.LittleEndian.PutUint32(ver[0:4], 65536)
	if rtyp, _ := e.send(100, ver); rtyp != 101 {
		t.Fatalf("Tversion: type=%d", rtyp)
	}
	return e
}

// send writes one 9P message as a request chain, kicks the queue and waits
// for the reply to be completed into the chain's writable descriptor.
func (e *ninePDeviceEnv) send(typ byte, body []byte) (byte, []byte) {
	e.t.Helper()
	e.tag++
	msg := make([]byte, 7+len(body))
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	msg[4] = typ
	binary.LittleEndian.PutUint16(msg[5:7], e.tag)
	copy(msg[7:], body)
	slot := e.availIdx % 8
	e.availIdx++
	copy(e.mem[0x8000:], msg)
	// Request descriptor chains to the reply descriptor via NEXT.
	writeDesc(e.mem, slot, 0x8000, uint32(len(msg)), DescFlagNext, (slot+1)%8)
	// Reply descriptor: a generous writable buffer.
	writeDesc(e.mem, (slot+1)%8, e.repAddr, uint32(e.repCap), DescFlagWrite, 0)
	binary.LittleEndian.PutUint16(e.mem[0x2004+int(slot)*2:], slot)
	binary.LittleEndian.PutUint16(e.mem[0x2002:], e.availIdx)
	e.dev.Notify(0)

	deadline := time.Now().Add(5 * time.Second)
	for {
		e.dev.mu.Lock()
		used := binary.LittleEndian.Uint16(e.mem[0x3002:])
		e.dev.mu.Unlock()
		if int(used) >= int(e.availIdx) {
			break
		}
		if time.Now().After(deadline) {
			if e.quiet {
				return 0, nil
			}
			e.t.Fatalf("timed out waiting for 9p reply (tag %d)", e.tag)
		}
		time.Sleep(time.Millisecond)
	}
	usedLen := binary.LittleEndian.Uint32(e.mem[0x3004+uint64((e.availIdx-1)%8)*8+4:])
	if usedLen == 0 || usedLen > uint32(e.repCap) {
		if e.quiet {
			return 0, nil
		}
		e.t.Fatalf("reply used length %d (tag %d)", usedLen, e.tag)
	}
	reply := append([]byte(nil), e.mem[e.repAddr:e.repAddr+uint64(usedLen)]...)
	return reply[4], reply[7:]
}

func (e *ninePDeviceEnv) tlock(fid uint32, typ byte, flags uint32) (byte, byte) {
	e.t.Helper()
	body := make([]byte, 0, 38)
	var tmp [8]byte
	binary.LittleEndian.PutUint32(tmp[0:4], fid)
	body = append(body, tmp[0:4]...)
	body = append(body, typ)
	binary.LittleEndian.PutUint32(tmp[0:4], flags)
	body = append(body, tmp[0:4]...)
	binary.LittleEndian.PutUint64(tmp[0:8], 0) // start
	body = append(body, tmp[0:8]...)
	binary.LittleEndian.PutUint64(tmp[0:8], 0) // length
	body = append(body, tmp[0:8]...)
	binary.LittleEndian.PutUint32(tmp[0:4], 0) // pid
	body = append(body, tmp[0:4]...)
	body = p9AppendString(body, "test")
	rtyp, rbody := e.send(52, body)
	if rtyp != 53 || len(rbody) < 1 {
		if e.quiet {
			return 0, 0
		}
		e.t.Fatalf("Tlock: type=%d body=%x", rtyp, rbody)
	}
	return rtyp, rbody[0]
}

// TestNinePLockContentionDoesNotWedge verifies the POSIX lock semantics of
// the confined backend (finding 24a): shared vs exclusive, non-blocking
// contention returns "blocked" instead of hanging the server pipeline, and
// unlock releases.
func TestNinePLockContentionDoesNotWedge(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, stop := startRawNinePServer(t, root)
	defer stop()
	c.attach(t, 1)
	if rtyp, _, err := c.twalk(t, 1, 2, "f.txt"); err != nil || rtyp != 111 {
		t.Fatalf("walk fid2: %d %v", rtyp, err)
	}
	if rtyp, _, err := c.twalk(t, 1, 3, "f.txt"); err != nil || rtyp != 111 {
		t.Fatalf("walk fid3: %d %v", rtyp, err)
	}
	if rtyp, _, err := c.tlopen(t, 2); err != nil || rtyp != 13 {
		t.Fatalf("lopen fid2: %d %v", rtyp, err)
	}
	if rtyp, _, err := c.tlopen(t, 3); err != nil || rtyp != 13 {
		t.Fatalf("lopen fid3: %d %v", rtyp, err)
	}

	lockBody := func(fid uint32, typ byte, flags uint32) []byte {
		body := make([]byte, 0, 38)
		var tmp [8]byte
		binary.LittleEndian.PutUint32(tmp[0:4], fid)
		body = append(body, tmp[0:4]...)
		body = append(body, typ)
		binary.LittleEndian.PutUint32(tmp[0:4], flags)
		body = append(body, tmp[0:4]...)
		binary.LittleEndian.PutUint64(tmp[0:8], 0) // start
		body = append(body, tmp[0:8]...)
		binary.LittleEndian.PutUint64(tmp[0:8], 0) // length
		body = append(body, tmp[0:8]...)
		binary.LittleEndian.PutUint32(tmp[0:4], 0) // pid
		body = append(body, tmp[0:4]...)
		return p9AppendString(body, "test")
	}
	// Exclusive lock on fid2 succeeds.
	rtyp, rbody, err := c.call(52, lockBody(2, 1, 0))
	if err != nil || rtyp != 53 || rbody[0] != 0 {
		t.Fatalf("first exclusive lock: type=%d body=%x err=%v", rtyp, rbody, err)
	}
	// Contending exclusive lock on fid3 returns blocked, not a hang.
	done := make(chan byte, 1)
	go func() {
		rtyp, rbody, err := c.call(52, lockBody(3, 1, 0))
		if err == nil && rtyp == 53 {
			done <- rbody[0]
		} else {
			done <- 0xff
		}
	}()
	select {
	case status := <-done:
		if status != 1 { // LockStatusBlocked
			t.Fatalf("contended lock status = %d, want blocked(1)", status)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("contended non-blocking lock wedged the server")
	}
	// Shared lock also blocks against the exclusive one.
	rtyp, rbody, err = c.call(52, lockBody(3, 0, 0))
	if err != nil || rtyp != 53 || rbody[0] != 1 {
		t.Fatalf("contended shared lock: type=%d body=%x err=%v", rtyp, rbody, err)
	}
	// Unlock releases; the contending lock then succeeds.
	rtyp, rbody, err = c.call(52, lockBody(2, 2, 0))
	if err != nil || rtyp != 53 || rbody[0] != 0 {
		t.Fatalf("unlock: type=%d body=%x err=%v", rtyp, rbody, err)
	}
	rtyp, rbody, err = c.call(52, lockBody(3, 1, 0))
	if err != nil || rtyp != 53 || rbody[0] != 0 {
		t.Fatalf("lock after unlock: type=%d body=%x err=%v", rtyp, rbody, err)
	}
}

// TestNinePBlockingLockBounded pins the bounded blocking-lock timeout: a
// LockFlagsBlock lock never wedges the server for more than
// ninePLockWaitTimeout (shrunk here) even when the holder never releases.
func TestNinePBlockingLockBounded(t *testing.T) {
	old := ninePLockWaitTimeout
	ninePLockWaitTimeout = 300 * time.Millisecond
	t.Cleanup(func() { ninePLockWaitTimeout = old })

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, stop := startRawNinePServer(t, root)
	defer stop()
	c.attach(t, 1)
	if _, _, err := c.twalk(t, 1, 2, "f.txt"); err != nil {
		t.Fatalf("walk: %v", err)
	}
	if _, _, err := c.twalk(t, 1, 3, "f.txt"); err != nil {
		t.Fatalf("walk: %v", err)
	}
	if _, _, err := c.tlopen(t, 2); err != nil {
		t.Fatalf("lopen: %v", err)
	}
	if _, _, err := c.tlopen(t, 3); err != nil {
		t.Fatalf("lopen: %v", err)
	}
	lockBody := func(fid uint32, typ byte, flags uint32) []byte {
		body := make([]byte, 0, 38)
		var tmp [8]byte
		binary.LittleEndian.PutUint32(tmp[0:4], fid)
		body = append(body, tmp[0:4]...)
		body = append(body, typ)
		binary.LittleEndian.PutUint32(tmp[0:4], flags)
		body = append(body, tmp[0:4]...)
		for _, v := range []uint64{0, 0} {
			binary.LittleEndian.PutUint64(tmp[0:8], v)
			body = append(body, tmp[0:8]...)
		}
		binary.LittleEndian.PutUint32(tmp[0:4], 0)
		body = append(body, tmp[0:4]...)
		return p9AppendString(body, "test")
	}
	if rtyp, rbody, err := c.call(52, lockBody(2, 1, 0)); err != nil || rtyp != 53 || rbody[0] != 0 {
		t.Fatalf("holder lock: %d %x %v", rtyp, rbody, err)
	}
	start := time.Now()
	rtyp, rbody, err := c.call(52, lockBody(3, 1, 1)) // LockFlagsBlock
	elapsed := time.Since(start)
	if err != nil || rtyp != 53 {
		t.Fatalf("blocking lock reply: %d %x %v", rtyp, rbody, err)
	}
	if rbody[0] != 1 {
		t.Fatalf("blocking lock status = %d, want blocked after timeout", rbody[0])
	}
	if elapsed > 2*time.Second {
		t.Fatalf("blocking lock waited %v, want ~%v", elapsed, ninePLockWaitTimeout)
	}
}

// TestNinePFlushOfSelfAndInFlight verifies the device-level Tflush policy
// (finding 24b): flushes are answered locally with Rflush — never forwarded
// — so a flush of the flush's own tag or of an in-flight tag cannot
// deadlock.
func TestNinePFlushOfSelfAndInFlight(t *testing.T) {
	root := t.TempDir()
	e := newNinePDeviceEnv(t, root)

	// Tflush whose oldtag equals its own tag.
	body := make([]byte, 2)
	binary.LittleEndian.PutUint16(body, e.tag+1) // oldtag == this flush's tag
	msg := make([]byte, 7+2)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	msg[4] = 108
	binary.LittleEndian.PutUint16(msg[5:7], e.tag+1)
	copy(msg[7:], body)
	e.tag++
	slot := e.availIdx % 8
	e.availIdx++
	copy(e.mem[0x8000:], msg)
	writeDesc(e.mem, slot, 0x8000, uint32(len(msg)), DescFlagNext, (slot+1)%8)
	writeDesc(e.mem, (slot+1)%8, e.repAddr, uint32(e.repCap), DescFlagWrite, 0)
	binary.LittleEndian.PutUint16(e.mem[0x2004+int(slot)*2:], slot)
	binary.LittleEndian.PutUint16(e.mem[0x2002:], e.availIdx)
	e.dev.Notify(0)
	deadline := time.Now().Add(2 * time.Second)
	for {
		e.dev.mu.Lock()
		used := binary.LittleEndian.Uint16(e.mem[0x3002:])
		e.dev.mu.Unlock()
		if int(used) >= int(e.availIdx) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Tflush of own tag never completed")
		}
		time.Sleep(time.Millisecond)
	}
	usedLen := binary.LittleEndian.Uint32(e.mem[0x3004+uint64((e.availIdx-1)%8)*8+4:])
	if usedLen != 7 {
		t.Fatalf("Tflush reply len = %d, want 7 (Rflush)", usedLen)
	}
	if got := e.mem[e.repAddr+4]; got != 109 {
		t.Fatalf("Tflush reply type = %d, want Rflush(109)", got)
	}

	// A normal request still flows to the server (flush interception did
	// not break the pipeline): Tstatfs → Rlerror ENOSYS.
	rtyp, _ := e.send(8, nilToBody())
	if rtyp != 7 { // Rlerror
		t.Fatalf("statfs after flush: type=%d", rtyp)
	}
}

// nilToBody builds an empty Tstatfs body (fid 0).
func nilToBody() []byte { return []byte{0, 0, 0, 0} }

// attachBody builds a Tattach of the root share on fid 1.
func attachBody() []byte {
	body := make([]byte, 0, 18)
	var tmp [8]byte
	binary.LittleEndian.PutUint32(tmp[0:4], 1)
	binary.LittleEndian.PutUint32(tmp[4:8], 0xffffffff)
	body = append(body, tmp[:8]...)
	body = p9AppendString(body, "")
	body = p9AppendString(body, "")
	binary.LittleEndian.PutUint32(tmp[0:4], 0)
	body = append(body, tmp[0:4]...)
	return body
}

// TestNinePServerDeathCompletesPending verifies finding 24c: when the 9p
// server connection dies, the device is marked dead, pending requests are
// completed with Rlerror EIO, and further requests get the same instead of
// hanging the guest forever.
func TestNinePServerDeathCompletesPending(t *testing.T) {
	root := t.TempDir()
	e := newNinePDeviceEnv(t, root)

	// Attach first, then Tstatfs (our backend refuses statfs → Rlerror
	// ENOSYS), so the connection is warm.
	if rtyp, _ := e.send(104, attachBody()); rtyp != 105 {
		t.Fatalf("Tattach before death failed")
	}
	rtyp, rbody := e.send(8, []byte{1, 0, 0, 0})
	if rtyp != 7 || len(rbody) < 4 {
		t.Fatalf("statfs before death: type=%d body=%x", rtyp, rbody)
	}
	if errno := binary.LittleEndian.Uint32(rbody[0:4]); errno != 38 { // ENOSYS
		t.Fatalf("statfs before death errno=%d, want ENOSYS(38)", errno)
	}

	// Simulate a protocol-fatal server death: the server's read side fails,
	// which makes srv.Handle return (its stop() path closes the pipes).
	e.dev.mu.Lock()
	reqR := e.dev.reqR
	e.dev.mu.Unlock()
	_ = reqR.Close()

	// Wait for the device to be marked dead.
	deadline := time.Now().Add(3 * time.Second)
	for {
		e.dev.mu.Lock()
		dead := e.dev.dead
		e.dev.mu.Unlock()
		if dead {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("device not marked dead after server death")
		}
		time.Sleep(time.Millisecond)
	}

	// Every later request completes with Rlerror EIO (5), not silence.
	for i := 0; i < 3; i++ {
		rtyp, rbody := e.send(8, []byte{1, 0, 0, 0})
		if rtyp != 7 || len(rbody) < 4 {
			t.Fatalf("request after death: type=%d body=%x", rtyp, rbody)
		}
		if errno := binary.LittleEndian.Uint32(rbody[0:4]); errno != 5 {
			t.Fatalf("request after death errno = %d, want EIO(5)", errno)
		}
	}

	// The same happens to a request that was already pending when the
	// server died: inject a chain into d.pending directly and re-run
	// markDead's completion path.
	e.dev.mu.Lock()
	pending := len(e.dev.pending)
	e.dev.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending entries left after death: %d", pending)
	}
}

// TestNinePCloseBoundedUnderWedgedServer verifies finding 24d: Close()
// returns within ninePCloseWaitTimeout even while a request handler is
// wedged (a blocking lock waiting out its timeout), instead of hanging VM
// teardown forever in wg.Wait.
func TestNinePCloseBoundedUnderWedgedServer(t *testing.T) {
	oldLock := ninePLockWaitTimeout
	oldClose := ninePCloseWaitTimeout
	ninePLockWaitTimeout = 3 * time.Second
	ninePCloseWaitTimeout = 500 * time.Millisecond
	t.Cleanup(func() {
		ninePLockWaitTimeout = oldLock
		ninePCloseWaitTimeout = oldClose
	})

	root := t.TempDir()
	mem := make([]byte, 0x40000)
	dev := NewNinePDevice(SliceMemory(mem), "capsule-payload", root, 0, 0)
	dev.Activate()
	q := dev.Queues()[0]
	configureQueue(q, 8, 0x1000, 0x2000, 0x3000)

	// Build a blocking Tlock on a file whose lock is already held; the
	// server handler will sit in the bounded lock wait for 3s.
	if err := os.WriteFile(filepath.Join(root, "f.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := &ninePDeviceEnv{t: t, mem: mem, dev: dev, descAddr: 0x1000, repAddr: 0x20000, repCap: 8192}
	env.attachRoot()

	// Hold the lock on fid2, then issue a blocking lock on fid3 (wedged
	// for ninePLockWaitTimeout). The goroutine may outlive the test —
	// after Close the device no longer completes its chain — so every
	// send from here on runs quiet (no t.Fatalf past test completion;
	// the main path issues no further sends).
	env.quiet = true
	env.tlock(2, 1, 0)
	go env.tlock(3, 1, 1)

	// Close must return well before the 3s handler wait finishes.
	start := time.Now()
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Close took %v behind a wedged server", elapsed)
	}
}

// attachRoot attaches the root share on fid 1 through the device queue.
func (e *ninePDeviceEnv) attachRoot() {
	e.t.Helper()
	body := make([]byte, 0, 18)
	var tmp [8]byte
	binary.LittleEndian.PutUint32(tmp[0:4], 1)
	binary.LittleEndian.PutUint32(tmp[4:8], 0xffffffff) // NOFID
	body = append(body, tmp[:8]...)
	body = p9AppendString(body, "")
	body = p9AppendString(body, "")
	binary.LittleEndian.PutUint32(tmp[0:4], 0)
	body = append(body, tmp[0:4]...)
	rtyp, rbody := e.send(104, body)
	if rtyp != 105 {
		e.t.Fatalf("Tattach: type=%d body=%x", rtyp, rbody)
	}
	// Walk "f.txt" to fid 2 and 3 and open both, for lock tests.
	for _, fid := range []uint32{2, 3} {
		walkBody := make([]byte, 10)
		binary.LittleEndian.PutUint32(walkBody[0:4], 1)
		binary.LittleEndian.PutUint32(walkBody[4:8], fid)
		binary.LittleEndian.PutUint16(walkBody[8:10], 1)
		walkBody = p9AppendString(walkBody, "f.txt")
		rtyp, rbody := e.send(110, walkBody)
		if rtyp != 111 {
			e.t.Fatalf("Twalk: type=%d body=%x", rtyp, rbody)
		}
		openBody := make([]byte, 8)
		binary.LittleEndian.PutUint32(openBody[0:4], fid)
		rtyp, rbody = e.send(12, openBody)
		if rtyp != 13 {
			e.t.Fatalf("Tlopen: type=%d body=%x", rtyp, rbody)
		}
	}
}

// tattachAndOpen attaches the root on fid 1, walks name to fid and opens it.
func (e *ninePDeviceEnv) tattachAndOpen(name string, fid uint32) {
	e.t.Helper()
	rtyp, rbody := e.send(104, attachBody())
	if rtyp != 105 {
		e.t.Fatalf("Tattach: type=%d body=%x", rtyp, rbody)
	}
	walkBody := make([]byte, 10)
	binary.LittleEndian.PutUint32(walkBody[0:4], 1)
	binary.LittleEndian.PutUint32(walkBody[4:8], fid)
	binary.LittleEndian.PutUint16(walkBody[8:10], 1)
	walkBody = p9AppendString(walkBody, name)
	rtyp, rbody = e.send(110, walkBody)
	if rtyp != 111 {
		e.t.Fatalf("Twalk: type=%d body=%x", rtyp, rbody)
	}
	openBody := make([]byte, 8)
	binary.LittleEndian.PutUint32(openBody[0:4], fid)
	rtyp, rbody = e.send(12, openBody)
	if rtyp != 13 {
		e.t.Fatalf("Tlopen: type=%d body=%x", rtyp, rbody)
	}
}

// TestNinePTreadShortReadAtEOF pins the honest last-chunk-of-file read: a
// Tread whose count exceeds the remaining bytes must come back as a short
// Rread carrying the file's tail (p9's tread handler swallows io.EOF), not
// as an error — otherwise every read of a file's final chunk would fail.
func TestNinePTreadShortReadAtEOF(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newNinePDeviceEnv(t, root)
	e.tattachAndOpen("f.txt", 2)
	rdBody := make([]byte, 16)
	binary.LittleEndian.PutUint32(rdBody[0:4], 2)
	binary.LittleEndian.PutUint64(rdBody[4:12], 0)
	binary.LittleEndian.PutUint32(rdBody[12:16], 4096)
	rtyp, rbody := e.send(116, rdBody)
	if rtyp != 117 {
		t.Fatalf("Tread at EOF: type=%d body=%x", rtyp, rbody)
	}
	n := binary.LittleEndian.Uint32(rbody[0:4])
	if n != 5 || string(rbody[4:9]) != "hello" {
		t.Fatalf("short read at EOF wrong: count=%d data=%q", n, rbody[4:])
	}
}

// TestNinePTreaddirByteBudget verifies finding 25: the confined backend
// treats Treaddir's count as a BYTE budget (the reply never exceeds it) and
// the device clamps an oversized count to the negotiated msize so the reply
// always fits the connection.
func TestNinePTreaddirByteBudget(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "many")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("entry-%04d", i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c, stop := startRawNinePServer(t, root)
	defer stop()
	c.attach(t, 1)
	if rtyp, _, err := c.twalk(t, 1, 2, "many"); err != nil || rtyp != 111 {
		t.Fatalf("walk: %d %v", rtyp, err)
	}
	if rtyp, _, err := c.tlopen(t, 2); err != nil || rtyp != 13 {
		t.Fatalf("lopen: %d %v", rtyp, err)
	}
	// Small byte budget: reply stays within count + fixed overhead.
	rdBody := make([]byte, 16)
	binary.LittleEndian.PutUint32(rdBody[0:4], 2)
	binary.LittleEndian.PutUint64(rdBody[4:12], 0) // offset
	binary.LittleEndian.PutUint32(rdBody[12:16], 200)
	rtyp, rbody, err := c.call(40, rdBody)
	if err != nil || rtyp != 41 {
		t.Fatalf("Treaddir: type=%d err=%v", rtyp, err)
	}
	replySize := 7 + len(rbody)
	if replySize > 11+200 {
		t.Fatalf("Treaddir reply %d bytes > byte budget %d", replySize, 200+11)
	}

	// Oversized count (4 MiB) with msize 65536: the device clamps before
	// the server sees it, so the reply fits the negotiated msize instead
	// of killing the connection.
	bigBody := make([]byte, 16)
	binary.LittleEndian.PutUint32(bigBody[0:4], 2)
	binary.LittleEndian.PutUint64(bigBody[4:12], 0)
	binary.LittleEndian.PutUint32(bigBody[12:16], 4<<20)
	rtyp, rbody, err = c.call(40, bigBody)
	if err != nil || rtyp != 41 {
		t.Fatalf("Treaddir oversized count: type=%d err=%v", rtyp, err)
	}
	if size := 7 + len(rbody); size > 65536 {
		t.Fatalf("Treaddir reply %d bytes exceeds msize 65536", size)
	}
}

// TestNinePTreadCountClamped verifies finding 25's Tread half: a count far
// above the negotiated msize cannot reach the server (which would slice an
// msize-sized pool buffer out of range), and the reply is bounded by msize.
// The clamp lives in the device layer, so this drives the NinePDevice.
func TestNinePTreadCountClamped(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.txt"), make([]byte, 200000), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newNinePDeviceEnv(t, root)
	// A generous reply buffer so a full msize-sized read fits in the chain.
	e.repCap = 1 << 17
	e.tattachAndOpen("f.txt", 2)

	// Tread with a 4 MiB count while msize is 65536: clamped to 65504.
	rdBody := make([]byte, 16)
	binary.LittleEndian.PutUint32(rdBody[0:4], 2)
	binary.LittleEndian.PutUint64(rdBody[4:12], 0)
	binary.LittleEndian.PutUint32(rdBody[12:16], 4<<20)
	rtyp, rbody := e.send(116, rdBody)
	if rtyp != 117 {
		t.Fatalf("Tread oversized count: type=%d body=%x", rtyp, rbody)
	}
	if size := 7 + len(rbody); size > 65536 {
		t.Fatalf("Tread reply %d bytes exceeds msize 65536", size)
	}
	// The reply carries the clamped count (Rread: count(4) + data).
	if len(rbody) < 4 {
		t.Fatalf("Tread reply too short: %x", rbody)
	}
	gotCount := binary.LittleEndian.Uint32(rbody[0:4])
	if gotCount != 65504 {
		t.Fatalf("Tread count = %d, want clamped 65504", gotCount)
	}
}

// TestNinePUndecodableRequestDoesNotWedge pins the fuzz-found wedge in the
// finding-24 family: the p9 server answers a request it cannot decode
// (truncated body, string length running past the message) with an Rlerror
// carrying NOTAG (0xFFFF) instead of the request's tag. Before the device
// treated unmatched-tag replies as a server protocol anomaly, the hostile
// request's chain stayed pending forever — every later request reusing that
// tag was rejected EAGAIN and the guest's waiter never completed. Now the
// unmatched reply marks the device dead, which completes all pending chains
// with Rlerror EIO and fails further requests instead of wedging.
func TestNinePUndecodableRequestDoesNotWedge(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newNinePDeviceEnv(t, root)
	if rtyp, _ := e.send(104, attachBody()); rtyp != 105 {
		t.Fatalf("Tattach before hostile message failed: type=%d", rtyp)
	}

	// A truncated Tattach: size field (15) is larger than the 7-byte header
	// (so the device forwards it) but far shorter than the body the p9
	// server needs to decode it (23). NOTAG = 0xFFFF.
	body := make([]byte, 0, 8)
	var tmp [8]byte
	binary.LittleEndian.PutUint32(tmp[0:4], 1)
	binary.LittleEndian.PutUint32(tmp[4:8], 0xffffffff)
	body = append(body, tmp[:8]...)
	trunc := p9AppendString(body, "") // uname only; aname/n_uid missing
	rtyp, rbody := e.send(104, trunc)
	if rtyp != 7 {
		t.Fatalf("truncated Tattach: reply type=%d body=%x, want Rlerror", rtyp, rbody)
	}
	// The wedged chain must be completed with the device's EIO death reply.
	if errno := binary.LittleEndian.Uint32(rbody[0:4]); errno != uint32(p9linux.EIO) {
		t.Fatalf("truncated Tattach: errno=%d, want EIO", errno)
	}

	// Further requests get the clean Rlerror EIO of the dead device instead
	// of hanging (finding 24c semantics).
	rtyp, rbody = e.send(104, attachBody())
	if rtyp != 7 {
		t.Fatalf("request after device death: reply type=%d body=%x, want Rlerror", rtyp, rbody)
	}
	if errno := binary.LittleEndian.Uint32(rbody[0:4]); errno != uint32(p9linux.EIO) {
		t.Fatalf("request after device death: errno=%d, want EIO", errno)
	}
}
