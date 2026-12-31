package virtio

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"
)

// blockingBackend lets tests control WriteFrame timing and ReadFrame
// behaviour precisely.
type blockingBackend struct {
	mu        sync.Mutex
	writeGate chan struct{} // closed to let WriteFrame proceed
	gateOnce  sync.Once
	writeErr  error
	readErr   error
	closed    bool
	wrote     [][]byte
}

func newBlockingBackend() *blockingBackend {
	return &blockingBackend{writeGate: make(chan struct{})}
}

func (b *blockingBackend) ReadFrame(buf []byte) (int, error) {
	b.mu.Lock()
	readErr := b.readErr
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return 0, errBackendClosed
	}
	if readErr != nil {
		return 0, readErr
	}
	// Idle: never produce frames unless a test injects them via frames.
	select {
	case <-time.After(20 * time.Millisecond):
	}
	return 0, nil
}

func (b *blockingBackend) WriteFrame(frame []byte) error {
	b.mu.Lock()
	gate := b.writeGate
	err := b.writeErr
	b.mu.Unlock()
	select {
	case <-gate:
	case <-time.After(2 * time.Second):
		return errors.New("write gate timeout")
	}
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.wrote = append(b.wrote, append([]byte(nil), frame...))
	b.mu.Unlock()
	return nil
}

func (b *blockingBackend) openGate() {
	b.gateOnce.Do(func() { close(b.writeGate) })
}

func (b *blockingBackend) Close() error {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	b.openGate()
	return nil
}

var errBackendClosed = errors.New("backend closed")

// TestNetTXWriteDoesNotBlockDeviceMutex verifies finding 17's device-side
// half: the TAP write happens outside the net device mutex, so a slow/full
// backend write cannot block RX delivery, other notifies or Close.
func TestNetTXWriteDoesNotBlockDeviceMutex(t *testing.T) {
	mem := make([]byte, 0x30000)
	backend := newBlockingBackend()
	dev := NewNetDevice(SliceMemory(mem), backend, [6]byte{2, 0, 0, 0, 0, 1})
	dev.Activate()
	defer dev.Close()

	tx := dev.Queues()[1]
	configureQueue(tx, 8, 0x4000, 0x5000, 0x6000)
	frame := make([]byte, netMinFrameLen)
	vnet := append(make([]byte, VirtioNetHdrLen), frame...)
	copy(mem[0x8000:], vnet)
	writeDesc(mem, 0, 0x8000, uint32(len(vnet)), 0, 0)
	binary.LittleEndian.PutUint16(mem[0x5004:], 0)
	binary.LittleEndian.PutUint16(mem[0x5002:], 1)

	// Start the TX notify: it will block inside WriteFrame (gate closed).
	done := make(chan struct{})
	go func() {
		dev.Notify(1)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)

	// While the write is stuck, RX notify and Close must proceed quickly.
	rxStart := time.Now()
	dev.Notify(0) // no RX buffers; must not block
	if d := time.Since(rxStart); d > 200*time.Millisecond {
		t.Fatalf("Notify(0) blocked %v behind a stuck TX write", d)
	}
	closeStart := time.Now()
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if d := time.Since(closeStart); d > 200*time.Millisecond {
		t.Fatalf("Close blocked %v behind a stuck TX write", d)
	}
	backend.openGate()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("TX notify never completed")
	}
}

// TestNetRXDropsUndeliverableOversizedFrames verifies finding 26: without
// MRG_RXBUF an oversized frame can never be delivered, so readLoop drops it
// instead of head-of-line blocking every later frame.
func TestNetRXDropsUndeliverableOversizedFrames(t *testing.T) {
	mem := make([]byte, 0x30000)
	backend := newFakeBackend()
	dev := NewNetDevice(SliceMemory(mem), backend, [6]byte{2, 0, 0, 0, 0, 1})
	dev.Activate()
	defer dev.Close()

	rx := dev.Queues()[0]
	configureQueue(rx, 8, 0x1000, 0x2000, 0x3000)
	// One RX buffer big enough for a valid frame.
	rxBuf := 0x20000
	binary.LittleEndian.PutUint64(mem[0x1000:], uint64(rxBuf))
	binary.LittleEndian.PutUint32(mem[0x1008:], 4096)
	binary.LittleEndian.PutUint16(mem[0x100c:], DescFlagWrite)
	binary.LittleEndian.PutUint16(mem[0x2004:], 0)
	binary.LittleEndian.PutUint16(mem[0x2002:], 1)

	oversized := make([]byte, netMaxFrameLen+100)
	backend.frames <- oversized
	time.Sleep(200 * time.Millisecond)

	valid := make([]byte, netMinFrameLen+6)
	for i := range valid {
		valid[i] = byte(i)
	}
	backend.frames <- valid
	deadline := time.Now().Add(2 * time.Second)
	for {
		dev.mu.Lock()
		used := binaryLittleU16(mem, 0x3002)
		dev.mu.Unlock()
		if used == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("valid frame after oversized frame never delivered (head-of-line)")
		}
		time.Sleep(time.Millisecond)
	}
	dev.mu.Lock()
	defer dev.mu.Unlock()
	if got := binaryLittleU32(mem, 0x3008); int(got) != VirtioNetHdrLen+len(valid) {
		t.Fatalf("RX used len = %d", got)
	}
}

// TestNetRXPendingByteCap verifies the pending queue is bounded by both
// frames and bytes when the guest stops replenishing RX buffers.
func TestNetRXPendingByteCap(t *testing.T) {
	mem := make([]byte, 0x30000)
	backend := newFakeBackend()
	dev := NewNetDevice(SliceMemory(mem), backend, [6]byte{2, 0, 0, 0, 0, 1})
	dev.Activate()
	defer dev.Close()
	// No RX buffers posted at all.

	for i := 0; i < netMaxPendingFrames+50; i++ {
		frame := make([]byte, netMinFrameLen)
		backend.frames <- frame
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		dev.mu.Lock()
		n, bytes := len(dev.pending), dev.pendingBytes
		dev.mu.Unlock()
		if n >= netMaxPendingFrames || time.Now().After(deadline) {
			if n > netMaxPendingFrames {
				t.Fatalf("pending frames = %d > cap %d", n, netMaxPendingFrames)
			}
			if bytes > netMaxPendingBytes {
				t.Fatalf("pending bytes = %d > cap %d", bytes, netMaxPendingBytes)
			}
			break
		}
		time.Sleep(time.Millisecond)
	}
}

// TestNetResetClearsPendingFrames verifies that a driver reset drops frames
// staged for the previous driver (finding 26).
func TestNetResetClearsPendingFrames(t *testing.T) {
	mem := make([]byte, 0x30000)
	backend := newFakeBackend()
	dev := NewNetDevice(SliceMemory(mem), backend, [6]byte{2, 0, 0, 0, 0, 1})
	dev.Activate()
	defer dev.Close()

	backend.frames <- make([]byte, netMinFrameLen)
	deadline := time.Now().Add(2 * time.Second)
	for {
		dev.mu.Lock()
		n := len(dev.pending)
		dev.mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	dev.Reset()
	dev.mu.Lock()
	n := len(dev.pending)
	dev.mu.Unlock()
	if n != 0 {
		t.Fatalf("pending frames survived Reset: %d", n)
	}
}

// TestNetReadLoopDeathSurfaced verifies finding 26: a backend read error
// while the device is live is surfaced (log + RX-stopped state + the per-VM
// fatal callback) instead of silently freezing RX forever.
func TestNetReadLoopDeathSurfaced(t *testing.T) {
	mem := make([]byte, 0x30000)
	backend := newBlockingBackend()
	dev := NewNetDevice(SliceMemory(mem), backend, [6]byte{2, 0, 0, 0, 0, 1})
	fatal := make(chan error, 1)
	dev.SetPanicHandler(func(err error) { fatal <- err })
	dev.Activate()

	backend.mu.Lock()
	backend.readErr = errors.New("tun died")
	backend.mu.Unlock()

	select {
	case err := <-fatal:
		if err == nil || err.Error() != "tun died" {
			t.Fatalf("fatal callback error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("read loop death not surfaced through the panic handler")
	}
	dev.mu.Lock()
	stopped := dev.rxStopped
	dev.mu.Unlock()
	if !stopped {
		t.Fatalf("rxStopped not set after backend death")
	}
	// Normal teardown (backend closed) must NOT trip the fatal path.
	dev.Close()
	select {
	case err := <-fatal:
		t.Fatalf("Close surfaced a fatal error: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
}
