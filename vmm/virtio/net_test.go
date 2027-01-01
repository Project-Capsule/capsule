package virtio

import (
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

type fakeBackend struct {
	mu     sync.Mutex
	closed bool
	frames chan []byte
	wrote  [][]byte
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{frames: make(chan []byte, 8)}
}

func (f *fakeBackend) ReadFrame(buf []byte) (int, error) {
	f.mu.Lock()
	closed := f.closed
	f.mu.Unlock()
	if closed {
		return 0, io.EOF
	}
	select {
	case frame := <-f.frames:
		return copy(buf, frame), nil
	case <-time.After(50 * time.Millisecond):
		if f.isClosed() {
			return 0, io.EOF
		}
		return 0, nil
	}
}

func (f *fakeBackend) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *fakeBackend) WriteFrame(frame []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return errors.New("closed")
	}
	f.wrote = append(f.wrote, append([]byte(nil), frame...))
	return nil
}

func (f *fakeBackend) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func TestNetDeviceTXAndRX(t *testing.T) {
	mem := make([]byte, 0x30000)
	backend := newFakeBackend()
	mac := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	dev := NewNetDevice(SliceMemory(mem), backend, mac)
	dev.Activate()
	defer dev.Close()

	// Config space exposes the MAC.
	var cfg [6]byte
	dev.ReadConfig(0, cfg[:])
	if cfg != mac {
		t.Fatalf("mac config = %x, want %x", cfg, mac)
	}

	rx := dev.Queues()[0]
	tx := dev.Queues()[1]
	rx.MaxSize, rx.Size, rx.Ready = 8, 8, true
	rx.DescAddr, rx.AvailAddr, rx.UsedAddr = 0x1000, 0x2000, 0x3000
	rx.mem = SliceMemory(mem)
	tx.MaxSize, tx.Size, tx.Ready = 8, 8, true
	tx.DescAddr, tx.AvailAddr, tx.UsedAddr = 0x4000, 0x5000, 0x6000
	tx.mem = SliceMemory(mem)
	rx.InitIndices()
	tx.InitIndices()

	// TX: guest sends frame with 12-byte vnet header; backend receives payload.
	// The source MAC must be the device's configured MAC (finding 18: the
	// TX path drops spoofed source MACs).
	txBuf := 0x10000
	frame := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00}
	vnet := append(make([]byte, VirtioNetHdrLen), frame...)
	copy(mem[txBuf:], vnet)
	binaryPutU64(mem, 0x4000, uint64(txBuf))
	binaryPutU32(mem, 0x4008, uint32(len(vnet)))
	binaryPutU16(mem, 0x400c, 0)
	binaryPutU16(mem, 0x400e, 0)
	binaryPutU16(mem, 0x5004, 0)
	binaryPutU16(mem, 0x5002, 1)
	dev.Notify(1)
	backend.mu.Lock()
	if len(backend.wrote) != 1 || string(backend.wrote[0]) != string(frame) {
		t.Fatalf("backend frames = %v", backend.wrote)
	}
	backend.mu.Unlock()

	// RX: backend delivers frame; guest RX descriptor receives vnet header +
	// frame and the descriptor is returned to the used ring.
	rxBuf := 0x20000
	binaryPutU64(mem, 0x1000, uint64(rxBuf))
	binaryPutU32(mem, 0x1008, 4096)
	binaryPutU16(mem, 0x100c, DescFlagWrite)
	binaryPutU16(mem, 0x100e, 0)
	binaryPutU16(mem, 0x2004, 0)
	binaryPutU16(mem, 0x2002, 1)
	guestFrame := []byte{0x02, 0, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x08, 0x00}
	backend.frames <- guestFrame
	deadline := time.Now().Add(2 * time.Second)
	for {
		dev.mu.Lock()
		used := binaryLittleU16(mem, 0x3002)
		dev.mu.Unlock()
		if used == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for RX completion")
		}
		time.Sleep(time.Millisecond)
	}
	dev.mu.Lock()
	usedLen := binaryLittleU32(mem, 0x3008)
	end := rxBuf + int(usedLen)
	if int(usedLen) != VirtioNetHdrLen+len(guestFrame) {
		dev.mu.Unlock()
		t.Fatalf("RX used len = %d", usedLen)
	}
	rxFrame := string(mem[rxBuf+VirtioNetHdrLen : end])
	dev.mu.Unlock()
	if rxFrame != string(guestFrame) {
		t.Fatalf("RX frame = %x", rxFrame)
	}
}
