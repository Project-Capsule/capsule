package virtio

import (
	"strings"
	"testing"
	"time"
)

type panicNetBackend struct{}

func (panicNetBackend) ReadFrame(buf []byte) (int, error) { panic("boom in readLoop") }
func (panicNetBackend) WriteFrame(frame []byte) error     { return nil }
func (panicNetBackend) Close() error                      { return nil }

// TestPanicContainmentDeviceGoroutine forces a panic inside the net device's
// background goroutine and asserts it is recovered, reported as a per-VM
// fatal error through SetPanicHandler, and does not kill the test process.
func TestPanicContainmentDeviceGoroutine(t *testing.T) {
	mem := make([]byte, 0x1000)
	dev := NewNetDevice(SliceMemory(mem), panicNetBackend{}, [6]byte{1, 2, 3, 4, 5, 6})
	errCh := make(chan error, 1)
	dev.SetPanicHandler(func(err error) { errCh <- err })
	dev.Activate()
	defer dev.Close()

	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "panic") {
			t.Fatalf("panic handler got err=%v, want panic error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("panic in device goroutine did not invoke handler")
	}

	// The process is alive and can still execute ordinary code.
	alive := make(chan struct{})
	go func() { close(alive) }()
	select {
	case <-alive:
	case <-time.After(time.Second):
		t.Fatalf("process wedged after recovered panic")
	}
}
