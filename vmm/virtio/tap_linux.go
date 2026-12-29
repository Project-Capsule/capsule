//go:build linux

package virtio

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TUN/TAP ioctl/flag constants from <linux/if_tun.h> and <linux/if.h>. Kept
// local so the package does not depend on the kernel headers being installed.
const (
	tunSetIFF = 0x400454ca
	iffTAP    = 0x0002
	iffNoPI   = 0x1000
)

// ifreq mirrors struct ifreq on Linux (16-byte name + 2-byte flags + padding
// to 40 bytes). Only the name and flags fields are used by TUNSETIFF.
type ifreq struct {
	Name  [16]byte
	Flags uint16
	pad   [22]byte
}

// TAP is a Linux TAP frame backend backed by /dev/net/tun. The interface named
// by OpenTAP must already exist (the runtime adapter creates and bridges it
// with `ip tuntap add` / `ip link set ... master ... up`); TUNSETIFF attaches
// this fd to it with IFF_TAP|IFF_NO_PI, so frames are raw Ethernet without a
// 4-byte packet-info prefix or vnet header.
type TAP struct {
	mu     sync.RWMutex
	fd     int
	closed atomic.Bool
}

// OpenTAP opens /dev/net/tun and attaches to the existing TAP interface
// named name.
func OpenTAP(name string) (*TAP, error) {
	if len(name) == 0 || len(name) > 15 {
		return nil, fmt.Errorf("invalid tap name %q", name)
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var req ifreq
	copy(req.Name[:], name)
	req.Flags = iffTAP | iffNoPI
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(tunSetIFF), uintptr(unsafe.Pointer(&req))); errno != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", name, errno)
	}
	return &TAP{fd: fd}, nil
}

// ReadFrame reads one raw Ethernet frame. It polls with short timeouts so a
// concurrent Close can unblock it promptly.
func (t *TAP) ReadFrame(buf []byte) (int, error) {
	for {
		t.mu.RLock()
		if t.closed.Load() {
			t.mu.RUnlock()
			return 0, io.EOF
		}
		n, err := unix.Read(t.fd, buf)
		if err == nil {
			t.mu.RUnlock()
			if n == 0 {
				continue
			}
			return n, nil
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			t.mu.RUnlock()
			if t.closed.Load() {
				return 0, io.EOF
			}
			return 0, err
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			pfd := []unix.PollFd{{Fd: int32(t.fd), Events: unix.POLLIN}}
			_, perr := unix.Poll(pfd, 100)
			if perr != nil && !errors.Is(perr, unix.EINTR) {
				t.mu.RUnlock()
				if t.closed.Load() {
					return 0, io.EOF
				}
				return 0, perr
			}
		}
		t.mu.RUnlock()
	}
}

// WriteFrame writes one raw Ethernet frame to the TAP. On a full TAP queue
// it briefly polls for writability.
func (t *TAP) WriteFrame(frame []byte) error {
	for {
		t.mu.RLock()
		if t.closed.Load() {
			t.mu.RUnlock()
			return io.ErrClosedPipe
		}
		_, err := unix.Write(t.fd, frame)
		if err == nil {
			t.mu.RUnlock()
			return nil
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			pfd := []unix.PollFd{{Fd: int32(t.fd), Events: unix.POLLOUT}}
			_, _ = unix.Poll(pfd, 100)
			t.mu.RUnlock()
			continue
		}
		if errors.Is(err, unix.EINTR) {
			t.mu.RUnlock()
			continue
		}
		t.mu.RUnlock()
		if t.closed.Load() {
			return io.ErrClosedPipe
		}
		return err
	}
}

// Close marks the TAP closed and closes the tun fd once no operation is in
// flight.
func (t *TAP) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed.Swap(true) {
		return nil
	}
	if t.fd >= 0 {
		err := unix.Close(t.fd)
		t.fd = -1
		return err
	}
	return nil
}

var _ FrameBackend = (*TAP)(nil)
