//go:build linux

package virtio

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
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

// tapWriteMaxWait bounds how long WriteFrame waits for writability before it
// drops the frame. Without a bound, a guest TX flood against a down/blocking
// bridge port wedges the net device: the write is retried forever, the net
// device mutex is held across it (now released — see net.go), RX delivery
// stops and Close() hangs. Ethernet is lossy; every real backend (qemu,
// virtio-net, the kernel bridge itself) drops frames when its queue is full,
// so a bounded wait followed by a drop is the correct, honest behaviour —
// the drop is surfaced as a normal WriteFrame error.
const (
	tapWritePollMs   = 100
	tapWriteMaxPolls = 2
)

// ifreq mirrors struct ifreq on Linux (16-byte name + 2-byte flags + padding
// to 40 bytes). Only the name and flags fields are used by TUNSETIFF.
type ifreq struct {
	Name  [16]byte
	Flags uint16
	pad   [22]byte
}

// TAP is a Linux TAP frame backend backed by /dev/net/tun.
//
// fd lifecycle: the fd is read/written and the closed flag checked under a
// read lock; Close takes the write lock, which by RW-lock semantics cannot
// be acquired while any read-lock section is open. Every read-lock section
// here is a single non-blocking syscall — the bounded poll for writability
// happens OUTSIDE the lock — so Close always makes progress and never
// blocks behind a full TAP queue (finding 17).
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

// NewTAPFromFD wraps an already-open TUN/TAP descriptor — the helper
// process handoff, where the privileged orchestrator opens the TAP (or
// creates it via TUNSETIFF) and the child receives the descriptor over
// SCM_RIGHTS. The fd must already be bound to the interface.
func NewTAPFromFD(fd int) *TAP {
	return &TAP{fd: fd}
}

// RawFD exposes the underlying tun fd (helper-process handoff).
func (t *TAP) RawFD() int {
	if t == nil {
		return -1
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.fd
}

// ReadFrame reads one raw Ethernet frame. It polls with short timeouts so a
// concurrent Close can unblock it promptly.
//
// POLLERR/POLLHUP are honoured instead of ignored: an erroring tun fd would
// otherwise produce a tight read/poll spin at full CPU. On error the loop
// returns an error once and lets the caller (the net read loop) surface it
// and stop the device's RX path.
func (t *TAP) ReadFrame(buf []byte) (int, error) {
	for {
		t.mu.RLock()
		if t.closed.Load() {
			t.mu.RUnlock()
			return 0, io.EOF
		}
		n, err := unix.Read(t.fd, buf)
		t.mu.RUnlock()
		if err == nil {
			if n == 0 {
				continue
			}
			return n, nil
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			if t.closed.Load() {
				return 0, io.EOF
			}
			return 0, err
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		// EAGAIN: poll outside any lock so Close is never queued behind it.
		if t.closed.Load() {
			return 0, io.EOF
		}
		t.mu.RLock()
		fd := t.fd
		t.mu.RUnlock()
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		revents, perr := pollIgnoreEINTR(pfd, 100)
		if perr != nil {
			if t.closed.Load() {
				return 0, io.EOF
			}
			return 0, perr
		}
		if revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			if t.closed.Load() {
				return 0, io.EOF
			}
			return 0, fmt.Errorf("tun fd poll error: revents=%#x", revents)
		}
	}
}

// WriteFrame writes one raw Ethernet frame to the TAP.
//
// EAGAIN policy (finding 17): poll POLLOUT with a bounded total wait
// (tapWriteMaxPolls × tapWritePollMs), then drop the frame and return an
// error. The caller (the net TX path) completes the descriptor regardless —
// a guest cannot wedge the device by filling the host TAP queue.
//
// POLLERR/POLLHUP fail immediately instead of spinning on a dead fd.
func (t *TAP) WriteFrame(frame []byte) error {
	polls := 0
	for {
		t.mu.RLock()
		if t.closed.Load() {
			t.mu.RUnlock()
			return io.ErrClosedPipe
		}
		_, err := unix.Write(t.fd, frame)
		t.mu.RUnlock()
		if err == nil {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			if polls >= tapWriteMaxPolls {
				// Deliberate, bounded drop (documented above): the frame
				// is discarded, the TX chain still completes.
				slog.Debug("virtio-net: TAP queue full, dropping TX frame",
					"len", len(frame), "waited_ms", polls*tapWritePollMs)
				return fmt.Errorf("tap write: queue full after %d ms, frame dropped (%w)",
					polls*tapWritePollMs, unix.EAGAIN)
			}
			polls++
			if t.closed.Load() {
				return io.ErrClosedPipe
			}
			t.mu.RLock()
			fd := t.fd
			t.mu.RUnlock()
			pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
			revents, perr := pollIgnoreEINTR(pfd, tapWritePollMs)
			if perr != nil {
				return perr
			}
			if revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
				return fmt.Errorf("tun fd poll error: revents=%#x", revents)
			}
			continue
		}
		if t.closed.Load() {
			return io.ErrClosedPipe
		}
		return err
	}
}

// pollIgnoreEINTR polls pfd for timeoutMs and returns revents. EINTR restarts
// the poll, but each retry re-checks t.closed at the call site loop so Close
// still wins. The bounded retry keeps the total wait under control.
func pollIgnoreEINTR(pfd []unix.PollFd, timeoutMs int) (uint16, error) {
	for i := 0; i < 8; i++ {
		revents, err := unix.Poll(pfd, timeoutMs)
		if err == nil {
			return uint16(revents), nil
		}
		if !errors.Is(err, unix.EINTR) {
			return 0, err
		}
	}
	return 0, errors.New("poll: repeatedly interrupted")
}

// Close marks the TAP closed and closes the tun fd once no operation is in
// flight.
//
// The write lock here can only wait for one in-flight read/write syscall —
// polls happen outside the read lock — so Close is never blocked behind a
// full TAP queue or a spinning reader (finding 17).
func (t *TAP) Close() error {
	t.closed.Store(true)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.fd >= 0 {
		err := unix.Close(t.fd)
		t.fd = -1
		return err
	}
	return nil
}

var _ FrameBackend = (*TAP)(nil)
