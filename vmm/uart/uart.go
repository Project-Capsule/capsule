// Package uart implements a minimal 16550-compatible UART for the legacy
// COM1..COM4 I/O ports. The guest kernel uses console=ttyS0 (COM1, port
// 0x3f8, IRQ4); the transmit path tees bytes to a host writer used to capture
// the VM serial console.
package uart

import (
	"io"
	"os"
	"sync"
)

// Register offsets relative to the UART base port.
const (
	RegRBRTHR = 0
	RegIER    = 1
	RegIIR    = 2
	RegLCR    = 3
	RegMCR    = 4
	RegLSR    = 5
	RegMSR    = 6
	RegSCR    = 7
)

// UART is a transmit-only 16550 emulation. Received data is not fed into the
// guest (the serial console is one-way in Capsule), so RBR always reads zero
// and the data-ready line is never raised.
type UART struct {
	mu  sync.Mutex
	out io.Writer
	irq func()

	ier     byte
	lcr     byte
	mcr     byte
	msr     byte
	scr     byte
	dll     byte
	dlm     byte
	txInt   bool
	pending []byte
}

// New returns a UART writing transmit bytes to out. irq, if non-nil, is
// invoked when the UART raises its interrupt line (the caller pulses the
// corresponding ISA IRQ via KVM_IRQ_LINE).
func New(out io.Writer, irq func()) *UART {
	if out == nil {
		out = io.Discard
	}
	return &UART{out: out, irq: irq, msr: 0xb0}
}

func (u *UART) dlab() bool { return u.lcr&0x80 != 0 }

// In reads one UART register.
func (u *UART) In(offset int) byte {
	u.mu.Lock()
	defer u.mu.Unlock()
	offset &= 7
	switch offset {
	case RegRBRTHR:
		if u.dlab() {
			return u.dll
		}
		return 0
	case RegIER:
		if u.dlab() {
			return u.dlm
		}
		return u.ier
	case RegIIR:
		if u.txInt {
			u.txInt = false
			return 0x02 // transmitted holding register empty (no FIFO)
		}
		return 0x01 // no interrupt pending
	case RegLCR:
		return u.lcr
	case RegMCR:
		return u.mcr
	case RegLSR:
		// THRE (0x20) | TEMT (0x40): transmitter always ready.
		return 0x60
	case RegMSR:
		return u.msr
	case RegSCR:
		return u.scr
	}
	return 0
}

// Out writes one UART register.
func (u *UART) Out(offset int, val byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	offset &= 7
	switch offset {
	case RegRBRTHR:
		if u.dlab() {
			u.dll = val
			return
		}
		u.pending = append(u.pending, val)
		if val == '\n' || len(u.pending) >= 128 {
			u.flushLocked()
		}
		u.raiseTxLocked()
	case RegIER:
		if u.dlab() {
			u.dlm = val
			return
		}
		u.ier = val & 0x0f
		if u.ier&0x02 != 0 {
			u.raiseTxLocked()
		} else {
			u.txInt = false
		}
	case RegIIR:
		// FCR: FIFO control writes are ignored; the emulated UART behaves
		// like a non-FIFO 16550 with an always-ready transmitter.
	case RegLCR:
		u.lcr = val
	case RegMCR:
		u.mcr = val
	case RegSCR:
		u.scr = val
	}
}

func (u *UART) raiseTxLocked() {
	if u.ier&0x02 == 0 {
		return
	}
	if u.txInt {
		// The TX interrupt is already asserted (txInt stays true until the
		// guest reads IIR or disables the interrupt). Pulse only on the
		// false->true edge: re-pulsing on every byte did two KVM_IRQ_LINE
		// ioctls per guest byte under pioMu.
		return
	}
	u.txInt = true
	if u.irq != nil {
		u.irq()
	}
}

func (u *UART) flushLocked() {
	if len(u.pending) == 0 {
		return
	}
	_, _ = u.out.Write(u.pending)
	u.pending = u.pending[:0]
}

// Flush writes any buffered console bytes to the sink. Call on shutdown so
// the last partial line is not lost.
func (u *UART) Flush() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.flushLocked()
}

// SerialLogLimit is the default maximum bytes retained for a VM's host-backed
// serial console log. The log lives on the /run tmpfs; without a cap a guest
// printing to /dev/ttyS0 can fill tmpfs and break capsuled's own state and
// every other workload on the box. Keeping the latest 8 MiB preserves the
// useful tail of a boot or crash log while bounding disk usage per VM.
const SerialLogLimit int64 = 8 << 20

// CappedWriter is an io.Writer over an *os.File that keeps at most maxBytes in
// the file and retains the latest bytes (a rolling tail). Content read from
// offset 0 is always a contiguous suffix of everything written, in order, so
// SerialLogs can keep reading the plain file without a sidecar index.
//
// Compaction runs when an append would exceed the cap: it keeps the most
// recent half of the file (or just enough to fit a large single write) and
// then appends the new bytes. Rewriting half the cap per half-cap of new input
// is amortized O(1) work per byte and keeps the file size <= maxBytes at all
// times.
//
// The backing file must be opened read-write (os.O_RDWR) because compaction
// reads back the retained tail.
type CappedWriter struct {
	mu   sync.Mutex
	f    *os.File
	max  int64
	size int64
}

// NewCappedWriter wraps f with a rolling maxBytes cap. If the file already
// contains more than maxBytes, only its latest maxBytes are retained.
func NewCappedWriter(f *os.File, maxBytes int64) *CappedWriter {
	if maxBytes <= 0 {
		maxBytes = SerialLogLimit
	}
	w := &CappedWriter{f: f, max: maxBytes}
	if st, err := f.Stat(); err == nil {
		if st.Size() > maxBytes {
			if err := w.compactLocked(maxBytes); err == nil {
				return w
			}
		}
		w.size = st.Size()
		if w.size < 0 {
			w.size = 0
		}
	}
	return w
}

// resetLocked replaces the file contents with data, keeping the file size at
// len(data). Caller holds w.mu.
func (w *CappedWriter) resetLocked(data []byte) error {
	if err := w.f.Truncate(0); err != nil {
		return err
	}
	if len(data) > 0 {
		if _, err := w.f.WriteAt(data, 0); err != nil {
			return err
		}
	}
	w.size = int64(len(data))
	return nil
}

// compactLocked retains the last keep bytes of the file and truncates the
// rest. Caller holds w.mu.
func (w *CappedWriter) compactLocked(keep int64) error {
	if keep > w.size {
		keep = w.size
	}
	if keep <= 0 {
		return w.resetLocked(nil)
	}
	buf := make([]byte, keep)
	n, err := w.f.ReadAt(buf, w.size-keep)
	if err != nil && err != io.EOF {
		return err
	}
	if int64(n) != keep {
		return io.ErrUnexpectedEOF
	}
	return w.resetLocked(buf)
}

// Write appends p to the rolling file, dropping only bytes that fall out of
// the retained maxBytes tail. It always reports len(p) consumed so callers
// (the serial sink worker) never treat cap enforcement as an I/O error.
func (w *CappedWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	orig := len(p)
	if int64(len(p)) >= w.max {
		// A single write at or over the cap replaces the whole file with its
		// own latest maxBytes.
		tail := p[int64(len(p))-w.max:]
		if err := w.resetLocked(tail); err != nil {
			return 0, err
		}
		return orig, nil
	}
	if w.size+int64(len(p)) > w.max {
		keep := w.max / 2
		if int64(len(p)) > w.max-keep {
			keep = w.max - int64(len(p))
		}
		if keep < 0 {
			keep = 0
		}
		if err := w.compactLocked(keep); err != nil {
			return 0, err
		}
	}
	n, err := w.f.WriteAt(p, w.size)
	w.size += int64(n)
	if err != nil {
		return 0, err
	}
	if n != len(p) {
		return 0, io.ErrShortWrite
	}
	return orig, nil
}

// Size returns the current number of bytes retained in the backing file.
func (w *CappedWriter) Size() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.size
}

const (
	asyncSerialChunkBytes = 512
	asyncSerialQueueLen   = 256
)

// AsyncWriter decouples the UART PIO path (which runs synchronously on a vCPU
// thread under Machine.pioMu) from a serial sink that may do file I/O or
// compaction. Write copies each chunk into a bounded queue and returns
// immediately; a single worker goroutine drains the queue to out.
//
// Drop policy: when the queue is full, the new chunk is dropped and Write
// still reports len(p) consumed. Serial console output is best-effort
// diagnostics; dropping bytes under a guest console flood bounds both memory
// (queue capacity) and per-byte work on the vCPU path, and never blocks PIO
// handling or teardown. Close stops accepting writes, drains everything
// already queued, and waits for the worker.
type AsyncWriter struct {
	mu        sync.Mutex
	closed    bool
	out       io.Writer
	ch        chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

// NewAsyncWriter starts an AsyncWriter forwarding to out (io.Discard if nil).
func NewAsyncWriter(out io.Writer) *AsyncWriter {
	if out == nil {
		out = io.Discard
	}
	a := &AsyncWriter{
		out:  out,
		ch:   make(chan []byte, asyncSerialQueueLen),
		done: make(chan struct{}),
	}
	go a.run()
	return a
}

func (a *AsyncWriter) run() {
	defer close(a.done)
	for chunk := range a.ch {
		_, _ = a.out.Write(chunk)
	}
}

// Write enqueues p in bounded chunks without blocking. Chunks dropped because
// the queue is full are reported as consumed; see the type comment.
func (a *AsyncWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	orig := len(p)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return 0, io.ErrClosedPipe
	}
	for len(p) > 0 {
		n := len(p)
		if n > asyncSerialChunkBytes {
			n = asyncSerialChunkBytes
		}
		chunk := append([]byte(nil), p[:n]...)
		select {
		case a.ch <- chunk:
		default:
			// Queue full: drop this and any remaining bytes of p.
			return orig, nil
		}
		p = p[n:]
	}
	return orig, nil
}

// Close flushes queued chunks and stops the worker. Idempotent.
func (a *AsyncWriter) Close() error {
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		close(a.ch)
		a.mu.Unlock()
		<-a.done
	})
	return nil
}
