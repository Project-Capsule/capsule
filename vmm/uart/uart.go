// Package uart implements a minimal 16550-compatible UART for the legacy
// COM1..COM4 I/O ports. The guest kernel uses console=ttyS0 (COM1, port
// 0x3f8, IRQ4); the transmit path tees bytes to a host writer used to capture
// the VM serial console.
package uart

import (
	"io"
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
