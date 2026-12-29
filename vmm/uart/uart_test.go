package uart

import (
	"bytes"
	"testing"
)

func TestUARTTransmitAndLineBuffering(t *testing.T) {
	var out bytes.Buffer
	irqs := 0
	u := New(&out, func() { irqs++ })
	// Enable THRE interrupts (IER bit 1); this should raise an IRQ.
	u.Out(RegIER, 0x02)
	if irqs == 0 {
		t.Fatalf("expected IRQ when enabling THRE interrupt")
	}
	if iir := u.In(RegIIR); iir != 0x02 {
		t.Fatalf("IIR = %#x, want 0x02", iir)
	}
	if iir := u.In(RegIIR); iir != 0x01 {
		t.Fatalf("second IIR = %#x, want 0x01 (none pending)", iir)
	}
	for _, c := range []byte("hello\n") {
		u.Out(RegRBRTHR, c)
	}
	if got := out.String(); got != "hello\n" {
		t.Fatalf("output before flush = %q", got)
	}
	u.Out(RegRBRTHR, 'x')
	if out.String() != "hello\n" {
		t.Fatalf("partial line should be buffered, got %q", out.String())
	}
	u.Flush()
	if out.String() != "hello\nx" {
		t.Fatalf("after flush = %q", out.String())
	}
	if lsr := u.In(RegLSR); lsr&0x60 != 0x60 {
		t.Fatalf("LSR = %#x, want THRE|TEMT", lsr)
	}
	// DLAB switches port 0/1 to divisor latches.
	u.Out(RegLCR, 0x80)
	u.Out(RegRBRTHR, 0x0c)
	u.Out(RegIER, 0x00)
	if u.In(RegRBRTHR) != 0x0c || u.In(RegIER) != 0x00 {
		t.Fatalf("divisor latch readback failed")
	}
	u.Out(RegLCR, 0x03)
	if u.In(RegLCR) != 0x03 {
		t.Fatalf("LCR readback failed")
	}
}
