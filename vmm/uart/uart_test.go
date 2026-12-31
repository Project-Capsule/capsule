package uart

import (
	"bytes"
	"os"
	"sync"
	"testing"
	"time"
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

func TestUARTIRQOnlyOnTXTransition(t *testing.T) {
	var out bytes.Buffer
	irqs := 0
	u := New(&out, func() { irqs++ })
	u.Out(RegIER, 0x02)
	if irqs != 1 {
		t.Fatalf("enabling THRE irq count = %d, want 1", irqs)
	}
	// Many bytes without the guest acknowledging IIR must not re-pulse the
	// host IRQ line on every byte.
	for i := 0; i < 1000; i++ {
		u.Out(RegRBRTHR, 'a')
		if i%127 == 0 {
			u.Out(RegRBRTHR, '\n')
		}
	}
	u.Flush()
	if irqs != 1 {
		t.Fatalf("after 1000 bytes without IIR read irqs = %d, want 1", irqs)
	}
	// Reading IIR clears txInt; the next byte raises a fresh edge.
	if iir := u.In(RegIIR); iir != 0x02 {
		t.Fatalf("IIR = %#x, want 0x02", iir)
	}
	u.Out(RegRBRTHR, 'b')
	if irqs != 2 {
		t.Fatalf("after IIR clear + byte irqs = %d, want 2", irqs)
	}
}

func TestCappedWriterRollingTail(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "serial-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const limit = 1024
	w := NewCappedWriter(f, limit)

	var all []byte
	for i := 0; i < 100; i++ {
		chunk := bytes.Repeat([]byte{byte('a' + i%26)}, 37)
		all = append(all, chunk...)
		if n, err := w.Write(chunk); err != nil || n != len(chunk) {
			t.Fatalf("Write chunk %d = %d, %v", i, n, err)
		}
		st, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if st.Size() > limit {
			t.Fatalf("file size %d exceeds cap %d after chunk %d", st.Size(), limit, i)
		}
	}
	// One huge write larger than the cap keeps only its own latest bytes.
	big := make([]byte, limit*3)
	for i := range big {
		big[i] = byte('0' + i%10)
	}
	if n, err := w.Write(big); err != nil || n != len(big) {
		t.Fatalf("big Write = %d, %v", n, err)
	}
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != limit {
		t.Fatalf("after big write size = %d, want %d", st.Size(), limit)
	}
	got, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, big[len(big)-limit:]) {
		t.Fatalf("retained tail mismatch after big write")
	}
	// A moderate write after a big one keeps the suffix spanning the boundary.
	more := []byte("TAIL-MARKER-123")
	if _, err := w.Write(more); err != nil {
		t.Fatal(err)
	}
	st, err = f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > limit {
		t.Fatalf("file size %d exceeds cap %d after tail write", st.Size(), limit)
	}
	got, err = os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	// Overflow compaction retains the most recent half of the previous file
	// and then appends the new bytes, yielding a contiguous suffix of the
	// stream.
	want := append(append([]byte(nil), big[len(big)-limit/2:]...), more...)
	if !bytes.Equal(got, want) {
		t.Fatalf("retained tail = %q..., want suffix of %d bytes (%q...)", got[max(0, len(got)-32):], len(want), want[max(0, len(want)-32):])
	}
	if st.Size() != int64(len(want)) {
		t.Fatalf("after rollover file size = %d, want %d", st.Size(), len(want))
	}
	_ = all
}

// blockingWriter blocks on its first Write until release is closed.
type blockingWriter struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	n       int
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	b.mu.Lock()
	b.n += len(p)
	b.mu.Unlock()
	return len(p), nil
}

func TestAsyncWriterDropOnFullNonBlocking(t *testing.T) {
	sink := &blockingWriter{started: make(chan struct{}), release: make(chan struct{})}
	a := NewAsyncWriter(sink)
	// First Write blocks in the worker; wait until it is in the sink.
	if _, err := a.Write(bytes.Repeat([]byte("x"), 128)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sink.started:
	case <-time.After(2 * time.Second):
		t.Fatalf("worker never started")
	}
	// Fill and overflow the bounded queue from the caller (would hang if
	// Write went through to the blocked sink synchronously).
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 10000; i++ {
			_, _ = a.Write(bytes.Repeat([]byte("y"), 128))
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("AsyncWriter.Write blocked while sink was stalled")
	}
	close(sink.release)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	total := sink.n
	sink.mu.Unlock()
	// At most one in-flight chunk + queue capacity + one extra racing chunk
	// can be accepted; the rest were dropped.
	maxBytes := (asyncSerialQueueLen + 2) * asyncSerialChunkBytes
	if total > maxBytes {
		t.Fatalf("sink received %d bytes, want bounded <= %d", total, maxBytes)
	}
	if total == 0 {
		t.Fatalf("sink received nothing")
	}
}
