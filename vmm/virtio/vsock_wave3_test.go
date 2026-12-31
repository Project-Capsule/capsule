package virtio

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// TestVsockPacketCIDValidation verifies the CID routing check: guest packets
// must carry SrcCID == guest CID and DstCID == host CID; anything else is
// dropped without a reply or connection effect.
func TestVsockPacketCIDValidation(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()

	// A packet with a forged source CID: dropped silently, no RST emitted.
	h.sendGuestPacket(VsockHeader{
		SrcCID: 99, DstCID: VsockHostCID, SrcPort: 52, DstPort: 1234,
		Type: VsockTypeStream, Op: VsockOpRequest,
	}, nil)
	select {
	case hdr, _ := <-hPacketChan(h):
		t.Fatalf("forged source CID got a reply: op=%d", hdr.Op)
	case <-time.After(200 * time.Millisecond):
	}
	// A packet addressed to another CID: dropped silently.
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: 77, SrcPort: 52, DstPort: 1234,
		Type: VsockTypeStream, Op: VsockOpRequest,
	}, nil)
	select {
	case hdr, _ := <-hPacketChan(h):
		t.Fatalf("wrong destination CID got a reply: op=%d", hdr.Op)
	case <-time.After(200 * time.Millisecond):
	}
	// An honest packet (from the guest CID to the host CID) still gets the
	// standard refusal.
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: 1234,
		Type: VsockTypeStream, Op: VsockOpRequest,
	}, nil)
	hdr, _ := h.nextHostPacket()
	if hdr.Op != VsockOpRst {
		t.Fatalf("honest REQUEST not refused with RST: op=%d", hdr.Op)
	}
}

// hPacketChan wraps pendingRx observation for the drop assertions above.
func hPacketChan(h *vsockHarness) <-chan VsockHeader {
	ch := make(chan VsockHeader, 1)
	go func() {
		// May still be running when the test has completed; never Fatal.
		// Sticky: sibling goroutines launched for earlier selects may
		// outlive this one, so the flag is never cleared on a harness
		// that has spawned a background wait.
		h.quiet = true
		hdr, _ := h.nextHostPacket()
		ch <- hdr
	}()
	return ch
}

// TestVsockSourcePortValidation verifies guest-internal isolation: only the
// guest port a connection was dialled to may inject data/RST/credit into it.
func TestVsockSourcePortValidation(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	conn := dialVsockHarness(t, h, 65536)

	// RW from a different guest port: must not reach the connection.
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 1337, DstPort: conn.localPort,
		Len: 8, Type: VsockTypeStream, Op: VsockOpRW, BufAlloc: 65536,
	}, []byte("injected"))
	if err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if n, err := conn.Read(buf); n != 0 || err == nil {
		t.Fatalf("injected data delivered: n=%d err=%v", n, err)
	}

	// Data from the correct guest port is still delivered.
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: conn.localPort,
		Len: 5, Type: VsockTypeStream, Op: VsockOpRW, FwdCnt: 0, BufAlloc: 65536,
	}, []byte("legit"))
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "legit" {
		t.Fatalf("legit data not delivered: n=%d err=%v", n, err)
	}
}

// TestVsockRWAfterShutdownRejected verifies that a guest which promised to
// stop sending (SHUTDOWN with the Send flag) and then keeps sending RW gets
// its host connection failed and removed (protocol violation teardown).
func TestVsockRWAfterShutdownRejected(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	conn := dialVsockHarness(t, h, 65536)

	// Guest half-closes its send side.
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: conn.localPort,
		Type: VsockTypeStream, Op: VsockOpShutdown, Flags: VsockShutdownSend,
	}, nil)
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 8)); err != io.EOF {
		t.Fatalf("Read after guest shutdown = %v, want EOF", err)
	}

	// Guest keeps sending: protocol violation → conn failed + RST reply +
	// removed from the port map.
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: conn.localPort,
		Len: 9, Type: VsockTypeStream, Op: VsockOpRW, FwdCnt: 0, BufAlloc: 65536,
	}, []byte("late data"))
	hdr, _ := h.nextHostPacket()
	if hdr.Op != VsockOpRst {
		t.Fatalf("RW after shutdown not answered with RST: op=%d", hdr.Op)
	}
	h.dev.mu.Lock()
	_, exists := h.dev.conns[conn.localPort]
	h.dev.mu.Unlock()
	if exists {
		t.Fatalf("protocol-violating connection not removed from d.conns")
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 8)); err != ErrVsockProtocol {
		t.Fatalf("Read after violation = %v, want ErrVsockProtocol", err)
	}
}

// TestVsockEOFSticky verifies that once the guest half-closes its send side,
// reads keep returning EOF (never block again) until the connection fails.
func TestVsockEOFSticky(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	conn := dialVsockHarness(t, h, 65536)

	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: conn.localPort,
		Type: VsockTypeStream, Op: VsockOpShutdown, Flags: VsockShutdownSend,
	}, nil)
	for i := 0; i < 3; i++ {
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Read(make([]byte, 8)); err != io.EOF {
			t.Fatalf("read %d after shutdown = %v, want EOF", i, err)
		}
	}
}

// TestVsockDialTimeoutSendsRST verifies that a dial that times out (or is
// cancelled) tells the guest the attempt is dead instead of leaving a silent
// zombie on the guest side.
func TestVsockDialTimeoutSendsRST(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()

	// Guest never answers the REQUEST: dial fails on ctx timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := h.dev.Dial(ctx, 52); err == nil {
		t.Fatalf("dial succeeded without a guest response")
	}
	// The guest should see an RST for the abandoned connection (after the
	// original REQUEST, which is still queued in order).
	req, _ := h.nextHostPacket()
	if req.Op != VsockOpRequest {
		t.Fatalf("expected the queued REQUEST first, got op=%d", req.Op)
	}
	hdr, _ := h.nextHostPacket()
	if hdr.Op != VsockOpRst {
		t.Fatalf("dial timeout produced op=%d, want RST", hdr.Op)
	}
}

// TestVsockProtocolErrorTearsDownHostConn verifies that a credit forgery
// (fwd_cnt ahead of txSent) fails the host-side connection: Read unblocks
// with an error and the connection is removed from the port map (no zombie).
func TestVsockProtocolErrorTearsDownHostConn(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	conn := dialVsockHarness(t, h, 65536)

	readDone := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 64))
		readDone <- err
	}()
	time.Sleep(50 * time.Millisecond) // let Read block

	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: conn.localPort,
		Type: VsockTypeStream, Op: VsockOpCreditUpdate,
		FwdCnt: conn.txSent + 100, BufAlloc: 65536, // forged forward credit
	}, nil)

	select {
	case err := <-readDone:
		if err != ErrVsockProtocol {
			t.Fatalf("blocked Read unblocked with %v, want ErrVsockProtocol", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("blocked Read not unblocked by the protocol-error teardown")
	}
	h.dev.mu.Lock()
	_, exists := h.dev.conns[conn.localPort]
	h.dev.mu.Unlock()
	if exists {
		t.Fatalf("failed connection left in d.conns")
	}
	hdr, _ := h.nextHostPacket()
	if hdr.Op != VsockOpRst {
		t.Fatalf("protocol error produced op=%d, want RST", hdr.Op)
	}
}

// TestVsockConnReadDeadlineStillWorks is a small sanity companion to the
// teardown tests: deadlines and the net.Conn surface remain functional.
func TestVsockConnReadDeadlineStillWorks(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	conn := dialVsockHarness(t, h, 65536)
	var _ net.Conn = conn
	if err := conn.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 8)); err == nil {
		t.Fatalf("Read with elapsed deadline unexpectedly returned data")
	}
}
