package virtio

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

func TestVsockTXRejectsOversizedChainBeforeRead(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()

	// Point a single guest TX descriptor at a chain length far larger than
	// header+max payload. The descriptor length alone must be rejected before
	// ReadAll/copying (the backing memory is much smaller than that length,
	// so reading it would fail too, but the point is we never allocate).
	binary.LittleEndian.PutUint64(h.mem[vsockDescTx:], vsockTxBuf)
	binary.LittleEndian.PutUint32(h.mem[vsockDescTx+8:], uint32(VsockHeaderSize+VsockMaxPayload+1))
	binary.LittleEndian.PutUint16(h.mem[vsockDescTx+12:], 0)
	binary.LittleEndian.PutUint16(h.mem[vsockDescTx+14:], 0)
	binary.LittleEndian.PutUint16(h.mem[vsockAvailTx+4:], 0)
	binary.LittleEndian.PutUint16(h.mem[vsockAvailTx+2:], 1)
	h.dev.Notify(1)

	if got := binary.LittleEndian.Uint16(h.mem[vsockUsedTx+2:]); got != 1 {
		t.Fatalf("over-cap TX chain not returned to used ring: used idx=%d", got)
	}
	if _, usedLen := usedElemAt(h.mem, vsockUsedTx, 0); usedLen != 0 {
		t.Fatalf("over-cap TX used len = %d, want 0", usedLen)
	}
}

func usedElemAt(mem []byte, usedBase int, i int) (uint32, uint32) {
	off := usedBase + 4 + i*8
	return binary.LittleEndian.Uint32(mem[off:]), binary.LittleEndian.Uint32(mem[off+4:])
}


// dialVsockHarness performs the host-initiated REQUEST/RESPONSE handshake
// against the test harness and returns the established host-side connection.
// respAlloc is the buf_alloc the guest advertises in its RESPONSE.
func dialVsockHarness(t *testing.T, h *vsockHarness, respAlloc uint32) *VsockConn {
	t.Helper()
	type dialResult struct {
		conn *VsockConn
		err  error
	}
	resCh := make(chan dialResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		c, err := h.dev.Dial(ctx, 52)
		var vc *VsockConn
		if c != nil {
			vc = c.(*VsockConn)
		}
		resCh <- dialResult{vc, err}
	}()
	reqHdr, _ := h.nextHostPacket()
	if reqHdr.Op != VsockOpRequest {
		t.Fatalf("expected REQUEST, got op=%d", reqHdr.Op)
	}
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: reqHdr.SrcPort,
		Type: VsockTypeStream, Op: VsockOpResponse, BufAlloc: respAlloc, FwdCnt: 0,
	}, nil)
	res := <-resCh
	if res.err != nil || res.conn == nil {
		t.Fatalf("Dial failed: conn=%v err=%v", res.conn, res.err)
	}
	return res.conn
}

// withholdRxBuffers advances the guest RX avail index to the device's current
// lastAvail so the device sees no new writable buffers. Used to model a guest
// that stops supplying RX buffers during a flood.
func withholdRxBuffers(h *vsockHarness) {
	q := h.dev.rx
	q.mu.Lock()
	last := q.lastAvail
	q.mu.Unlock()
	binary.LittleEndian.PutUint16(h.mem[vsockAvailRx+2:], last)
}

func TestVsockGuestCreditEnforced(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	conn := dialVsockHarness(t, h, 65536)

	payload := make([]byte, 4096)
	for i := range payload {
		payload[i] = byte(i)
	}
	// ourBufAlloc is 256 KiB: 64 * 4 KiB is accepted, the 65th packet
	// exceeds the advertised receive credit and must be dropped + RST.
	const accepted = int(vsockOurBufAlloc / 4096)
	for i := 0; i < accepted; i++ {
		h.sendGuestPacket(VsockHeader{
			SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: conn.localPort,
			Len: uint32(len(payload)), Type: VsockTypeStream, Op: VsockOpRW,
			BufAlloc: 65536, FwdCnt: 0,
		}, payload)
		h.dev.mu.Lock()
		bufLen := len(conn.rxBuf)
		h.dev.mu.Unlock()
		if bufLen > vsockMaxRxBufBytes {
			t.Fatalf("rxBuf grew to %d bytes after %d packets, cap %d", bufLen, i+1, vsockMaxRxBufBytes)
		}
	}
	h.dev.mu.Lock()
	if len(conn.rxBuf) != int(vsockOurBufAlloc) {
		h.dev.mu.Unlock()
		t.Fatalf("rxBuf = %d bytes, want full credit %d", len(conn.rxBuf), vsockOurBufAlloc)
	}
	h.dev.mu.Unlock()

	// One byte more is over credit: dropped, connection reset, RST emitted.
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: conn.localPort,
		Len: 1, Type: VsockTypeStream, Op: VsockOpRW,
		BufAlloc: 65536, FwdCnt: 0,
	}, []byte{0xaa})
	h.dev.mu.Lock()
	state, err := conn.state, conn.err
	rxLen := len(conn.rxBuf)
	h.dev.mu.Unlock()
	if state != vsockFailed || !errors.Is(err, ErrVsockCreditExceeded) {
		t.Fatalf("after over-credit RW: state=%v err=%v, want failed/ErrVsockCreditExceeded", state, err)
	}
	if rxLen != 0 {
		t.Fatalf("aborted connection retained %d buffered bytes", rxLen)
	}
	// Pending RST must reach the guest (remaining RX buffers exist).
	rst, _ := h.nextHostPacket()
	if rst.Op != VsockOpRst {
		t.Fatalf("expected RST after credit violation, got op=%d", rst.Op)
	}
	if _, err := conn.Read(make([]byte, 8)); !errors.Is(err, ErrVsockCreditExceeded) {
		t.Fatalf("Read after credit violation err=%v, want ErrVsockCreditExceeded", err)
	}
}

func TestVsockPendingRxRSTFloodBounded(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	// Withhold RX buffers so pendingRx cannot drain while the guest floods.
	withholdRxBuffers(h)
	for i := 0; i < vsockMaxPendingRxPackets+200; i++ {
		h.sendGuestPacket(VsockHeader{
			SrcCID: 3, DstCID: VsockHostCID, SrcPort: uint32(2000 + i), DstPort: 52,
			Type: VsockTypeStream, Op: VsockOpRW, BufAlloc: 4096,
		}, nil)
	}
	h.dev.mu.Lock()
	pkts := len(h.dev.pendingRx)
	bytes := h.dev.pendingRxBytes
	h.dev.mu.Unlock()
	if pkts > vsockMaxPendingRxPackets {
		t.Fatalf("pendingRx packets = %d, cap %d", pkts, vsockMaxPendingRxPackets)
	}
	if bytes > vsockMaxPendingRxBytes {
		t.Fatalf("pendingRx bytes = %d, cap %d", bytes, vsockMaxPendingRxBytes)
	}
	if pkts != vsockMaxPendingRxPackets {
		t.Fatalf("pendingRx packets = %d, want filled to cap %d", pkts, vsockMaxPendingRxPackets)
	}
}

func TestVsockPendingRxCreditUpdateCoalesced(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	conn := dialVsockHarness(t, h, 65536)
	withholdRxBuffers(h)

	for i := 0; i < 3; i++ {
		h.sendGuestPacket(VsockHeader{
			SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: conn.localPort,
			Type: VsockTypeStream, Op: VsockOpCreditRequest, BufAlloc: 65536, FwdCnt: 0,
		}, nil)
	}
	h.dev.mu.Lock()
	defer h.dev.mu.Unlock()
	count := 0
	for _, p := range h.dev.pendingRx {
		if p.hdr.Op == VsockOpCreditUpdate && p.hdr.SrcPort == conn.localPort && p.hdr.DstPort == 52 {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("pending CreditUpdate packets = %d, want coalesced to 1", count)
	}
}

func TestVsockPendingRxBackpressuresWrite(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	// Guest advertises an absurd buf_alloc (0xffffffff); host must clamp it.
	conn := dialVsockHarness(t, h, 0xffffffff)
	h.dev.mu.Lock()
	if conn.peerBufAlloc != vsockMaxPeerBufAlloc {
		h.dev.mu.Unlock()
		t.Fatalf("peerBufAlloc = %d, want clamped %d", conn.peerBufAlloc, vsockMaxPeerBufAlloc)
	}
	h.dev.mu.Unlock()
	withholdRxBuffers(h)

	_ = conn.SetWriteDeadline(time.Now().Add(40 * time.Millisecond))
	data := make([]byte, 4<<20)
	start := time.Now()
	n, err := conn.Write(data)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		// Expected once both bounded buffers are full.
	} else if err != nil {
		t.Fatalf("Write err = %v, want deadline exceeded under backpressure", err)
	} else {
		t.Fatalf("Write accepted %d/%d bytes without guest credit/RX buffers", n, len(data))
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("Write blocked too long: %v", time.Since(start))
	}
	maxAccepted := int64(vsockMaxPendingRxBytes + vsockWriteBufferCap)
	if int64(n) > maxAccepted {
		t.Fatalf("Write accepted %d bytes, want <= pendingRx+txPending cap %d", n, maxAccepted)
	}
	h.dev.mu.Lock()
	defer h.dev.mu.Unlock()
	if h.dev.pendingRxBytes > vsockMaxPendingRxBytes {
		t.Fatalf("pendingRxBytes = %d, cap %d", h.dev.pendingRxBytes, vsockMaxPendingRxBytes)
	}
	if len(h.dev.pendingRx) > vsockMaxPendingRxPackets {
		t.Fatalf("pendingRx packets = %d, cap %d", len(h.dev.pendingRx), vsockMaxPendingRxPackets)
	}
	if len(conn.txPending) > vsockWriteBufferCap {
		t.Fatalf("txPending = %d, cap %d", len(conn.txPending), vsockWriteBufferCap)
	}
}

func TestVsockForwardCountAheadIsProtocolError(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	conn := dialVsockHarness(t, h, 65536)
	// Host has sent zero bytes (txSent=0); guest claiming fwd_cnt=1 is
	// forged credit and must reset the connection.
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: conn.localPort,
		Type: VsockTypeStream, Op: VsockOpCreditUpdate, BufAlloc: 65536, FwdCnt: 1,
	}, nil)
	h.dev.mu.Lock()
	state, err := conn.state, conn.err
	h.dev.mu.Unlock()
	if state != vsockFailed || !errors.Is(err, ErrVsockProtocol) {
		t.Fatalf("state=%v err=%v, want failed/ErrVsockProtocol", state, err)
	}
	rst, _ := h.nextHostPacket()
	if rst.Op != VsockOpRst {
		t.Fatalf("expected RST on protocol error, got op=%d", rst.Op)
	}
}

func TestVsockBatchedTXRepliesPreserved(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()
	withholdRxBuffers(h)

	// Queue three REQUEST chains and kick the TX queue once with avail.idx=3.
	for i := 0; i < 3; i++ {
		hdr := VsockHeader{
			SrcCID: 3, DstCID: VsockHostCID, SrcPort: uint32(3000 + i), DstPort: 52,
			Type: VsockTypeStream, Op: VsockOpRequest, BufAlloc: 4096,
		}
		eh := hdr.Encode()
		bufAddr := uint64(vsockTxBuf + i*4096)
		copy(h.mem[bufAddr:], eh[:])
		descOff := uint64(vsockDescTx + i*16)
		binary.LittleEndian.PutUint64(h.mem[descOff:], bufAddr)
		binary.LittleEndian.PutUint32(h.mem[descOff+8:], VsockHeaderSize)
		binary.LittleEndian.PutUint16(h.mem[descOff+12:], 0)
		binary.LittleEndian.PutUint16(h.mem[descOff+14:], 0)
		binary.LittleEndian.PutUint16(h.mem[vsockAvailTx+4+i*2:], uint16(i))
	}
	binary.LittleEndian.PutUint16(h.mem[vsockAvailTx+2:], 3)
	h.dev.Notify(1)

	h.dev.mu.Lock()
	pending := append([]*vsockOutPacket(nil), h.dev.pendingRx...)
	h.dev.mu.Unlock()
	if len(pending) != 3 {
		t.Fatalf("pendingRx = %d packets, want 3 batched RST replies preserved", len(pending))
	}
	seen := map[uint32]bool{}
	for _, p := range pending {
		if p.hdr.Op != VsockOpRst {
			t.Fatalf("reply op = %d, want RST", p.hdr.Op)
		}
		seen[p.hdr.DstPort] = true
	}
	for i := 0; i < 3; i++ {
		if !seen[uint32(3000+i)] {
			t.Fatalf("missing RST for batch entry port %d: %v", 3000+i, seen)
		}
	}
}

func TestVsockCreditWraparoundAt4GiB(t *testing.T) {
	mem := make([]byte, 0x1000)
	d := NewVsockDevice(SliceMemory(mem), 3)
	// Host has sent through the 4 GiB wrap (txSent=0x10) and the guest has
	// forwarded all but the last 32 bytes (fwd_cnt=0xfffffff0). The true
	// inflight is 32 bytes, so with buf_alloc=1024 only 992 bytes are allowed.
	c := &VsockConn{
		d:            d,
		localPort:    1024,
		guestPort:    52,
		state:        vsockEstablished,
		peerBufAlloc: 1024,
		peerFwdCnt:   0xfffffff0,
		txSent:       0x10,
		ourBufAlloc:  vsockOurBufAlloc,
		txPending:    make([]byte, 1024),
		cond:         sync.NewCond(&d.mu),
	}
	d.conns[c.localPort] = c
	d.mu.Lock()
	c.flushTxLocked(d)
	remaining := len(c.txPending)
	sent := c.txSent
	rxBytes := d.pendingRxBytes
	d.mu.Unlock()
	if remaining != 32 {
		t.Fatalf("txPending remaining = %d, want 32 (credit 992 of 1024)", remaining)
	}
	if sent != 0x3f0 { // 0x10 + 992
		t.Fatalf("txSent = %#x, want 0x3f0", sent)
	}
	if rxBytes != 992 {
		t.Fatalf("pendingRxBytes = %d, want 992", rxBytes)
	}
}

func TestVsockReservedCIDDefensivelyReplaced(t *testing.T) {
	mem := make([]byte, 0x1000)
	for _, cid := range []uint64{0, 1, 2} {
		d := NewVsockDevice(SliceMemory(mem), cid)
		var cfg [8]byte
		d.ReadConfig(0, cfg[:])
		if got := binary.LittleEndian.Uint64(cfg[:]); got != VsockGuestCID {
			t.Fatalf("NewVsockDevice(cid=%d) advertised cid=%d, want default %d", cid, got, VsockGuestCID)
		}
	}
	d := NewVsockDevice(SliceMemory(mem), 7)
	var cfg [8]byte
	d.ReadConfig(0, cfg[:])
	if got := binary.LittleEndian.Uint64(cfg[:]); got != 7 {
		t.Fatalf("NewVsockDevice(cid=7) advertised cid=%d, want 7", got)
	}
}
