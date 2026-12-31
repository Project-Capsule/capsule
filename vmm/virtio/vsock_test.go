package virtio

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestVsockHeaderEncodeDecode(t *testing.T) {
	h := VsockHeader{
		SrcCID:   VsockHostCID,
		DstCID:   VsockGuestCID,
		SrcPort:  1024,
		DstPort:  52,
		Len:      7,
		Type:     VsockTypeStream,
		Op:       VsockOpRW,
		Flags:    0,
		BufAlloc: 262144,
		FwdCnt:   1234,
	}
	b := h.Encode()
	if len(b) != VsockHeaderSize {
		t.Fatalf("encoded size %d", len(b))
	}
	got, err := DecodeVsockHeader(b[:])
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got != h {
		t.Fatalf("roundtrip mismatch:\n got %+v\nwant %+v", got, h)
	}
	if _, err := DecodeVsockHeader(make([]byte, 43)); err == nil {
		t.Fatalf("expected short header error")
	}
	// Verify the packed field offsets explicitly.
	if binary.LittleEndian.Uint64(b[0:8]) != h.SrcCID ||
		binary.LittleEndian.Uint64(b[8:16]) != h.DstCID ||
		binary.LittleEndian.Uint32(b[16:20]) != h.SrcPort ||
		binary.LittleEndian.Uint32(b[20:24]) != h.DstPort ||
		binary.LittleEndian.Uint32(b[24:28]) != h.Len ||
		binary.LittleEndian.Uint16(b[28:30]) != h.Type ||
		binary.LittleEndian.Uint16(b[30:32]) != h.Op ||
		binary.LittleEndian.Uint32(b[32:36]) != h.Flags ||
		binary.LittleEndian.Uint32(b[36:40]) != h.BufAlloc ||
		binary.LittleEndian.Uint32(b[40:44]) != h.FwdCnt {
		t.Fatalf("packed field offsets do not match virtio_vsock_hdr")
	}
}

type vsockHarness struct {
	t   *testing.T
	mem []byte
	dev *VsockDevice

	rxBase, txBase uint64
	rxConsumed     int
	txSeq          int
	// quiet marks packet waits issued from a goroutine that may outlive
	// the test (hPacketChan's drop assertions): timeouts return instead
	// of t.Fatalf, which panics the binary after test completion.
	quiet bool
}

const (
	vsockDescRx  = 0x1000
	vsockAvailRx = 0x2000
	vsockUsedRx  = 0x3000
	vsockDescTx  = 0x4000
	vsockAvailTx = 0x5000
	vsockUsedTx  = 0x6000
	vsockRxBuf   = 0x10000
	vsockTxBuf   = 0x20000
)

func newVsockHarness(t *testing.T) *vsockHarness {
	t.Helper()
	mem := make([]byte, 0x30000)
	dev := NewVsockDevice(SliceMemory(mem), 3)
	rx := &Queue{MaxSize: 64, Size: 8, Ready: true, DescAddr: vsockDescRx, AvailAddr: vsockAvailRx, UsedAddr: vsockUsedRx, mem: SliceMemory(mem)}
	tx := &Queue{MaxSize: 64, Size: 8, Ready: true, DescAddr: vsockDescTx, AvailAddr: vsockAvailTx, UsedAddr: vsockUsedTx, mem: SliceMemory(mem)}
	ev := &Queue{MaxSize: 64, mem: SliceMemory(mem)}
	dev.rx, dev.tx, dev.event = rx, tx, ev
	// Post 8 RX buffers (each a single writable descriptor).
	for i := 0; i < 8; i++ {
		off := vsockDescRx + i*16
		binary.LittleEndian.PutUint64(mem[off:], vsockRxBuf+uint64(i)*4096)
		binary.LittleEndian.PutUint32(mem[off+8:], 4096)
		binary.LittleEndian.PutUint16(mem[off+12:], DescFlagWrite)
		binary.LittleEndian.PutUint16(mem[off+14:], 0)
		binary.LittleEndian.PutUint16(mem[vsockAvailRx+4+i*2:], uint16(i))
	}
	binary.LittleEndian.PutUint16(mem[vsockAvailRx+2:], 8)
	dev.Activate()
	return &vsockHarness{t: t, mem: mem, dev: dev, rxBase: vsockRxBuf, txBase: vsockTxBuf}
}

func (h *vsockHarness) nextHostPacket() (VsockHeader, []byte) {
	h.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		// The device writes guest memory under dev.mu; take the same lock
		// while observing the used ring so the harness is race-clean when
		// Dial/Write runs concurrently on another goroutine.
		h.dev.mu.Lock()
		idx := binary.LittleEndian.Uint16(h.mem[vsockUsedRx+2:])
		if int(idx) > h.rxConsumed {
			off := vsockUsedRx + 4 + (h.rxConsumed%8)*8
			id := binary.LittleEndian.Uint32(h.mem[off:])
			length := binary.LittleEndian.Uint32(h.mem[off+4:])
			h.rxConsumed++
			if length < VsockHeaderSize || length > 4096 {
				h.dev.mu.Unlock()
				h.t.Fatalf("bad used length %d", length)
			}
			buf := h.mem[h.rxBase+uint64(id)*4096:]
			hdrBytes := append([]byte(nil), buf[:VsockHeaderSize]...)
			payload := append([]byte(nil), buf[VsockHeaderSize:length]...)
			h.dev.mu.Unlock()
			hdr, err := DecodeVsockHeader(hdrBytes)
			if err != nil {
				if h.quiet {
					return VsockHeader{}, nil
				}
				h.t.Fatal(err)
			}
			return hdr, payload
		}
		h.dev.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	if h.quiet {
		return VsockHeader{}, nil
	}
	h.t.Fatalf("timed out waiting for host->guest vsock packet")
	return VsockHeader{}, nil
}

func (h *vsockHarness) sendGuestPacket(hdr VsockHeader, payload []byte) {
	h.t.Helper()
	eh := hdr.Encode()
	buf := append(append([]byte(nil), eh[:]...), payload...)
	slot := h.txSeq % 8
	bufAddr := h.txBase + uint64(slot)*4096
	copy(h.mem[bufAddr:], buf)
	descOff := vsockDescTx + slot*16
	binary.LittleEndian.PutUint64(h.mem[descOff:], bufAddr)
	binary.LittleEndian.PutUint32(h.mem[descOff+8:], uint32(len(buf)))
	binary.LittleEndian.PutUint16(h.mem[descOff+12:], 0)
	binary.LittleEndian.PutUint16(h.mem[descOff+14:], 0)
	binary.LittleEndian.PutUint16(h.mem[vsockAvailTx+4+slot*2:], uint16(slot))
	h.txSeq++
	binary.LittleEndian.PutUint16(h.mem[vsockAvailTx+2:], uint16(h.txSeq))
	h.dev.Notify(1)
}

func TestVsockDialHandshakeDataAndClose(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()

	// Before activation (fresh device) Dial fails fast.
	fresh := NewVsockDevice(SliceMemory(make([]byte, 0x1000)), 3)
	if _, err := fresh.Dial(context.Background(), 52); !errors.Is(err, ErrVsockNotReady) {
		t.Fatalf("Dial before Activate err = %v, want ErrVsockNotReady", err)
	}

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
	if reqHdr.Op != VsockOpRequest || reqHdr.SrcCID != VsockHostCID || reqHdr.DstCID != 3 || reqHdr.DstPort != 52 || reqHdr.Type != VsockTypeStream {
		t.Fatalf("unexpected REQUEST header: %+v", reqHdr)
	}
	localPort := reqHdr.SrcPort
	// Guest accepts with RESPONSE advertising 64 KiB credit.
	resp := VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: localPort,
		Type: VsockTypeStream, Op: VsockOpResponse, BufAlloc: 65536, FwdCnt: 0,
	}
	h.sendGuestPacket(resp, nil)

	res := <-resCh
	if res.err != nil || res.conn == nil {
		t.Fatalf("Dial failed: conn=%v err=%v", res.conn, res.err)
	}
	conn := res.conn
	defer conn.Close()

	if _, ok := conn.LocalAddr().(vsockAddr); !ok {
		t.Fatalf("LocalAddr type %T", conn.LocalAddr())
	}

	// Host Write creates an RW packet on the guest RX queue.
	n, err := conn.Write([]byte("hello"))
	if err != nil || n != 5 {
		t.Fatalf("Write = %d, %v", n, err)
	}
	rw, payload := h.nextHostPacket()
	if rw.Op != VsockOpRW || rw.SrcPort != localPort || rw.DstPort != 52 || string(payload) != "hello" || rw.Len != 5 {
		t.Fatalf("unexpected RW packet: %+v payload=%q", rw, payload)
	}

	// Guest sends RW data back; conn.Read yields it.
	back := VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: localPort,
		Len: 4, Type: VsockTypeStream, Op: VsockOpRW, BufAlloc: 65536, FwdCnt: 5,
	}
	h.sendGuestPacket(back, []byte("pong"))
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 8)
	rn, err := conn.Read(buf)
	if err != nil || string(buf[:rn]) != "pong" {
		t.Fatalf("Read = %q, %v", buf[:rn], err)
	}

	// Close sends SHUTDOWN to the guest.
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	sh, _ := h.nextHostPacket()
	if sh.Op != VsockOpShutdown || sh.Flags&VsockShutdownSend == 0 {
		t.Fatalf("unexpected shutdown packet: %+v", sh)
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatalf("Write after Close should fail")
	}
}

func TestVsockDialResetAndRequestsRejected(t *testing.T) {
	h := newVsockHarness(t)
	defer h.dev.Close()

	// Guest->host REQUEST is refused with RST.
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 1234, DstPort: 52,
		Type: VsockTypeStream, Op: VsockOpRequest, BufAlloc: 4096,
	}, nil)
	rst, _ := h.nextHostPacket()
	if rst.Op != VsockOpRst || rst.DstPort != 1234 {
		t.Fatalf("expected RST, got %+v", rst)
	}

	// Dial receives RST for a port nobody listens on.
	errCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := h.dev.Dial(ctx, 52)
		errCh <- err
	}()
	req, _ := h.nextHostPacket()
	h.sendGuestPacket(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 52, DstPort: req.SrcPort,
		Type: VsockTypeStream, Op: VsockOpRst,
	}, nil)
	if err := <-errCh; !errors.Is(err, ErrVsockReset) {
		t.Fatalf("Dial err = %v, want ErrVsockReset", err)
	}
}
