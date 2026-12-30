package virtio

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Errors surfaced by the vsock host bridge.
var (
	ErrVsockNotReady = errors.New("vsock: guest driver not ready")
	ErrVsockReset    = errors.New("vsock: connection reset by guest")
)

const (
	vsockOurBufAlloc     uint32 = 256 * 1024
	vsockCreditThreshold uint32 = 64 * 1024
	vsockMaxRWChunk             = 16 * 1024
	vsockWriteBufferCap         = 512 * 1024
	vsockPortFirst       uint32 = 1024
)

type vsockConnState int

const (
	vsockConnecting vsockConnState = iota
	vsockEstablished
	vsockFailed
	vsockClosed
)

// vsockOutPacket is a packet queued for delivery to the guest RX virtqueue.
type vsockOutPacket struct {
	hdr     VsockHeader
	payload []byte
}

// VsockDevice implements a virtio-vsock device with a host-side in-process
// connection API. Capsuled's adapter dials guest ports through Dial; no
// external vhost or proxy process is involved.
type VsockDevice struct {
	mu        sync.Mutex
	mem       Memory
	cid       uint64
	rx        *Queue
	tx        *Queue
	event     *Queue
	irq       func()
	activated bool
	closed    bool
	onPanic   func(error)

	conns     map[uint32]*VsockConn // keyed by host-side (local) port
	nextPort  uint32
	pendingRx []*vsockOutPacket
}

// NewVsockDevice creates a virtio-vsock device advertising guest CID cid.
// Three queues are exposed (RX=0, TX=1, event=2) as required by the Linux
// virtio_vsock driver.
func NewVsockDevice(mem Memory, cid uint64) *VsockDevice {
	if cid == 0 {
		cid = VsockGuestCID
	}
	return &VsockDevice{
		mem:      mem,
		cid:      cid,
		rx:       NewQueue(256, mem),
		tx:       NewQueue(256, mem),
		event:    NewQueue(64, mem),
		conns:    make(map[uint32]*VsockConn),
		nextPort: vsockPortFirst,
	}
}

func (d *VsockDevice) DeviceID() uint32 { return DeviceIDVsock }

func (d *VsockDevice) Features() uint64 { return FeatureVersion1 }

func (d *VsockDevice) ReadConfig(offset uint64, p []byte) {
	var cid [8]byte
	binary.LittleEndian.PutUint64(cid[:], d.cid)
	for i := range p {
		o := offset + uint64(i)
		if o < uint64(len(cid)) {
			p[i] = cid[o]
		} else {
			p[i] = 0
		}
	}
}

func (d *VsockDevice) WriteConfig(uint64, []byte) {}

func (d *VsockDevice) Queues() []*Queue { return []*Queue{d.rx, d.tx, d.event} }

func (d *VsockDevice) SetIRQ(raise func()) { d.irq = raise }

// SetPanicHandler installs the per-VM fatal callback for goroutine panics.
func (d *VsockDevice) SetPanicHandler(fn func(error)) {
	d.mu.Lock()
	d.onPanic = fn
	d.mu.Unlock()
}

func (d *VsockDevice) Activate() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.activated = true
	d.flushAndRaiseLocked()
}

func (d *VsockDevice) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.activated = false
	d.pendingRx = nil
	for port, c := range d.conns {
		c.state = vsockFailed
		c.err = ErrVsockReset
		c.cond.Broadcast()
		delete(d.conns, port)
	}
}

// Close tears down all host-side connections (waking blocked callers) and
// discards queued packets. Idempotent.
func (d *VsockDevice) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	d.pendingRx = nil
	for port, c := range d.conns {
		if c.state != vsockClosed {
			c.state = vsockClosed
			c.err = net.ErrClosed
		}
		c.cond.Broadcast()
		delete(d.conns, port)
	}
	return nil
}

// flushAndRaiseLocked flushes queued host->guest packets into the RX queue
// and raises an interrupt if any descriptor was returned. Caller holds d.mu.
func (d *VsockDevice) flushAndRaiseLocked() {
	if d.flushRxLocked() && d.irq != nil {
		d.irq()
	}
}

// flushRxLocked drains pendingRx into available RX descriptor chains. Each
// chain carries one packet; if a chain is smaller than a data packet's
// payload, the payload is split across multiple RW packets (valid for
// stream sockets). Caller holds d.mu.
func (d *VsockDevice) flushRxLocked() bool {
	usedAny := false
	limit := int(d.rx.SizeSnapshot())
	for processed := 0; processed < limit && len(d.pendingRx) > 0; processed++ {
		chain, err := d.rx.PopChain()
		if chain == nil {
			break
		}
		if err != nil {
			_ = d.rx.PushUsed(chain.Head, 0)
			usedAny = true
			continue
		}
		capBytes := chain.WritableLen()
		if capBytes < VsockHeaderSize {
			// Buffer too small for even a header; return it and try the
			// next one.
			_ = d.rx.PushUsed(chain.Head, 0)
			usedAny = true
			continue
		}
		pkt := d.pendingRx[0]
		maxPayload := capBytes - VsockHeaderSize
		payload := pkt.payload
		if uint64(len(payload)) > maxPayload {
			payload = payload[:maxPayload]
		}
		hdr := pkt.hdr
		hdr.Len = uint32(len(payload))
		// Every outgoing packet carries our current credit state.
		hdr.BufAlloc = vsockOurBufAlloc
		hdr.SrcCID = VsockHostCID
		hdr.DstCID = d.cid
		hdr.Type = VsockTypeStream
		eh := hdr.Encode()
		buf := make([]byte, VsockHeaderSize+len(payload))
		copy(buf, eh[:])
		copy(buf[VsockHeaderSize:], payload)
		if werr := chain.WriteWritable(d.mem, buf); werr != nil {
			_ = d.rx.PushUsed(chain.Head, 0)
			usedAny = true
			continue
		}
		if perr := d.rx.PushUsed(chain.Head, uint32(len(buf))); perr != nil {
			break
		}
		if len(payload) == len(pkt.payload) {
			d.pendingRx = d.pendingRx[1:]
		} else {
			pkt.payload = pkt.payload[len(payload):]
			pkt.hdr.Len = uint32(len(pkt.payload))
		}
		usedAny = true
	}
	return usedAny
}

// Notify processes a guest kick on RX (0), TX (1) or event (2) queues.
func (d *VsockDevice) Notify(q int) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	switch q {
	case 0:
		d.flushAndRaiseLocked()
	case 1:
		d.processTxLocked()
	}
	d.mu.Unlock()
}

func (d *VsockDevice) processTxLocked() {
	usedAny := false
	var replies []*vsockOutPacket
	limit := int(d.tx.SizeSnapshot())
	for processed := 0; processed < limit; processed++ {
		chain, err := d.tx.PopChain()
		if chain == nil {
			break
		}
		if err != nil {
			_ = d.tx.PushUsed(chain.Head, 0)
			usedAny = true
			continue
		}
		// Check total readable chain length against header+max payload before
		// copying any bytes, then read just the header, then the capped
		// payload. Malformed/oversized chains are dropped without ever
		// ReadAll-ing guest-controlled sizes.
		total := chain.ReadableLen()
		if total < VsockHeaderSize || total > uint64(VsockHeaderSize+VsockMaxPayload) {
			_ = d.tx.PushUsed(chain.Head, 0)
			usedAny = true
			continue
		}
		hdrBuf, herr := chain.ReadOutPrefix(d.mem, VsockHeaderSize)
		if herr != nil || len(hdrBuf) < VsockHeaderSize {
			_ = d.tx.PushUsed(chain.Head, 0)
			usedAny = true
			continue
		}
		hdr, derr := DecodeVsockHeader(hdrBuf)
		if derr == nil && hdr.Len <= VsockMaxPayload &&
			uint64(VsockHeaderSize)+uint64(hdr.Len) <= total {
			data, rerr := chain.ReadOutCapped(d.mem, uint64(VsockHeaderSize+VsockMaxPayload))
			if rerr == nil && len(data) >= VsockHeaderSize+int(hdr.Len) {
				payload := data[VsockHeaderSize : VsockHeaderSize+int(hdr.Len)]
				replies = d.handleGuestPacketLocked(hdr, payload)
			}
		}
		_ = d.tx.PushUsed(chain.Head, 0)
		usedAny = true
	}
	for _, p := range replies {
		d.pendingRx = append(d.pendingRx, p)
	}
	if usedAny || len(replies) > 0 {
		d.flushAndRaiseLocked()
	}
}

func (d *VsockDevice) makePacketLocked(srcPort, dstPort uint32, op uint16, flags uint32, payload []byte) *vsockOutPacket {
	return &vsockOutPacket{
		hdr: VsockHeader{
			SrcCID:   VsockHostCID,
			DstCID:   d.cid,
			SrcPort:  srcPort,
			DstPort:  dstPort,
			Len:      uint32(len(payload)),
			Type:     VsockTypeStream,
			Op:       op,
			Flags:    flags,
			BufAlloc: vsockOurBufAlloc,
			FwdCnt:   0,
		},
		payload: payload,
	}
}

func (d *VsockDevice) makeRstForGuestPacketLocked(hdr VsockHeader) *vsockOutPacket {
	return d.makePacketLocked(hdr.DstPort, hdr.SrcPort, VsockOpRst, 0, nil)
}

func (d *VsockDevice) handleGuestPacketLocked(hdr VsockHeader, payload []byte) []*vsockOutPacket {
	if hdr.Type != VsockTypeStream {
		return []*vsockOutPacket{d.makeRstForGuestPacketLocked(hdr)}
	}
	if hdr.Op == VsockOpRequest {
		// We do not expose host-side listeners; refuse new guest-initiated
		// connections.
		return []*vsockOutPacket{d.makeRstForGuestPacketLocked(hdr)}
	}
	conn, ok := d.conns[hdr.DstPort]
	if !ok {
		if hdr.Op == VsockOpRst {
			return nil
		}
		return []*vsockOutPacket{d.makeRstForGuestPacketLocked(hdr)}
	}
	if hdr.Op != VsockOpRst && hdr.Op != VsockOpInvalid {
		conn.peerBufAlloc = hdr.BufAlloc
		conn.peerFwdCnt = hdr.FwdCnt
	}
	switch hdr.Op {
	case VsockOpResponse:
		if conn.state == vsockConnecting {
			conn.state = vsockEstablished
			conn.cond.Broadcast()
		} else if conn.state == vsockFailed || conn.state == vsockClosed {
			return []*vsockOutPacket{d.makeRstForGuestPacketLocked(hdr)}
		}
	case VsockOpRst:
		if conn.state != vsockClosed {
			conn.state = vsockFailed
			conn.err = ErrVsockReset
		}
		conn.cond.Broadcast()
		return nil
	case VsockOpRW:
		if conn.state != vsockEstablished {
			return []*vsockOutPacket{d.makeRstForGuestPacketLocked(hdr)}
		}
		conn.rxBuf = append(conn.rxBuf, payload...)
		conn.cond.Broadcast()
	case VsockOpShutdown:
		if hdr.Flags&VsockShutdownSend != 0 {
			conn.peerClosedTx = true
		}
		if hdr.Flags&VsockShutdownRcv != 0 {
			conn.peerClosedRx = true
		}
		conn.cond.Broadcast()
	case VsockOpCreditUpdate:
		// Credit fields were updated above.
	case VsockOpCreditRequest:
		conn.lastCreditAdvertised = conn.ourFwdCnt
		if conn.state == vsockEstablished {
			conn.flushTxLocked(d)
		}
		p := d.makePacketLocked(conn.localPort, conn.guestPort, VsockOpCreditUpdate, 0, nil)
		p.hdr.BufAlloc = conn.ourBufAlloc
		p.hdr.FwdCnt = conn.ourFwdCnt
		return []*vsockOutPacket{p}
	default:
		return []*vsockOutPacket{d.makeRstForGuestPacketLocked(hdr)}
	}
	if conn.state == vsockEstablished {
		conn.flushTxLocked(d)
	}
	conn.cond.Broadcast()
	return nil
}

// Dial opens a stream connection from the host to the guest port, performing
// the virtio-vsock REQUEST/RESPONSE handshake. It fails fast with
// ErrVsockNotReady while the guest driver is not yet active or has not posted
// RX buffers, so callers can retry cheaply during guest boot.
func (d *VsockDevice) Dial(ctx context.Context, port uint32) (net.Conn, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !d.activated {
		d.mu.Unlock()
		return nil, ErrVsockNotReady
	}
	localPort, ok := d.allocPortLocked()
	if !ok {
		d.mu.Unlock()
		return nil, errors.New("vsock: no free host port")
	}
	conn := &VsockConn{
		d:           d,
		localPort:   localPort,
		guestPort:   port,
		state:       vsockConnecting,
		ourBufAlloc: vsockOurBufAlloc,
		cond:        sync.NewCond(&d.mu),
	}
	d.conns[localPort] = conn
	req := d.makePacketLocked(localPort, port, VsockOpRequest, 0, nil)
	req.hdr.BufAlloc = conn.ourBufAlloc
	req.hdr.FwdCnt = conn.ourFwdCnt
	d.pendingRx = append(d.pendingRx, req)
	d.flushAndRaiseLocked()
	// If the request could not be handed to the guest yet (no RX buffers),
	// withdraw it and report not-ready rather than stalling the whole dial
	// timeout.
	stillPending := false
	for i, p := range d.pendingRx {
		if p == req {
			d.pendingRx = append(d.pendingRx[:i], d.pendingRx[i+1:]...)
			stillPending = true
			break
		}
	}
	if stillPending {
		delete(d.conns, localPort)
		d.mu.Unlock()
		return nil, ErrVsockNotReady
	}

	stopWatch := make(chan struct{})
	onPanic := d.onPanic
	go func() {
		defer guardGoroutine("virtio-vsock dial waiter", onPanic)
		select {
		case <-ctx.Done():
			d.mu.Lock()
			conn.cond.Broadcast()
			d.mu.Unlock()
		case <-stopWatch:
		}
	}()
	for conn.state == vsockConnecting {
		if err := ctx.Err(); err != nil {
			break
		}
		conn.cond.Wait()
	}
	close(stopWatch)
	if conn.state != vsockEstablished {
		delete(d.conns, localPort)
		if conn.state == vsockFailed {
			err := conn.err
			d.mu.Unlock()
			if err == nil {
				err = ErrVsockReset
			}
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			d.mu.Unlock()
			return nil, err
		}
		d.mu.Unlock()
		return nil, ErrVsockReset
	}
	d.mu.Unlock()
	return conn, nil
}

func (d *VsockDevice) allocPortLocked() (uint32, bool) {
	if d.nextPort < vsockPortFirst {
		d.nextPort = vsockPortFirst
	}
	const maxPort = 0x7fffffff
	for attempts := uint32(0); attempts < maxPort-vsockPortFirst; attempts++ {
		p := d.nextPort
		if d.nextPort >= maxPort {
			d.nextPort = vsockPortFirst
		} else {
			d.nextPort++
		}
		if _, used := d.conns[p]; !used {
			return p, true
		}
	}
	return 0, false
}

// vsockAddr is a net.Addr for vsock endpoints.
type vsockAddr struct {
	cid  uint64
	port uint32
}

func (a vsockAddr) Network() string { return "vsock" }
func (a vsockAddr) String() string  { return fmt.Sprintf("vsock:%d:%d", a.cid, a.port) }

// VsockConn is the host-side net.Conn for one virtio-vsock stream. All state
// is protected by the owning device's mutex so guest TX processing and host
// reads/writes serialize naturally.
type VsockConn struct {
	d         *VsockDevice
	localPort uint32
	guestPort uint32
	cond      *sync.Cond

	state vsockConnState
	err   error

	peerBufAlloc uint32
	peerFwdCnt   uint32
	txSent       uint32

	ourBufAlloc          uint32
	ourFwdCnt            uint32
	lastCreditAdvertised uint32

	rxBuf     []byte // guest -> host bytes not yet read by the application
	txPending []byte // host -> guest bytes not yet framed/sent

	peerClosedTx bool // guest promised to send no more
	peerClosedRx bool // guest will not accept more
	localClosed  bool

	readDeadline  time.Time
	writeDeadline time.Time
}

// LocalAddr returns the host-side vsock address.
func (c *VsockConn) LocalAddr() net.Addr {
	return vsockAddr{cid: VsockHostCID, port: c.localPort}
}

// RemoteAddr returns the guest-side vsock address.
func (c *VsockConn) RemoteAddr() net.Addr {
	return vsockAddr{cid: c.d.cid, port: c.guestPort}
}

// SetDeadline sets both read and write deadlines.
func (c *VsockConn) SetDeadline(t time.Time) error {
	c.d.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.cond.Broadcast()
	c.d.mu.Unlock()
	return nil
}

// SetReadDeadline sets the deadline for Read calls.
func (c *VsockConn) SetReadDeadline(t time.Time) error {
	c.d.mu.Lock()
	c.readDeadline = t
	c.cond.Broadcast()
	c.d.mu.Unlock()
	return nil
}

// SetWriteDeadline sets the deadline for Write calls.
func (c *VsockConn) SetWriteDeadline(t time.Time) error {
	c.d.mu.Lock()
	c.writeDeadline = t
	c.cond.Broadcast()
	c.d.mu.Unlock()
	return nil
}

// waitLocked waits on the connection condition variable with an optional
// deadline, arming a single-shot broadcast timer. Caller holds c.d.mu.
func (c *VsockConn) waitLocked(deadline time.Time) {
	if deadline.IsZero() {
		c.cond.Wait()
		return
	}
	dur := time.Until(deadline)
	if dur <= 0 {
		return
	}
	t := time.AfterFunc(dur, func() {
		c.d.mu.Lock()
		c.cond.Broadcast()
		c.d.mu.Unlock()
	})
	c.cond.Wait()
	t.Stop()
}

// Read returns guest payload bytes. Returns io.EOF after a graceful guest
// shutdown and ErrVsockReset on a guest reset.
func (c *VsockConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	d := c.d
	d.mu.Lock()
	defer d.mu.Unlock()
	for {
		if len(c.rxBuf) > 0 {
			n := copy(p, c.rxBuf)
			c.rxBuf = c.rxBuf[n:]
			c.ourFwdCnt += uint32(n)
			if c.ourFwdCnt-c.lastCreditAdvertised >= vsockCreditThreshold {
				c.lastCreditAdvertised = c.ourFwdCnt
				p := d.makePacketLocked(c.localPort, c.guestPort, VsockOpCreditUpdate, 0, nil)
				p.hdr.FwdCnt = c.ourFwdCnt
				d.pendingRx = append(d.pendingRx, p)
				d.flushAndRaiseLocked()
			}
			return n, nil
		}
		if c.state == vsockFailed {
			if c.err != nil {
				return 0, c.err
			}
			return 0, ErrVsockReset
		}
		if c.state == vsockClosed || c.localClosed || c.peerClosedTx {
			return 0, io.EOF
		}
		if !c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		c.waitLocked(c.readDeadline)
		if !c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// Write queues payload bytes for the guest, blocking as needed for protocol
// credit and local buffer space.
func (c *VsockConn) Write(p []byte) (int, error) {
	d := c.d
	d.mu.Lock()
	defer d.mu.Unlock()
	total := 0
	for len(p) > 0 {
		switch {
		case c.state == vsockFailed:
			if c.err != nil {
				return total, c.err
			}
			return total, ErrVsockReset
		case c.state == vsockClosed || c.localClosed:
			return total, net.ErrClosed
		case c.peerClosedRx:
			return total, errors.New("vsock: peer closed receive side")
		case c.state == vsockConnecting:
			// Should not happen for a Dial-returned conn, but wait rather
			// than lose data if it does.
			if !c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline) {
				return total, os.ErrDeadlineExceeded
			}
			c.waitLocked(c.writeDeadline)
			continue
		}
		if len(c.txPending) >= vsockWriteBufferCap {
			c.flushTxLocked(d)
			if len(c.txPending) >= vsockWriteBufferCap {
				if !c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline) {
					return total, os.ErrDeadlineExceeded
				}
				c.waitLocked(c.writeDeadline)
				continue
			}
		}
		room := vsockWriteBufferCap - len(c.txPending)
		n := len(p)
		if n > room {
			n = room
		}
		c.txPending = append(c.txPending, p[:n]...)
		p = p[n:]
		total += n
		c.flushTxLocked(d)
		d.flushAndRaiseLocked()
	}
	return total, nil
}

// flushTxLocked encodes pending host->guest bytes into RW packets subject to
// the guest's advertised credit. Caller holds d.mu.
func (c *VsockConn) flushTxLocked(d *VsockDevice) {
	if c.state != vsockEstablished {
		return
	}
	for len(c.txPending) > 0 {
		inflight := int64(c.txSent) - int64(c.peerFwdCnt)
		if inflight < 0 {
			inflight = 0
		}
		credit := int64(c.peerBufAlloc) - inflight
		if credit <= 0 {
			return
		}
		n := len(c.txPending)
		if int64(n) > credit {
			n = int(credit)
		}
		if n > vsockMaxRWChunk {
			n = vsockMaxRWChunk
		}
		if n <= 0 {
			return
		}
		payload := append([]byte(nil), c.txPending[:n]...)
		c.txPending = c.txPending[n:]
		c.txSent += uint32(n)
		pkt := d.makePacketLocked(c.localPort, c.guestPort, VsockOpRW, 0, payload)
		pkt.hdr.BufAlloc = c.ourBufAlloc
		pkt.hdr.FwdCnt = c.ourFwdCnt
		d.pendingRx = append(d.pendingRx, pkt)
	}
	// Avoid a spurious wakeup-only IRQ when there was nothing to send.
	if len(c.txPending) == 0 {
		c.cond.Broadcast()
	}
}

// Close shuts the connection down, notifying the guest and waking all local
// waiters. Idempotent.
func (c *VsockConn) Close() error {
	d := c.d
	d.mu.Lock()
	if c.localClosed {
		d.mu.Unlock()
		return nil
	}
	c.localClosed = true
	wasEstablished := c.state == vsockEstablished
	if c.state != vsockClosed {
		c.state = vsockClosed
	}
	delete(d.conns, c.localPort)
	if wasEstablished && !d.closed {
		p := d.makePacketLocked(c.localPort, c.guestPort, VsockOpShutdown, VsockShutdownRcv|VsockShutdownSend, nil)
		p.hdr.BufAlloc = c.ourBufAlloc
		p.hdr.FwdCnt = c.ourFwdCnt
		d.pendingRx = append(d.pendingRx, p)
		d.flushAndRaiseLocked()
	}
	c.cond.Broadcast()
	d.mu.Unlock()
	return nil
}

var _ net.Conn = (*VsockConn)(nil)
var _ Device = (*VsockDevice)(nil)
