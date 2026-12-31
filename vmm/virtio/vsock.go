package virtio

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"
)

// Errors surfaced by the vsock host bridge.
var (
	ErrVsockNotReady = errors.New("vsock: guest driver not ready")
	ErrVsockReset    = errors.New("vsock: connection reset by guest")
	// ErrVsockProtocol marks a peer violating the virtio-vsock flow-control
	// contract (for example claiming to have forwarded more bytes than the
	// host ever sent). The host answers with RST and tears the connection down.
	ErrVsockProtocol = errors.New("vsock: protocol violation by guest")
	// ErrVsockCreditExceeded marks a guest that kept writing RW payload past
	// the receive credit the host advertised. The excess packet is dropped
	// and the connection is reset instead of buffering unbounded guest data.
	ErrVsockCreditExceeded = errors.New("vsock: guest exceeded receive credit")
)

const (
	vsockOurBufAlloc     uint32 = 256 * 1024
	vsockCreditThreshold uint32 = 64 * 1024
	vsockMaxRWChunk             = 16 * 1024
	vsockWriteBufferCap         = 512 * 1024
	vsockPortFirst       uint32 = 1024

	// vsockMaxPeerBufAlloc clamps a guest-advertised buf_alloc. A guest can
	// claim an arbitrary 32-bit receive buffer in RESPONSE/CreditUpdate; the
	// host must not let that turn into unbounded pendingRx growth.
	vsockMaxPeerBufAlloc uint32 = 1 << 20

	// vsockMaxRxBufBytes is an absolute backstop on guest->host bytes held
	// in VsockConn.rxBuf, independent of protocol credit accounting.
	vsockMaxRxBufBytes = 512 * 1024

	// pendingRx is the host->guest reply queue drained only when the guest
	// posts RX buffers. Bound it by both packet count and payload bytes so a
	// guest that withholds RX buffers cannot grow it without limit.
	vsockMaxPendingRxPackets = 256
	vsockMaxPendingRxBytes   = 1 << 20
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
	// pendingRxBytes tracks the sum of payload lengths in pendingRx so byte
	// caps and backpressure are O(1). Control packets have zero payload.
	pendingRxBytes int
}

// NewVsockDevice creates a virtio-vsock device advertising guest CID cid.
// Three queues are exposed (RX=0, TX=1, event=2) as required by the Linux
// virtio_vsock driver.
func NewVsockDevice(mem Memory, cid uint64) *VsockDevice {
	// Defensive check matching Config.Validate: 0, 1 and 2 (host CID) are
	// reserved/invalid guest CIDs. Fall back to the default rather than
	// advertise a reserved CID even when constructed outside the config path.
	if cid <= VsockHostCID {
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
	d.pendingRxBytes = 0
	for port, c := range d.conns {
		c.state = vsockFailed
		c.err = ErrVsockReset
		c.rxBuf = nil
		c.txPending = nil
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
	d.pendingRxBytes = 0
	for port, c := range d.conns {
		if c.state != vsockClosed {
			c.state = vsockClosed
			c.err = net.ErrClosed
		}
		c.rxBuf = nil
		c.txPending = nil
		c.cond.Broadcast()
		delete(d.conns, port)
	}
	return nil
}

// pendingRxCanAcceptLocked reports whether another host->guest packet with
// payloadLen payload bytes fits within the pendingRx packet and byte caps.
// Caller holds d.mu.
func (d *VsockDevice) pendingRxCanAcceptLocked(payloadLen int) bool {
	if len(d.pendingRx) >= vsockMaxPendingRxPackets {
		return false
	}
	if d.pendingRxBytes+payloadLen > vsockMaxPendingRxBytes {
		return false
	}
	return true
}

// enqueuePendingRxLocked appends pkt to the bounded host->guest reply queue.
//
// Drop policy (documented because losing data must always be deliberate):
//   - CreditUpdate replies are coalesced: at most one pending CreditUpdate
//     per connection (same host/guest port pair). A newer update replaces the
//     older one in place because it carries a monotonically higher fwd_cnt,
//     so coalescing loses no information the guest needs.
//   - All other packets, including stateless RST replies to unknown ports, are
//     rejected (return false) once the packet or byte cap is reached. Those
//     replies are advisory: a dropped RST only means the guest eventually
//     times out/retries, and dropping them is always preferable to letting a
//     guest with no RX buffers grow host memory without bound. Stream data is
//     never dropped here; flushTxLocked checks pendingRx capacity before
//     dequeuing txPending so data stays backpressured in txPending instead.
func (d *VsockDevice) enqueuePendingRxLocked(pkt *vsockOutPacket) bool {
	if pkt == nil {
		return false
	}
	if pkt.hdr.Op == VsockOpCreditUpdate {
		for _, existing := range d.pendingRx {
			if existing.hdr.Op == VsockOpCreditUpdate &&
				existing.hdr.SrcPort == pkt.hdr.SrcPort &&
				existing.hdr.DstPort == pkt.hdr.DstPort {
				d.pendingRxBytes -= len(existing.payload)
				*existing = *pkt
				d.pendingRxBytes += len(pkt.payload)
				if d.pendingRxBytes < 0 {
					d.pendingRxBytes = 0
				}
				return true
			}
		}
	}
	if !d.pendingRxCanAcceptLocked(len(pkt.payload)) {
		return false
	}
	d.pendingRx = append(d.pendingRx, pkt)
	d.pendingRxBytes += len(pkt.payload)
	return true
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
	freed := false
	limit := int(d.rx.SizeSnapshot())
	for processed := 0; processed < limit && len(d.pendingRx) > 0; processed++ {
		chain, err := d.rx.PopChain()
		if chain == nil {
			break
		}
		if err != nil {
			_ = d.rx.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		capBytes := chain.WritableLen()
		if capBytes < VsockHeaderSize {
			// Buffer too small for even a header; return it and try the
			// next one.
			_ = d.rx.PushUsed(chain, 0)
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
			_ = d.rx.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		if perr := d.rx.PushUsed(chain, uint32(len(buf))); perr != nil {
			break
		}
		if len(payload) == len(pkt.payload) {
			d.pendingRxBytes -= len(pkt.payload)
			d.pendingRx = d.pendingRx[1:]
			if len(d.pendingRx) == 0 {
				d.pendingRx = nil
			}
			freed = true
		} else {
			pkt.payload = pkt.payload[len(payload):]
			d.pendingRxBytes -= len(payload)
			pkt.hdr.Len = uint32(len(pkt.payload))
			freed = true
		}
		if d.pendingRxBytes < 0 {
			d.pendingRxBytes = 0
		}
		usedAny = true
	}
	// Draining pendingRx may have opened room for host writers blocked on
	// txPending/pendingRx backpressure in Write.
	if freed {
		for _, c := range d.conns {
			c.cond.Broadcast()
		}
	}
	return usedAny
}

// Notify processes a guest kick on RX (0), TX (1) or event (2) queues. The
// IRQ is raised after releasing the device mutex (see the lock-ordering
// comment in queue.go).
func (d *VsockDevice) Notify(q int) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	var used bool
	switch q {
	case 0:
		used = d.flushRxLocked()
	case 1:
		used = d.processTxLocked()
	}
	d.mu.Unlock()
	if used && d.irq != nil {
		d.irq()
	}
}

func (d *VsockDevice) processTxLocked() bool {
	usedAny := false
	var replies []*vsockOutPacket
	limit := int(d.tx.SizeSnapshot())
	for processed := 0; processed < limit; processed++ {
		chain, err := d.tx.PopChain()
		if chain == nil {
			break
		}
		if err != nil {
			_ = d.tx.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		// Check total readable chain length against header+max payload before
		// copying any bytes, then read just the header, then the capped
		// payload. Malformed/oversized chains are dropped without ever
		// ReadAll-ing guest-controlled sizes.
		total := chain.ReadableLen()
		if total < VsockHeaderSize || total > uint64(VsockHeaderSize+VsockMaxPayload) {
			_ = d.tx.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		hdrBuf, herr := chain.ReadOutPrefix(d.mem, VsockHeaderSize)
		if herr != nil || len(hdrBuf) < VsockHeaderSize {
			_ = d.tx.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		hdr, derr := DecodeVsockHeader(hdrBuf)
		if derr == nil && hdr.Len <= VsockMaxPayload &&
			uint64(VsockHeaderSize)+uint64(hdr.Len) <= total {
			data, rerr := chain.ReadOutCapped(d.mem, uint64(VsockHeaderSize+VsockMaxPayload))
			if rerr == nil && len(data) >= VsockHeaderSize+int(hdr.Len) {
				payload := data[VsockHeaderSize : VsockHeaderSize+int(hdr.Len)]
				// Append every reply in the batch. Overwriting here silently
				// dropped all but the last packet's RST/CreditUpdate reply.
				replies = append(replies, d.handleGuestPacketLocked(hdr, payload)...)
			}
		}
		_ = d.tx.PushUsed(chain, 0)
		usedAny = true
	}
	enqueued := false
	for _, p := range replies {
		if d.enqueuePendingRxLocked(p) {
			enqueued = true
		}
	}
	if usedAny || enqueued {
		d.flushRxLocked()
	}
	return usedAny || enqueued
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

// abortConnLocked fails the host-side connection and returns a single RST to
// the guest. It clears buffered stream data and removes the connection from
// the port map so subsequent guest packets to that port get the unknown-port
// RST path. Caller holds d.mu.
func (d *VsockDevice) abortConnLocked(conn *VsockConn, err error, hdr VsockHeader) []*vsockOutPacket {
	conn.state = vsockFailed
	conn.err = err
	conn.rxBuf = nil
	conn.txPending = nil
	conn.cond.Broadcast()
	delete(d.conns, conn.localPort)
	return []*vsockOutPacket{d.makeRstForGuestPacketLocked(hdr)}
}

func (d *VsockDevice) handleGuestPacketLocked(hdr VsockHeader, payload []byte) []*vsockOutPacket {
	if hdr.Type != VsockTypeStream {
		return []*vsockOutPacket{d.makeRstForGuestPacketLocked(hdr)}
	}
	probeDbg("handle hdr: src=%d dst=%d sport=%d dport=%d op=%d fwd=%d", hdr.SrcCID, hdr.DstCID, hdr.SrcPort, hdr.DstPort, hdr.Op, hdr.FwdCnt)
	// CID validation: a guest packet must originate at the guest CID and be
	// addressed to the host CID. Anything else is either forged routing
	// metadata or an attempt to reach another CID space (guest, or the
	// host/guest CID 2 used for host-loopback forwarding we do not expose).
	// Such packets are dropped silently — they are not addressed to this
	// device, so answering (even with RST) would only confirm existence to
	// a forger.
	if hdr.SrcCID != d.cid || hdr.DstCID != VsockHostCID {
		return nil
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
	// Source-port validation: packets for an established connection must
	// come from the guest port the connection was dialled to. A packet from
	// any other guest port is a different guest socket trying to inject
	// data/RST/credit into this connection (guest-internal isolation,
	// audit low-sev group). Drop it without touching the real connection;
	// do not even RST — the packet's claimed source may be a legitimate
	// socket that merely shares the port number space.
	if hdr.SrcPort != conn.guestPort {
		return nil
	}
	if hdr.Op != VsockOpRst && hdr.Op != VsockOpInvalid {
		// The guest's fwd_cnt is the number of host->guest bytes it has
		// consumed; it must never be ahead of what we actually sent. Compare
		// with signed modulo-2^32 distance so the check still works after
		// txSent wraps past 4 GiB. Treat forward claims as a protocol error
		// and reset instead of trusting forged credit.
		if ahead := int32(hdr.FwdCnt - conn.txSent); ahead > 0 {
			return d.abortConnLocked(conn, ErrVsockProtocol, hdr)
		}
		alloc := hdr.BufAlloc
		if alloc > vsockMaxPeerBufAlloc {
			alloc = vsockMaxPeerBufAlloc
		}
		conn.peerBufAlloc = alloc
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
		if conn.peerClosedTx {
			// The guest promised (SHUTDOWN with Send flag) to send no more
			// data. Continuing to send RW is a protocol violation: fail the
			// connection so the host side sees an error instead of data
			// arriving after a promised EOF.
			return d.abortConnLocked(conn, ErrVsockProtocol, hdr)
		}
		// Enforce the receive credit we advertised (buf_alloc - inflight,
		// with inflight computed in modulo-2^32 arithmetic). A guest that
		// ignores credit is speaking a broken protocol: drop this packet (never
		// partially buffer it) and answer RST so the connection tears down
		// instead of growing rxBuf without bound. Also apply an absolute byte
		// backstop independent of the credit counters.
		inflight := conn.rxRecvCnt - conn.ourFwdCnt
		if uint64(inflight)+uint64(len(payload)) > uint64(conn.ourBufAlloc) ||
			len(conn.rxBuf)+len(payload) > vsockMaxRxBufBytes {
			return d.abortConnLocked(conn, ErrVsockCreditExceeded, hdr)
		}
		conn.rxBuf = append(conn.rxBuf, payload...)
		conn.rxRecvCnt += uint32(len(payload))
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
	if !d.enqueuePendingRxLocked(req) {
		delete(d.conns, localPort)
		d.mu.Unlock()
		return nil, errors.New("vsock: pending RX queue full")
	}
	d.flushAndRaiseLocked()
	// If the request could not be handed to the guest yet (no RX buffers),
	// withdraw it and report not-ready rather than stalling the whole dial
	// timeout.
	stillPending := false
	for i, p := range d.pendingRx {
		if p == req {
			d.pendingRx = append(d.pendingRx[:i], d.pendingRx[i+1:]...)
			d.pendingRxBytes -= len(p.payload)
			if d.pendingRxBytes < 0 {
				d.pendingRxBytes = 0
			}
			if len(d.pendingRx) == 0 {
				d.pendingRx = nil
			}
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
			// Tell the guest the connection attempt is dead so it does not
			// hold the port open waiting for a RESPONSE until its own
			// timeout (finding: dial timeout left a silent zombie on the
			// guest side).
			if !d.closed {
				rst := d.makePacketLocked(localPort, port, VsockOpRst, 0, nil)
				if d.enqueuePendingRxLocked(rst) {
					d.flushAndRaiseLocked()
				}
			}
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
	rxRecvCnt            uint32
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
			if len(c.rxBuf) == 0 {
				// Release the backing array once drained instead of keeping
				// a grown buffer pinned on the connection forever.
				c.rxBuf = nil
			}
			c.ourFwdCnt += uint32(n)
			if c.ourFwdCnt-c.lastCreditAdvertised >= vsockCreditThreshold {
				pkt := d.makePacketLocked(c.localPort, c.guestPort, VsockOpCreditUpdate, 0, nil)
				pkt.hdr.FwdCnt = c.ourFwdCnt
				if d.enqueuePendingRxLocked(pkt) {
					c.lastCreditAdvertised = c.ourFwdCnt
				}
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
// the guest's advertised credit and the bounded pendingRx queue. Caller holds
// d.mu.
func (c *VsockConn) flushTxLocked(d *VsockDevice) {
	if c.state != vsockEstablished {
		return
	}
	for len(c.txPending) > 0 {
		// All credit arithmetic is modulo-2^32: txSent and peerFwdCnt wrap
		// over the lifetime of a stream (after 4 GiB) and the unsigned
		// difference is the true number of bytes in flight across the wrap.
		inflight := c.txSent - c.peerFwdCnt
		if inflight >= c.peerBufAlloc {
			return
		}
		credit := c.peerBufAlloc - inflight
		n := uint32(len(c.txPending))
		if n > credit {
			n = credit
		}
		if n > uint32(vsockMaxRWChunk) {
			n = uint32(vsockMaxRWChunk)
		}
		// Do not move bytes out of txPending faster than pendingRx can hold
		// them: otherwise a huge advertised guest buf_alloc plus withheld RX
		// buffers would drain txPending into pendingRx and bypass the 512 KiB
		// Write buffer cap. Leave the remainder in txPending (and let Write
		// block) when pendingRx is full.
		if len(d.pendingRx) >= vsockMaxPendingRxPackets {
			return
		}
		room := vsockMaxPendingRxBytes - d.pendingRxBytes
		if room <= 0 {
			return
		}
		if int(n) > room {
			n = uint32(room)
		}
		if n == 0 {
			return
		}
		payload := append([]byte(nil), c.txPending[:n]...)
		c.txPending = c.txPending[n:]
		if len(c.txPending) == 0 {
			c.txPending = nil
		}
		c.txSent += n
		pkt := d.makePacketLocked(c.localPort, c.guestPort, VsockOpRW, 0, payload)
		pkt.hdr.BufAlloc = c.ourBufAlloc
		pkt.hdr.FwdCnt = c.ourFwdCnt
		if !d.enqueuePendingRxLocked(pkt) {
			// Space was checked above under the same lock; this is a defensive
			// rollback and should not happen.
			c.txSent -= n
			return
		}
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
		// Best-effort notification: drop if the guest has stopped draining
		// its RX queue (the connection is localClosed anyway).
		_ = d.enqueuePendingRxLocked(p)
		d.flushAndRaiseLocked()
	}
	c.rxBuf = nil
	c.txPending = nil
	c.cond.Broadcast()
	d.mu.Unlock()
	return nil
}

var _ net.Conn = (*VsockConn)(nil)
var _ Device = (*VsockDevice)(nil)

func probeDbg(format string, args ...any) { log.Printf("PROBE "+format, args...) }
