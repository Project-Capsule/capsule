package virtio

import (
	"encoding/binary"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/hugelgupf/p9/p9"
	p9linux "github.com/hugelgupf/p9/linux"
)

// Virtio 9p feature bits (linux/virtio_9p.h).
const (
	ninePFeatureMountTag uint64 = 1 << 0
)

// 9p transport limits. The p9 server rejects messages over its hard
// maximumLength (4 MiB) and negotiates a per-connection msize via
// Tversion/Rversion. The device enforces the smaller of the negotiated msize
// and this hard cap before reading guest descriptors into host memory, so a
// malicious guest cannot make one doorbell copy ~8 GiB of repeatedly-referenced
// guest RAM into Go heaps.
const (
	ninePMaxRequestBytes = 4 << 20
	// ninePMaxQueuedBytes bounds total bytes buffered in reqCh (plus the
	// message currently being handed to the p9 server). When full, new
	// requests are rejected with Rlerror EAGAIN rather than dropping the
	// oldest: dropping an already-accepted request would leave its tag in
	// d.pending with no reply and hang the guest's request forever, whereas a
	// synchronous Rlerror is a clean, retryable failure.
	ninePMaxQueuedBytes = 8 << 20
	ninePTypeRlerror    = 7
	ninePTypeRversion   = 101
	// 9P2000.L message types the device inspects/rewrites on the wire
	// (p9.msgTflush/msgTread/msgTreaddir values; kept local so the device
	// layer does not import the p9 message registry).
	ninePTypeTflush   = 108
	ninePTypeRflush   = 109
	ninePTypeTreaddir = 40
	ninePTypeTread    = 116

	// ninePCloseWaitTimeout bounds Close's wait for the server/feeder/parser
	// goroutines. All of them are unblocked by closing the pipes, so a
	// timeout only fires if a goroutine is stuck in a handler syscall —
	// bounded themselves (see ninep_confine.go) — and Close returns anyway,
	// force-closing every pipe end, rather than hanging VM teardown
	// forever behind a wedged server (finding 24).
)

var (
	// ninePCloseWaitTimeout bounds Close's wait for the worker goroutines
	// (see the const-block comment above); var only so tests shrink it.
	ninePCloseWaitTimeout = 5 * time.Second
)

// NinePDevice exposes a host directory to the guest through virtio-9p using
// a pure-Go 9p2000.L server (github.com/hugelgupf/p9). It uses the single
// virtqueue expected by the Linux virtio 9p transport: each request chain
// carries the 9p request message in device-readable descriptors and a reply
// buffer in device-writable descriptors; the server response is written back
// into that same chain and the descriptor returned through the used ring.
//
// Lifecycle: Activate builds the request feeder, the p9 server and the
// response parser over io.Pipes. If either the server or the parser dies
// (protocol-fatal input, fatal write error, panic recovery), the device is
// marked dead: every pending chain is completed with Rlerror EIO and further
// requests are answered the same way. There is no silent lifetime wedge; the
// VM sees a filesystem that fails every call until the VM is torn down and
// recreated (the driver recreates VMs on failure). Guest resets do not
// revive the pipes.
type NinePDevice struct {
	mu      sync.Mutex
	mem     Memory
	tag     string
	root    string
	queue   *Queue
	irq     func()
	pending map[uint16]*Chain

	activated bool
	closed    bool
	started   bool
	// dead marks a server/parser fatality; pending was flushed with Rlerror.
	dead    bool
	onPanic func(error)

	reqCh   chan []byte
	reqR    *io.PipeReader
	reqW    *io.PipeWriter
	respR   *io.PipeReader
	stopCh  chan struct{}
	wg      sync.WaitGroup
	closeMu sync.Once
	// quota enforces the share's byte/inode caps (finding 14).
	quota *shareQuota

	// reqLimit is the per-request byte cap: min(negotiated msize, 4 MiB).
	// It starts at the hard cap before Tversion and is updated from the
	// server's Rversion reply.
	reqLimit uint64
	// maxQueuedBytes/queuedBytes bound the bytes queued between Notify and
	// the p9 server feeder (see ninePMaxQueuedBytes).
	maxQueuedBytes int
	queuedBytes    int

	// On the device's own lifecycle wait group; response goroutine exits when
	// server closes the response pipe.
}

// NewNinePDevice creates a virtio-9p device exporting root under mount tag.
// maxBytes/maxInodes are the share's byte/inode caps (finding 14); zero
// selects the package defaults (8 GiB / 100k inodes).
func NewNinePDevice(mem Memory, tag, root string, maxBytes, maxInodes uint64) *NinePDevice {
	return &NinePDevice{
		mem:            mem,
		tag:            tag,
		root:           root,
		queue:          NewQueue(128, mem),
		pending:        make(map[uint16]*Chain),
		reqLimit:       ninePMaxRequestBytes,
		maxQueuedBytes: ninePMaxQueuedBytes,
		quota:          newShareQuota(maxBytes, maxInodes),
	}
}

func (d *NinePDevice) DeviceID() uint32 { return DeviceID9P }

func (d *NinePDevice) Features() uint64 { return ninePFeatureMountTag | FeatureVersion1 }

func (d *NinePDevice) ReadConfig(offset uint64, p []byte) {
	cfg := make([]byte, 2+len(d.tag))
	binary.LittleEndian.PutUint16(cfg[0:2], uint16(len(d.tag)))
	copy(cfg[2:], d.tag)
	for i := range p {
		o := offset + uint64(i)
		if o < uint64(len(cfg)) {
			p[i] = cfg[o]
		} else {
			p[i] = 0
		}
	}
}

func (d *NinePDevice) WriteConfig(uint64, []byte) {}

func (d *NinePDevice) Queues() []*Queue { return []*Queue{d.queue} }

func (d *NinePDevice) SetIRQ(raise func()) { d.irq = raise }

// SetPanicHandler installs the per-VM fatal callback for the 9p worker
// goroutines. Stopgap until the per-VM helper process lands.
func (d *NinePDevice) SetPanicHandler(fn func(error)) {
	d.mu.Lock()
	d.onPanic = fn
	d.mu.Unlock()
}

// Activate starts the 9p server connection plumbing on first activation.
func (d *NinePDevice) Activate() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.activated {
		return
	}
	d.activated = true
	if d.started {
		return
	}
	d.started = true
	d.reqCh = make(chan []byte, 256)
	d.stopCh = make(chan struct{})
	reqR, reqW := io.Pipe()
	respR, respW := io.Pipe()
	d.reqR = reqR
	d.reqW = reqW
	d.respR = respR
	onPanic := d.onPanic
	quota := d.quota

	// p9 server goroutine: reads requests from reqR, writes replies to
	// respW. Handle closes both pipe ends when the connection goes away;
	// when it returns (normal EOF or fatal protocol error) the device is
	// marked dead and pending chains are failed so no guest request is
	// left hanging (finding 24c).
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		defer guardGoroutine("virtio-9p server", onPanic)
		var srv *p9.Server
		if quota != nil {
			maxBytes, maxInodes := quota.caps()
			srv = newNinePServerWithQuota(d.root, maxBytes, maxInodes)
		} else {
			srv = newNinePServer(d.root)
		}
		err := srv.Handle(reqR, respW)
		if err != nil {
			slog.Error("virtio-9p server connection terminated", "error", err)
		}
		d.serverDied()
	}()

	// Request feeder: forwards queued guest requests to the server pipe.
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		defer guardGoroutine("virtio-9p request feeder", onPanic)
		for {
			select {
			case msg := <-d.reqCh:
				_, err := d.reqW.Write(msg)
				d.mu.Lock()
				d.queuedBytes -= len(msg)
				if d.queuedBytes < 0 {
					d.queuedBytes = 0
				}
				d.mu.Unlock()
				if err != nil {
					return
				}
			case <-d.stopCh:
				return
			}
		}
	}()

	// Response parser: reassembles length-prefixed 9p replies and completes
	// the matching guest descriptor chain. If it stops (malformed reply =
	// connection-fatal, or server closed the pipe), the device is marked
	// dead the same way. Closing respR on exit unblocks a server write if
	// we stop parsing early.
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		defer guardGoroutine("virtio-9p response parser", onPanic)
		d.readResponses(respR)
		_ = respR.Close()
		d.parserDied()
	}()
}

// serverDied marks the device dead after the p9 server goroutine finished,
// completing every pending chain with Rlerror EIO so no guest request hangs
// forever on a dead connection (finding 24c). Idempotent; safe to race with
// parserDied.
func (d *NinePDevice) serverDied() {
	d.markDead()
}

// parserDied is serverDied's counterpart for the response parser goroutine.
func (d *NinePDevice) parserDied() {
	d.markDead()
}

// markDead fails all pending chains with Rlerror EIO and stops accepting
// requests. Caller must NOT hold d.mu (completing chains takes it).
//
// During a deliberate Close the pending map is already empty and no guest
// request can be lost, so the fatal-path bookkeeping is skipped and nothing
// is logged: a normal teardown is not a device death.
func (d *NinePDevice) markDead() {
	d.mu.Lock()
	if d.dead {
		d.mu.Unlock()
		return
	}
	d.dead = true
	d.queuedBytes = 0
	pending := d.pending
	d.pending = make(map[uint16]*Chain)
	closing := d.closed
	reqW := d.reqW
	d.mu.Unlock()
	if reqW != nil {
		// Unstick the request feeder; the server is gone or the parser is
		// gone, so nothing will consume or produce further messages.
		_ = reqW.Close()
	}
	if closing {
		return
	}
	for tag, chain := range pending {
		d.completeRaw(chain, ninePErrorReply(uint32(p9linux.EIO), tag))
	}
	slog.Error("virtio-9p device marked dead; pending requests failed with EIO")
}

func (d *NinePDevice) readResponses(r io.Reader) {
	for {
		var hdr [7]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		size := binary.LittleEndian.Uint32(hdr[0:4])
		if size < 7 || size > 4<<20 {
			return
		}
		msg := make([]byte, size)
		copy(msg, hdr[:])
		if size > 7 {
			if _, err := io.ReadFull(r, msg[7:]); err != nil {
				return
			}
		}
		tag := binary.LittleEndian.Uint16(hdr[5:7])
		d.complete(tag, msg)
	}
}

// updateReqLimitLocked records the msize negotiated in an Rversion reply.
// Only a successful 9P2000.L version reply lowers the cap; malformed or
// unknown-version replies leave the hard 4 MiB cap in place. Caller holds
// d.mu.
func (d *NinePDevice) updateReqLimitLocked(resp []byte) {
	if len(resp) < 13 || resp[4] != ninePTypeRversion {
		return
	}
	msize := binary.LittleEndian.Uint32(resp[7:11])
	if msize < 7 {
		return
	}
	vlen := int(binary.LittleEndian.Uint16(resp[11:13]))
	if vlen < 0 || 13+vlen > len(resp) {
		return
	}
	ver := string(resp[13 : 13+vlen])
	if !strings.HasPrefix(ver, "9P2000.L") {
		return
	}
	limit := uint64(msize)
	if limit > ninePMaxRequestBytes {
		limit = ninePMaxRequestBytes
	}
	d.reqLimit = limit
}

// ninePErrorReply encodes an 11-byte 9P2000.L Rlerror carrying errno and tag.
func ninePErrorReply(errno uint32, tag uint16) []byte {
	var reply [11]byte
	binary.LittleEndian.PutUint32(reply[0:4], uint32(len(reply)))
	reply[4] = ninePTypeRlerror
	binary.LittleEndian.PutUint16(reply[5:7], tag)
	binary.LittleEndian.PutUint32(reply[7:11], errno)
	return reply[:11]
}

func (d *NinePDevice) complete(tag uint16, resp []byte) {
	d.mu.Lock()
	d.updateReqLimitLocked(resp)
	chain, ok := d.pending[tag]
	if ok {
		delete(d.pending, tag)
	}
	if !ok {
		d.mu.Unlock()
		// A reply whose tag matches no pending request is a server-side
		// protocol anomaly. The p9 server answers messages it cannot even
		// decode (truncated bodies, string lengths running past the
		// message) with Rlerror carrying NOTAG (0xFFFF) instead of the
		// request's tag, so the hostile request's chain would otherwise
		// stay pending forever — the silent-wedge class of finding 24c.
		// Treat it like a server fatality: complete every pending chain
		// with Rlerror EIO and fail further requests. An honest guest never
		// produces unmatched replies; every reply we accept corresponds to
		// exactly one request the device forwarded and tracks in pending.
		d.markDead()
		return
	}
	d.writeChainLocked(chain, resp)
	irq := d.irq
	d.mu.Unlock()
	if irq != nil {
		irq()
	}
}

// writeChainLocked writes resp into the chain's writable descriptors and
// returns it to the used ring. Caller holds d.mu.
func (d *NinePDevice) writeChainLocked(chain *Chain, resp []byte) {
	usedLen := uint32(0)
	if uint64(len(resp)) <= chain.WritableLen() {
		if err := chain.WriteWritable(d.mem, resp); err == nil {
			usedLen = uint32(len(resp))
		}
	}
	_ = d.queue.PushUsed(chain, usedLen)
}

// completeRaw completes a chain with a device-generated reply (Rlerror,
// Rflush) outside the normal server path. Used by markDead, the flush
// intercept and the request rejectors.
func (d *NinePDevice) completeRaw(chain *Chain, resp []byte) {
	d.mu.Lock()
	d.writeChainLocked(chain, resp)
	irq := d.irq
	d.mu.Unlock()
	if irq != nil {
		irq()
	}
}

// rejectRequestLocked completes chain with a 9P2000.L Rlerror carrying errno,
// so a rejected request still produces a clean per-tag reply instead of a
// zero-length completion or a hung guest request. Caller holds d.mu.
func (d *NinePDevice) rejectRequestLocked(chain *Chain, tag uint16, errno uint32) {
	d.writeChainLocked(chain, ninePErrorReply(errno, tag))
}

// clampReadCountLocked rewrites the count field of an inbound Tread (116) or
// Treaddir (40) message so the server's reply provably fits inside the
// negotiated msize (finding 25).
//
// Why here: both reply shapes are size(4) type(1) tag(2) count(4) + payload,
// i.e. 11+count bytes, while the guest controls `count` independently of the
// msize it negotiated. An unclamped count makes the p9 server either slice a
// pool buffer sized by msize out of range (recovered panic, EFAULT, leaked
// buffer) for Tread, or encode a reply larger than the connection allows —
// which is fatal to the connection and used to leave pending chains hanging.
// Both message types share the 23-byte layout size|type|tag|fid|offset|count
// with count at offset 19, so the rewrite is a single 4-byte field.
//
// Caller holds d.mu.
func (d *NinePDevice) clampReadCountLocked(msg []byte) {
	if len(msg) < 23 {
		return
	}
	typ := msg[4]
	if typ != ninePTypeTread && typ != ninePTypeTreaddir {
		return
	}
	// Reply overhead: 11-byte fixed header plus a safety margin.
	limit := int64(d.reqLimit) - 32
	if limit <= 0 {
		// Negotiated msize too small to carry any payload at all: the
		// request is rejected by the size checks below.
		return
	}
	count := binary.LittleEndian.Uint32(msg[19:23])
	if uint64(count) <= uint64(limit) {
		return
	}
	binary.LittleEndian.PutUint32(msg[19:23], uint32(limit))
}

// Notify drains available request chains and hands them to the 9p server.
//
// Request-size policy: a chain whose readable length exceeds the negotiated
// msize (or the 4 MiB hard cap before negotiation) is rejected with Rlerror
// EMSGSIZE after reading only a 7-byte prefix for the tag. The payload is
// never copied or allocated. Queue policy: when reqCh is at its packet/byte
// cap, the new request is rejected with Rlerror EAGAIN; accepted requests are
// never silently dropped.
//
// Tflush policy (finding 24b): flush requests are answered locally with
// Rflush and never forwarded to the server. The p9 dependency's flush
// handler is already non-blocking, but flushing is purely advisory anyway —
// the original request is left to complete (or already completed) on its
// own, and the kernel ignores late replies for unknown tags — so answering
// here removes the flush-of-self / flush-of-in-flight-tag deadlock class
// from the wire entirely, independent of the dependency's version.
func (d *NinePDevice) Notify(q int) {
	if q != 0 {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	dead := d.dead && d.activated
	if dead {
		// Device dead after a server fatality: every future request gets a
		// clean Rlerror EIO instead of vanishing. Drain at most the queue
		// size per doorbell so this stays bounded.
		usedNow := d.rejectAllPendingLocked()
		irq := d.irq
		d.mu.Unlock()
		if usedNow && irq != nil {
			irq()
		}
		return
	}
	if !d.activated {
		d.mu.Unlock()
		return
	}
	usedNow := false
	limit := int(d.queue.SizeSnapshot())
	for processed := 0; processed < limit; processed++ {
		chain, err := d.queue.PopChain()
		if chain == nil {
			break
		}
		if err != nil {
			_ = d.queue.PushUsed(chain, 0)
			usedNow = true
			continue
		}
		total := chain.ReadableLen()
		if total < 7 {
			_ = d.queue.PushUsed(chain, 0)
			usedNow = true
			continue
		}
		if total > d.reqLimit {
			var tag uint16
			if pre, perr := chain.ReadOutPrefix(d.mem, 7); perr == nil && len(pre) == 7 {
				tag = binary.LittleEndian.Uint16(pre[5:7])
			}
			d.rejectRequestLocked(chain, tag, uint32(p9linux.EMSGSIZE))
			usedNow = true
			continue
		}
		out, rerr := chain.ReadOutCapped(d.mem, d.reqLimit)
		if rerr != nil {
		}
		if rerr != nil || len(out) < 7 {
			_ = d.queue.PushUsed(chain, 0)
			usedNow = true
			continue
		}
		size := binary.LittleEndian.Uint32(out[0:4])
		typ := out[4]
		tag := binary.LittleEndian.Uint16(out[5:7])
		if size < 7 || uint64(size) > uint64(len(out)) {
			errno := uint32(p9linux.EINVAL)
			if uint64(size) > d.reqLimit {
				errno = uint32(p9linux.EMSGSIZE)
			}
			d.rejectRequestLocked(chain, tag, errno)
			usedNow = true
			continue
		}
		if typ == ninePTypeTflush {
			// Answered locally (see the Tflush policy above); never
			// forwarded, never queued against d.pending.
			flush := [7]byte{}
			binary.LittleEndian.PutUint32(flush[0:4], 7)
			flush[4] = ninePTypeRflush
			binary.LittleEndian.PutUint16(flush[5:7], tag)
			d.writeChainLocked(chain, flush[:])
			usedNow = true
			continue
		}
		// Bound Tread/Treaddir counts by the negotiated msize before the
		// message reaches the server (finding 25).
		d.clampReadCountLocked(out)
		msg := out[:size:size]
		if _, dup := d.pending[tag]; dup {
			_ = d.queue.PushUsed(chain, 0)
			usedNow = true
			continue
		}
		if len(d.reqCh) >= cap(d.reqCh) || d.queuedBytes+len(msg) > d.maxQueuedBytes {
			d.rejectRequestLocked(chain, tag, uint32(p9linux.EAGAIN))
			usedNow = true
			continue
		}
		d.pending[tag] = chain
		select {
		case d.reqCh <- msg:
			d.queuedBytes += len(msg)
		default:
			delete(d.pending, tag)
			d.rejectRequestLocked(chain, tag, uint32(p9linux.EAGAIN))
			usedNow = true
		}
	}
	irq := d.irq
	d.mu.Unlock()
	if usedNow && irq != nil {
		irq()
	}
}

// rejectAllPendingLocked drains every available chain and answers it with
// Rlerror EIO. Used once the device is dead. Caller holds d.mu. Returns
// whether anything was completed.
func (d *NinePDevice) rejectAllPendingLocked() bool {
	usedNow := false
	limit := int(d.queue.SizeSnapshot())
	for processed := 0; processed < limit; processed++ {
		chain, err := d.queue.PopChain()
		if chain == nil {
			break
		}
		if err != nil {
			_ = d.queue.PushUsed(chain, 0)
			usedNow = true
			continue
		}
		var tag uint16
		if pre, perr := chain.ReadOutPrefix(d.mem, 7); perr == nil && len(pre) == 7 {
			tag = binary.LittleEndian.Uint16(pre[5:7])
		}
		d.rejectRequestLocked(chain, tag, uint32(p9linux.EIO))
		usedNow = true
	}
	return usedNow
}

// Reset drops in-flight request state. The server connection is torn down on
// the next Close; guest resets do not re-activate a mounted share in normal
// operation. A device that died from a server fatality stays dead: the VM
// must be recreated (the driver does that on VM failure).
func (d *NinePDevice) Reset() {
	d.mu.Lock()
	d.pending = make(map[uint16]*Chain)
	d.reqLimit = ninePMaxRequestBytes
	d.mu.Unlock()
}

// Close shuts down the 9p server connection and pipe goroutines.
//
// The wait is bounded (finding 24d): every goroutine's blocking point is a
// pipe end we hold, so Close first closes all of them, then waits up to
// ninePCloseWaitTimeout for the goroutines to finish. On timeout it returns
// anyway rather than hanging VM teardown behind a wedged server; any
// goroutine still alive exits when its handler returns (all handler
// syscalls are bounded by ninep_confine.go) or is leaked deliberately for
// the lifetime of the dying VM.
func (d *NinePDevice) Close() error {
	d.closeMu.Do(func() {
		d.mu.Lock()
		d.closed = true
		d.pending = make(map[uint16]*Chain)
		started := d.started
		stopCh := d.stopCh
		reqR := d.reqR
		reqW := d.reqW
		respR := d.respR
		d.mu.Unlock()
		if !started {
			return
		}
		close(stopCh)
		// Unblock every goroutine: the feeder's write, the server's read
		// and write, and the parser's read all hang off these pipe ends.
		if reqW != nil {
			_ = reqW.Close()
		}
		if respR != nil {
			_ = respR.Close()
		}
		if reqR != nil {
			_ = reqR.Close()
		}
		done := make(chan struct{})
		go func() {
			d.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(ninePCloseWaitTimeout):
			slog.Warn("virtio-9p Close timed out waiting for worker goroutines; pipes force-closed")
		}
	})
	return nil
}

var _ Device = (*NinePDevice)(nil)
