package virtio

import (
	"encoding/binary"
	"io"
	"strings"
	"sync"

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
)

// NinePDevice exposes a host directory to the guest through virtio-9p using
// a pure-Go 9p2000.L server (github.com/hugelgupf/p9). It uses the single
// virtqueue expected by the Linux virtio 9p transport: each request chain
// carries the 9p request message in device-readable descriptors and a reply
// buffer in device-writable descriptors; the server response is written back
// into that same chain and the descriptor returned through the used ring.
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
	onPanic   func(error)

	reqCh   chan []byte
	reqW    *io.PipeWriter
	stopCh  chan struct{}
	wg      sync.WaitGroup
	closeMu sync.Once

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
func NewNinePDevice(mem Memory, tag, root string) *NinePDevice {
	return &NinePDevice{
		mem:            mem,
		tag:            tag,
		root:           root,
		queue:          NewQueue(128, mem),
		pending:        make(map[uint16]*Chain),
		reqLimit:       ninePMaxRequestBytes,
		maxQueuedBytes: ninePMaxQueuedBytes,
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
	d.reqW = reqW
	onPanic := d.onPanic

	// p9 server goroutine: reads requests from reqR, writes replies to
	// respW. Handle closes both when the client side goes away.
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		defer guardGoroutine("virtio-9p server", onPanic)
		srv := newNinePServer(d.root)
		_ = srv.Handle(reqR, respW)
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
	// the matching guest descriptor chain. Closing respR on exit unblocks a
	// server write if we stop parsing early.
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		defer guardGoroutine("virtio-9p response parser", onPanic)
		d.readResponses(respR)
		_ = respR.Close()
	}()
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

func (d *NinePDevice) complete(tag uint16, resp []byte) {
	d.mu.Lock()
	d.updateReqLimitLocked(resp)
	chain, ok := d.pending[tag]
	if ok {
		delete(d.pending, tag)
	}
	if !ok {
		d.mu.Unlock()
		return
	}
	usedLen := uint32(0)
	if uint64(len(resp)) <= chain.WritableLen() {
		if err := chain.WriteWritable(d.mem, resp); err == nil {
			usedLen = uint32(len(resp))
			_ = d.queue.PushUsed(chain.Head, usedLen)
		} else {
			_ = d.queue.PushUsed(chain.Head, 0)
		}
	} else {
		_ = d.queue.PushUsed(chain.Head, 0)
	}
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
	var reply [11]byte
	binary.LittleEndian.PutUint32(reply[0:4], uint32(len(reply)))
	reply[4] = ninePTypeRlerror
	binary.LittleEndian.PutUint16(reply[5:7], tag)
	binary.LittleEndian.PutUint32(reply[7:11], errno)
	usedLen := uint32(0)
	if chain.WritableLen() >= uint64(len(reply)) {
		if err := chain.WriteWritable(d.mem, reply[:]); err == nil {
			usedLen = uint32(len(reply))
		}
	}
	_ = d.queue.PushUsed(chain.Head, usedLen)
}

// Notify drains available request chains and hands them to the 9p server.
//
// Request-size policy: a chain whose readable length exceeds the negotiated
// msize (or the 4 MiB hard cap before negotiation) is rejected with Rlerror
// EMSGSIZE after reading only a 7-byte prefix for the tag. The payload is
// never copied or allocated. Queue policy: when reqCh is at its packet/byte
// cap, the new request is rejected with Rlerror EAGAIN; accepted requests are
// never silently dropped.
func (d *NinePDevice) Notify(q int) {
	if q != 0 {
		return
	}
	d.mu.Lock()
	if d.closed || !d.activated {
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
			_ = d.queue.PushUsed(chain.Head, 0)
			usedNow = true
			continue
		}
		total := chain.ReadableLen()
		if total < 7 {
			_ = d.queue.PushUsed(chain.Head, 0)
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
		if rerr != nil || len(out) < 7 {
			_ = d.queue.PushUsed(chain.Head, 0)
			usedNow = true
			continue
		}
		size := binary.LittleEndian.Uint32(out[0:4])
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
		if _, dup := d.pending[tag]; dup {
			_ = d.queue.PushUsed(chain.Head, 0)
			usedNow = true
			continue
		}
		msg := out[:size:size]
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

// Reset drops in-flight request state. The server connection is torn down on
// the next Close; guest resets do not re-activate a mounted share in normal
// operation.
func (d *NinePDevice) Reset() {
	d.mu.Lock()
	d.pending = make(map[uint16]*Chain)
	d.reqLimit = ninePMaxRequestBytes
	d.mu.Unlock()
}

// Close shuts down the 9p server connection and pipe goroutines. Idempotent.
func (d *NinePDevice) Close() error {
	d.closeMu.Do(func() {
		d.mu.Lock()
		d.closed = true
		d.pending = make(map[uint16]*Chain)
		started := d.started
		stopCh := d.stopCh
		reqW := d.reqW
		d.mu.Unlock()
		if !started {
			return
		}
		close(stopCh)
		if reqW != nil {
			_ = reqW.Close()
		}
		d.wg.Wait()
	})
	return nil
}

var _ Device = (*NinePDevice)(nil)
