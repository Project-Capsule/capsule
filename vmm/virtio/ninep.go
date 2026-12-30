package virtio

import (
	"encoding/binary"
	"io"
	"sync"
)

// Virtio 9p feature bits (linux/virtio_9p.h).
const (
	ninePFeatureMountTag uint64 = 1 << 0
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

	// On the device's own lifecycle wait group; response goroutine exits when
	// server closes the response pipe.
}

// NewNinePDevice creates a virtio-9p device exporting root under mount tag.
func NewNinePDevice(mem Memory, tag, root string) *NinePDevice {
	return &NinePDevice{
		mem:     mem,
		tag:     tag,
		root:    root,
		queue:   NewQueue(128, mem),
		pending: make(map[uint16]*Chain),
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
				if _, err := d.reqW.Write(msg); err != nil {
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

func (d *NinePDevice) complete(tag uint16, resp []byte) {
	d.mu.Lock()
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

// Notify drains available request chains and hands them to the 9p server.
func (d *NinePDevice) Notify(q int) {
	if q != 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || !d.activated {
		return
	}
	limit := int(d.queue.SizeSnapshot())
	for processed := 0; processed < limit; processed++ {
		chain, err := d.queue.PopChain()
		if chain == nil {
			break
		}
		if err != nil {
			_ = d.queue.PushUsed(chain.Head, 0)
			continue
		}
		out, rerr := chain.ReadOut(d.mem)
		if rerr != nil || len(out) < 7 {
			_ = d.queue.PushUsed(chain.Head, 0)
			continue
		}
		size := binary.LittleEndian.Uint32(out[0:4])
		if size < 7 || uint64(size) > uint64(len(out)) {
			_ = d.queue.PushUsed(chain.Head, 0)
			continue
		}
		msg := out[:size]
		tag := binary.LittleEndian.Uint16(out[5:7])
		if _, dup := d.pending[tag]; dup {
			_ = d.queue.PushUsed(chain.Head, 0)
			continue
		}
		d.pending[tag] = chain
		copyMsg := append([]byte(nil), msg...)
		select {
		case d.reqCh <- copyMsg:
		default:
			delete(d.pending, tag)
			_ = d.queue.PushUsed(chain.Head, 0)
		}
	}
}

// Reset drops in-flight request state. The server connection is torn down on
// the next Close; guest resets do not re-activate a mounted share in normal
// operation.
func (d *NinePDevice) Reset() {
	d.mu.Lock()
	d.pending = make(map[uint16]*Chain)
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
