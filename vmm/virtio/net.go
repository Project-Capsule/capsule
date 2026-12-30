package virtio

import (
	"encoding/binary"
	"sync"
)

// Virtio net feature bits.
const (
	netFeatureMAC uint64 = 1 << 5
)

// VirtioNetHdrLen is the length of the modern (virtio 1.0) virtio_net_hdr
// prefix placed before every Ethernet frame on both RX and TX queues. With
// VIRTIO_F_VERSION_1 negotiated Linux always uses the 12-byte layout
// (virtio_net_hdr_v1, including num_buffers), even without MRG_RXBUF.
const VirtioNetHdrLen = 12

// Ethernet framing limits for this device: advertised MTU 1500 + 14-byte
// Ethernet header, plus the 12-byte virtio net header on the virtqueue.
const (
	netMTU         = 1500
	netEthHdrLen   = 14
	netMinFrameLen = netEthHdrLen
	netMaxFrameLen = netMTU + netEthHdrLen
	netMaxTxChain  = VirtioNetHdrLen + netMaxFrameLen
)

// FrameBackend is the host-side packet transport behind a virtio-net device:
// typically a Linux TAP device, or a fake in tests. Each ReadFrame/WriteFrame
// carries one raw Ethernet frame without the virtio net header (the virtio
// device adds/strips that header).
type FrameBackend interface {
	ReadFrame(buf []byte) (int, error)
	WriteFrame(frame []byte) error
	Close() error
}

// NetDevice is a virtio-net device bridging a TAP (or fake) backend to the
// guest. Queue 0 is receive (host -> guest), queue 1 is transmit (guest ->
// host). It is intentionally single-queue and without offload features, so
// every frame is copied verbatim with a zeroed header.
type NetDevice struct {
	mu      sync.Mutex
	mem     Memory
	backend FrameBackend
	mac     [6]byte
	rx      *Queue
	tx      *Queue
	irq     func()

	activated bool
	closed    bool
	rxStarted bool
	rxDone    chan struct{}

	onPanic func(error) // per-VM fatal callback wired by the Machine
	pending [][]byte    // frames read from backend waiting for guest RX buffers
}

// NewNetDevice creates a virtio-net device with the provided guest MAC.
func NewNetDevice(mem Memory, backend FrameBackend, mac [6]byte) *NetDevice {
	return &NetDevice{
		mem:     mem,
		backend: backend,
		mac:     mac,
		rx:      NewQueue(256, mem),
		tx:      NewQueue(256, mem),
		rxDone:  make(chan struct{}),
	}
}

func (n *NetDevice) DeviceID() uint32 { return DeviceIDNet }

func (n *NetDevice) Features() uint64 { return netFeatureMAC | FeatureVersion1 }

// configSpace returns the 12-byte packed virtio_net_config.
func (n *NetDevice) configSpace() [12]byte {
	var cfg [12]byte
	n.mu.Lock()
	copy(cfg[0:6], n.mac[:])
	n.mu.Unlock()
	// status = VIRTIO_NET_S_LINK_UP, max_virtqueue_pairs = 1, mtu = 1500.
	binary.LittleEndian.PutUint16(cfg[6:8], 1)
	binary.LittleEndian.PutUint16(cfg[8:10], 1)
	binary.LittleEndian.PutUint16(cfg[10:12], 1500)
	return cfg
}

func (n *NetDevice) ReadConfig(offset uint64, p []byte) {
	cfg := n.configSpace()
	for i := range p {
		o := offset + uint64(i)
		if o < uint64(len(cfg)) {
			p[i] = cfg[o]
		} else {
			p[i] = 0
		}
	}
}

func (n *NetDevice) WriteConfig(offset uint64, p []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if offset < 6 {
		for i := uint64(0); i < uint64(len(p)) && offset+i < 6; i++ {
			n.mac[offset+i] = p[i]
		}
	}
}

func (n *NetDevice) Queues() []*Queue { return []*Queue{n.rx, n.tx} }

func (n *NetDevice) SetIRQ(raise func()) { n.irq = raise }

// SetPanicHandler installs the callback invoked if the background RX
// goroutine panics, so one VM can be stopped instead of taking down the
// process. Stopgap until the per-VM helper process lands.
func (n *NetDevice) SetPanicHandler(fn func(error)) {
	n.mu.Lock()
	n.onPanic = fn
	n.mu.Unlock()
}

func (n *NetDevice) Reset() {}

// Activate starts the background host->guest read loop.
func (n *NetDevice) Activate() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.activated {
		return
	}
	n.activated = true
	if !n.rxStarted {
		n.rxStarted = true
		onPanic := n.onPanic
		go n.readLoop(onPanic)
	}
}

func (n *NetDevice) readLoop(onPanic func(error)) {
	defer close(n.rxDone)
	defer guardGoroutine("virtio-net readLoop", onPanic)
	buf := make([]byte, 64*1024)
	for {
		sz, err := n.backend.ReadFrame(buf)
		if err != nil {
			return
		}
		if sz <= 0 {
			continue
		}
		frame := append([]byte(nil), buf[:sz]...)
		n.mu.Lock()
		if n.closed {
			n.mu.Unlock()
			return
		}
		if len(n.pending) >= 256 {
			// Bound the queue: drop the oldest frame rather than grow
			// unbounded if the guest stops replenishing RX buffers.
			n.pending = n.pending[1:]
		}
		n.pending = append(n.pending, frame)
		used := n.flushRxLocked()
		n.mu.Unlock()
		if used && n.irq != nil {
			n.irq()
		}
	}
}

// flushRxLocked delivers queued frames to available RX descriptor chains.
// Caller holds n.mu. Returns true if any descriptor was returned to the used
// ring.
func (n *NetDevice) flushRxLocked() bool {
	usedAny := false
	limit := int(n.rx.SizeSnapshot())
	for processed := 0; processed < limit && len(n.pending) > 0; processed++ {
		chain, err := n.rx.PopChain()
		if chain == nil {
			break
		}
		if err != nil {
			_ = n.rx.PushUsed(chain.Head, 0)
			usedAny = true
			continue
		}
		cap := chain.WritableLen()
		needed := uint64(VirtioNetHdrLen + len(n.pending[0]))
		if cap < needed {
			// Return unusable buffers to the guest; keep the frame for a
			// larger buffer.
			_ = n.rx.PushUsed(chain.Head, 0)
			usedAny = true
			continue
		}
		buf := make([]byte, needed)
		// Header bytes are already zero (no offloads, no checksum needed).
		copy(buf[VirtioNetHdrLen:], n.pending[0])
		if err := chain.WriteWritable(n.mem, buf); err != nil {
			_ = n.rx.PushUsed(chain.Head, 0)
			usedAny = true
			continue
		}
		if err := n.rx.PushUsed(chain.Head, uint32(needed)); err != nil {
			break
		}
		n.pending = n.pending[1:]
		usedAny = true
	}
	return usedAny
}

// Notify processes a guest kick on the RX (0) or TX (1) queue.
func (n *NetDevice) Notify(q int) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	var used bool
	switch q {
	case 0:
		used = n.flushRxLocked()
	case 1:
		used = n.processTxLocked()
	default:
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()
	if used && n.irq != nil {
		n.irq()
	}
}

func (n *NetDevice) processTxLocked() bool {
	usedAny := false
	limit := int(n.tx.SizeSnapshot())
	for processed := 0; processed < limit; processed++ {
		chain, err := n.tx.PopChain()
		if chain == nil {
			break
		}
		if err != nil {
			_ = n.tx.PushUsed(chain.Head, 0)
			usedAny = true
			continue
		}
		// Cap the chain before copying: an oversized descriptor chain is
		// dropped without allocation rather than sparking a 64 MiB copy.
		data, rerr := chain.ReadAllCapped(n.mem, netMaxTxChain)
		if rerr == nil && len(data) >= VirtioNetHdrLen+netMinFrameLen {
			frame := data[VirtioNetHdrLen:]
			// Drop runts (<14 bytes) and anything over the advertised
			// MTU+Ethernet header before handing it to the host TAP.
			if len(frame) >= netMinFrameLen && len(frame) <= netMaxFrameLen {
				_ = n.backend.WriteFrame(frame)
			}
		}
		_ = n.tx.PushUsed(chain.Head, 0)
		usedAny = true
	}
	return usedAny
}

// Close stops the RX loop and closes the backend. Idempotent.
func (n *NetDevice) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	n.pending = nil
	started := n.rxStarted
	n.mu.Unlock()
	err := n.backend.Close()
	if started {
		<-n.rxDone
	}
	return err
}

var _ Device = (*NetDevice)(nil)
