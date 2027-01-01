package virtio

import (
	"encoding/binary"
	"log/slog"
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

// netMaxPendingFrames/netMaxPendingBytes bound the host-side RX staging
// queue: frames read from the backend that the guest has not yet collected
// RX buffers for. 256 frames of ~1514 bytes is ~390 KiB; the byte cap keeps
// jumbo-shaped (but still deliverable) traffic from pinning more than 1 MiB
// even though frames are dropped at readLoop if larger than the MTU.
const (
	netMaxPendingFrames = 256
	netMaxPendingBytes  = 1 << 20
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
//
// Locking follows the package-wide discipline (queue.go header): mu is the
// device mutex, taken before queue.mu. The backend write in the TX path
// happens with mu RELEASED — a full TAP queue must not block RX delivery,
// completion pushes or Close behind a potentially long poll.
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

	// pending holds frames read from the backend waiting for guest RX
	// buffers; pendingBytes is the sum of their lengths.
	pending      [][]byte
	pendingBytes int

	// rxStopped records that the backend read loop died unexpectedly while
	// the device was live. The device keeps TX working but will never
	// deliver RX again; the VM fatal callback has already been invoked so
	// the VM is being torn down rather than silently degraded.
	rxStopped bool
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
// goroutine panics or its backend dies, so one VM can be stopped instead of
// taking down the process. Stopgap until the per-VM helper process lands.
func (n *NetDevice) SetPanicHandler(fn func(error)) {
	n.mu.Lock()
	n.onPanic = fn
	n.mu.Unlock()
}

// Reset clears guest-independent device state (finding 26): pending frames
// survive a driver reset instead of being dropped, so a reset followed by a
// new driver could receive frames queued for the previous driver's buffers.
// The read loop keeps running; it delivers to whatever buffers the next
// driver posts.
func (n *NetDevice) Reset() {
	n.mu.Lock()
	n.pending = nil
	n.pendingBytes = 0
	n.mu.Unlock()
}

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
			// Surface backend death instead of silently freezing RX
			// forever (finding 26): a closed backend (normal teardown)
			// just ends the loop, but any other error is a device-level
			// RX failure. Log it, record RX-stopped state, and ask the
			// VM to stop through the panic-handler path so the guest is
			// torn down instead of running with a dead NIC.
			n.mu.Lock()
			wasClosed := n.closed
			if !wasClosed {
				n.rxStopped = true
			}
			n.mu.Unlock()
			if !wasClosed {
				slog.Error("virtio-net backend read failed; RX stopped",
					"error", err)
				if onPanic != nil {
					onPanic(err)
				}
			}
			return
		}
		if sz <= 0 {
			continue
		}
		frame := buf[:sz]
		// No VIRTIO_NET_F_MRG_RXBUF is offered, so every delivered RX chain
		// must hold one complete frame plus the 12-byte header. A frame
		// larger than MTU+Ethernet can never be delivered and would sit at
		// the head of the pending queue poisoning all RX (finding 26);
		// drop it here, before it enters the queue. Ethernet is lossy:
		// dropping is always the correct response to an undeliverable
		// frame.
		if sz < netMinFrameLen || sz > netMaxFrameLen {
			continue
		}
		frameCopy := append([]byte(nil), frame...)
		n.mu.Lock()
		if n.closed {
			n.mu.Unlock()
			return
		}
		// Bound the queue by both frames and bytes, dropping the oldest:
		// if the guest stops replenishing RX buffers, host memory must not
		// grow without limit.
		for len(n.pending) >= netMaxPendingFrames || n.pendingBytes+len(frameCopy) > netMaxPendingBytes {
			if len(n.pending) == 0 {
				break
			}
			n.pendingBytes -= len(n.pending[0])
			n.pending = n.pending[1:]
		}
		n.pending = append(n.pending, frameCopy)
		n.pendingBytes += len(frameCopy)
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
			_ = n.rx.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		cap := chain.WritableLen()
		needed := uint64(VirtioNetHdrLen + len(n.pending[0]))
		if cap < needed {
			// Return unusable buffers to the guest; keep the frame for a
			// larger buffer. Frames larger than the MTU never reach the
			// pending queue (dropped in readLoop), so the head cannot
			// block forever on buffer size alone.
			_ = n.rx.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		buf := make([]byte, needed)
		// Header bytes are already zero (no offloads, no checksum needed).
		copy(buf[VirtioNetHdrLen:], n.pending[0])
		if err := chain.WriteWritable(n.mem, buf); err != nil {
			_ = n.rx.PushUsed(chain, 0)
			usedAny = true
			continue
		}
		if err := n.rx.PushUsed(chain, uint32(needed)); err != nil {
			break
		}
		n.pendingBytes -= len(n.pending[0])
		n.pending = n.pending[1:]
		if len(n.pending) == 0 {
			n.pending = nil
			n.pendingBytes = 0
		}
		usedAny = true
	}
	return usedAny
}

// Notify processes a guest kick on the RX (0) or TX (1) queue.
func (n *NetDevice) Notify(q int) {
	if q == 0 {
		n.mu.Lock()
		if n.closed {
			n.mu.Unlock()
			return
		}
		used := n.flushRxLocked()
		n.mu.Unlock()
		if used && n.irq != nil {
			n.irq()
		}
		return
	}
	if q == 1 {
		n.processTx()
	}
}

// processTx drains the TX queue. The backend write happens outside the
// device mutex: WriteFrame can poll for up to a bounded wait on a full TAP
// queue (finding 17), and holding mu across it would block RX delivery,
// completions and Close for that long per frame.
func (n *NetDevice) processTx() {
	for processed := 0; processed < netTxNotifyLimit; processed++ {
		n.mu.Lock()
		if n.closed {
			n.mu.Unlock()
			return
		}
		chain, err := n.tx.PopChain()
		if chain == nil {
			n.mu.Unlock()
			return
		}
		frame := extractTxFrameLocked(n, chain, err)
		_ = n.tx.PushUsed(chain, 0)
		n.mu.Unlock()
		if frame != nil {
			// Bounded-wait write; may drop on a persistently full TAP
			// queue (Ethernet is lossy). Errors are deliberately not
			// propagated to the used ring: the chain completed, the frame
			// was dropped, and the guest never learns the difference
			// (matching Linux's behaviour of not reporting TX drops as
			// descriptor errors).
			_ = n.backend.WriteFrame(frame)
		}
	}
}

// netTxNotifyLimit bounds the chains processed per TX doorbell. The queue
// size already bounds it, but reading SizeSnapshot once keeps the loop
// bounded even if the queue is reconfigured mid-drain.
const netTxNotifyLimit = 256

// extractTxFrameLocked pulls the Ethernet payload out of a popped TX chain.
// Caller holds n.mu. Returns the frame to write to the backend, or nil when
// the chain is completed without one (malformed, oversized, a runt, or a
// spoofed source MAC).
//
// Source-MAC pinning (finding 18, in-engine half): a guest that transmits
// with a source MAC other than its configured address is impersonating
// another workload on the bridge. The kernel-side nftables/ebtables filters
// enforce this at the bridge too; enforcing here keeps the guarantee even
// on hosts where no filtering tool exists. Ethernet is lossy: the frame is
// dropped silently, exactly like an oversized frame.
func extractTxFrameLocked(n *NetDevice, chain *Chain, popErr error) []byte {
	if popErr != nil {
		return nil
	}
	// Cap the chain before copying: an oversized descriptor chain is
	// dropped without allocation rather than sparking a 64 MiB copy.
	data, rerr := chain.ReadAllCapped(n.mem, netMaxTxChain)
	if rerr != nil {
		return nil
	}
	if len(data) < VirtioNetHdrLen+netMinFrameLen {
		return nil
	}
	frame := data[VirtioNetHdrLen:]
	// Drop runts (<14 bytes) and anything over the advertised MTU+Ethernet
	// header before handing it to the host TAP.
	if len(frame) < netMinFrameLen || len(frame) > netMaxFrameLen {
		return nil
	}
	// Source-MAC pin: the configured device MAC is the VM's identity on
	// the bridge (the same value the L2 filters pin host-side).
	src := frame[6:12]
	if src[0] != n.mac[0] || src[1] != n.mac[1] || src[2] != n.mac[2] ||
		src[3] != n.mac[3] || src[4] != n.mac[4] || src[5] != n.mac[5] {
		return nil
	}
	return frame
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
	n.pendingBytes = 0
	started := n.rxStarted
	n.mu.Unlock()
	err := n.backend.Close()
	if started {
		<-n.rxDone
	}
	return err
}

var _ Device = (*NetDevice)(nil)
