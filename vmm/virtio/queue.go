package virtio

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"sync"
)

// Lock discipline for the virtio transport, queues and devices.
//
// The VMM runs MMIO/PIO device handlers synchronously on up to 32 vCPU
// goroutines, while each device also owns background host goroutines (net
// readLoop, 9p server/feeder/parser, vsock dial waiter) and per-connection
// callers. Three lock layers exist:
//
//  1. Transport.mu — guards the virtio-mmio register state: deviceStatus,
//     ackedFeatures, feature/queue selects, isr. It is the innermost lock.
//     MMIO handlers take it only to read/update registers and MUST NOT hold
//     it while calling into a device (Reset/Notify/Activate) or a queue.
//     Device IRQ delivery (Transport.Raise) acquires it, so it is legal to
//     hold a device mutex while raising an IRQ — never the reverse.
//  2. Device mutexes (BlockDevice.mu, NetDevice.mu, VsockDevice.mu,
//     NinePDevice.mu, VirtioFSDevice.mu, fuseServer.mu) — serialize a
//     device's own queue drains, background goroutines and completion paths.
//     Device code acquires queue.mu while holding its device mutex
//     (PopChain/PushUsed are called under it).
//  3. Queue.mu — guards one virtqueue's guest-programmed configuration
//     (Size, ring addresses, Ready) plus the device-side ring indices
//     (lastAvail, usedIdx) and the broken flag. PopChain/PushUsed snapshot
//     the configuration under it and never touch the live fields afterwards.
//
// Lock order, from outermost to innermost:
//
//	machine state (atomics, pioMu) → device mutex → Queue.mu → Transport.mu
//
// Two rules keep this acyclic:
//   - MMIO register writes never hold Transport.mu while acquiring a device
//     or queue lock (the reverse direction is fine: raising an IRQ from
//     device code takes Transport.mu under a device mutex).
//   - Devices raise their IRQ callback (which enters Transport.mu) only
//     AFTER releasing their own mutex, so an IRQ callback can never block
//     behind a queue drain and Close() can never be wedged by one.
//
// Config mutation (finding 27): the guest-programmed fields of a queue are
// immutable while the queue is Ready, and queue configuration/ready writes
// are rejected by the transport after the driver reached DRIVER_OK. Reset is
// the only path that clears them, and it bumps the queue generation so any
// in-flight drain's chains become stale and their completions are dropped
// instead of being written into a freshly re-programmed used ring.

// Raw descriptor flag bits (virtio spec 2.6.4).
const (
	DescFlagNext     uint16 = 1
	DescFlagWrite    uint16 = 2
	DescFlagIndirect uint16 = 4
)

// Descriptor is one entry of a split virtqueue descriptor table.
type Descriptor struct {
	Addr  uint64
	Len   uint32
	Flags uint16
	Next  uint16
}

// Chain is a descriptor chain popped from the available ring.
//
// Gen carries the queue generation the chain was popped from. PushUsed
// rejects chains whose generation no longer matches the queue, so a chain
// popped before a guest reset is dropped instead of being completed into a
// ring the driver re-initialised afterwards.
type Chain struct {
	Head  uint16
	Descs []Descriptor
	Gen   uint64
}

// Queue implements one split virtqueue backed by guest memory. The transport
// writes the guest-programmed configuration fields (Size, addresses, Ready);
// the owning device consumes and completes chains under its own lock.
//
// All state below is protected by mu. The configuration fields are exported
// for tests and for the transport's direct field setup; every runtime
// mutation goes through the Set* methods, which refuse writes while the
// queue is Ready (drivers must clear QueueReady before reconfiguring, per
// virtio spec 4.2.4 — the Linux virtio-mmio driver writes QUEUE_READY=0
// first in vm_setup_vq).
type Queue struct {
	MaxSize uint16

	Size      uint16
	Ready     bool
	DescAddr  uint64
	AvailAddr uint64
	UsedAddr  uint64

	mem       Memory
	lastAvail uint16
	usedIdx   uint16

	mu     sync.Mutex
	broken bool
	// gen counts reconfigurations (resets). Chains carry the gen they were
	// popped under; PushUsed drops stale ones.
	gen uint64
}

// NewQueue returns a queue with the given maximum size.
func NewQueue(maxSize uint16, mem Memory) *Queue {
	return &Queue{MaxSize: maxSize, mem: mem}
}

// Reset returns the queue to its power-on state (used when the driver resets
// the device). MaxSize and the memory reference are preserved.
//
// In-flight drains are quiesced safely by construction: an in-flight device
// drain holds its device mutex for the whole drain and the transport resets
// the queue before calling the device's Reset (which takes that same mutex),
// so no drain can be mid-loop here. As defense in depth, Reset bumps the
// generation so any chain a drain popped before the reset is rejected by
// PushUsed instead of being written into the new (possibly re-programmed)
// used ring, and PushUsed's Ready re-check makes a post-reset completion
// fail cleanly.
func (q *Queue) Reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.resetLocked()
}

func (q *Queue) resetLocked() {
	q.Size = 0
	q.Ready = false
	q.DescAddr = 0
	q.AvailAddr = 0
	q.UsedAddr = 0
	q.lastAvail = 0
	q.usedIdx = 0
	q.broken = false
	q.gen++
}

// InitIndices resets the device-side ring indices when the guest marks the
// queue ready.
func (q *Queue) InitIndices() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.initIndicesLocked()
}

func (q *Queue) initIndicesLocked() {
	// A re-initialisation (fresh 0->1 Ready or explicit InitIndices) makes
	// every chain popped under the previous indices stale: without the
	// generation bump, a drain in flight across a Ready toggle could
	// complete its chain into the fresh used ring from slot zero (the
	// replay/overwrite half of finding 27). PushUsed rejects stale chains.
	q.gen++
	q.lastAvail = 0
	q.usedIdx = 0
	q.broken = false
	if q.UsedAddr != 0 {
		var idx [2]byte
		_ = q.mem.Write(q.UsedAddr+2, idx[:])
	}
}

// --- transport-facing accessors ------------------------------------------

// SetSize programs the queue size. Rejected while the queue is Ready: a
// driver must clear QueueReady before reconfiguring the queue (spec 4.2.4;
// Linux's vm_setup_vq does exactly that). This keeps a mid-drain resize from
// changing the ring slot arithmetic under a running device.
func (q *Queue) SetSize(size uint16) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Ready {
		return
	}
	q.Size = size
}

// SetReady updates the Ready bit. On the 0->1 transition the device-side ring
// indices are re-initialised, matching the original transport behaviour. On
// the 1->0 transition the queue is simply marked not ready; the driver is
// expected to reprogram the whole queue before re-readying it, and any chain
// an in-flight drain still holds was popped under the old generation and
// cannot be completed into a fresh ring.
func (q *Queue) SetReady(ready bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if ready && !q.Ready {
		q.Ready = true
		q.initIndicesLocked()
	} else if !ready {
		q.Ready = false
	}
}

func (q *Queue) SetDescAddr(addr uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Ready {
		return
	}
	q.DescAddr = addr
}

func (q *Queue) SetAvailAddr(addr uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Ready {
		return
	}
	q.AvailAddr = addr
}

func (q *Queue) SetUsedAddr(addr uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Ready {
		return
	}
	q.UsedAddr = addr
}

// Half-word address writes (virtio-mmio splits 64-bit ring addresses across
// low/high register pairs). A partial 64-bit update while Ready would leave
// a torn ring address for the next PopChain, so they follow the same
// not-while-Ready rule as the whole-field setters.

func (q *Queue) SetDescLow(v uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Ready {
		return
	}
	q.DescAddr = (q.DescAddr & 0xffffffff00000000) | uint64(v)
}

func (q *Queue) SetDescHigh(v uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Ready {
		return
	}
	q.DescAddr = (q.DescAddr & 0xffffffff) | uint64(v)<<32
}

func (q *Queue) SetAvailLow(v uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Ready {
		return
	}
	q.AvailAddr = (q.AvailAddr & 0xffffffff00000000) | uint64(v)
}

func (q *Queue) SetAvailHigh(v uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Ready {
		return
	}
	q.AvailAddr = (q.AvailAddr & 0xffffffff) | uint64(v)<<32
}

func (q *Queue) SetUsedLow(v uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Ready {
		return
	}
	q.UsedAddr = (q.UsedAddr & 0xffffffff00000000) | uint64(v)
}

func (q *Queue) SetUsedHigh(v uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.Ready {
		return
	}
	q.UsedAddr = (q.UsedAddr & 0xffffffff) | uint64(v)<<32
}

func (q *Queue) SizeSnapshot() uint16 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.Size
}

func (q *Queue) ReadySnapshot() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.Ready
}

func (q *Queue) AddrsSnapshot() (desc, avail, used uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.DescAddr, q.AvailAddr, q.UsedAddr
}

// Broken reports whether PopChain marked the queue unusable because the guest
// supplied an impossible available-ring index delta. Reset/InitIndices clear
// it.
func (q *Queue) Broken() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.broken
}

// configureForTest installs a full queue configuration in one step. Test-only
// helper so tests don't write the locked fields directly (which would race
// with device goroutines under -race).
func (q *Queue) configureForTest(size uint16, desc, avail, used uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.Size = size
	q.Ready = true
	q.DescAddr = desc
	q.AvailAddr = avail
	q.UsedAddr = used
	q.initIndicesLocked()
}

// PopChain returns the next available descriptor chain, or (nil, nil) if no
// new chain is available. On malformed chains it returns a Chain with a valid
// Head plus an error so the caller can still return the head descriptor to
// the used ring and avoid wedging the guest.
func (q *Queue) PopChain() (*Chain, error) {
	// Snapshot the transport configuration into locals for the whole call so
	// an MMIO write that changes Size/addresses can never make arithmetic
	// later in this function divide by zero or follow a torn ring address.
	q.mu.Lock()
	if !q.Ready {
		q.mu.Unlock()
		return nil, nil
	}
	size := q.Size
	descAddr := q.DescAddr
	availAddr := q.AvailAddr
	mem := q.mem
	gen := q.gen
	if size == 0 || mem == nil || availAddr == 0 || descAddr == 0 || q.broken {
		q.mu.Unlock()
		return nil, nil
	}
	var hdr [4]byte
	if err := mem.Read(availAddr, hdr[:]); err != nil {
		q.mu.Unlock()
		return nil, fmt.Errorf("read avail header: %w", err)
	}
	availIdx := binary.LittleEndian.Uint16(hdr[2:4])
	lastAvail := q.lastAvail
	if availIdx == lastAvail {
		q.mu.Unlock()
		return nil, nil
	}
	// The available ring has exactly Size slots; the driver must not advance
	// avail.idx by more than Size ahead of the device. A malicious guest can
	// otherwise set idx = lastAvail-1 and force 65,535 replays of the same
	// slot in one doorbell. Treat that as a malformed ring: do not process,
	// do not advance lastAvail, log once, and leave the queue broken until
	// the guest resets/reinitialises it.
	delta := availIdx - lastAvail
	if delta > size {
		q.broken = true
		slog.Error("virtio: malformed available ring index delta; marking queue broken",
			"delta", delta, "queue_size", size,
			"last_avail", lastAvail, "avail_idx", availIdx)
		q.mu.Unlock()
		return nil, nil
	}
	slot := lastAvail % size
	var ent [2]byte
	if err := mem.Read(availAddr+4+uint64(slot)*2, ent[:]); err != nil {
		q.mu.Unlock()
		return nil, fmt.Errorf("read avail ring: %w", err)
	}
	head := binary.LittleEndian.Uint16(ent[:])
	q.lastAvail = lastAvail + 1
	q.mu.Unlock()
	chain := &Chain{Head: head, Gen: gen}

	idx := head
	for i := uint16(0); ; i++ {
		if idx >= size {
			return chain, fmt.Errorf("descriptor index %d out of range (size %d)", idx, size)
		}
		var d [16]byte
		if err := mem.Read(descAddr+uint64(idx)*16, d[:]); err != nil {
			return chain, fmt.Errorf("read descriptor %d: %w", idx, err)
		}
		desc := Descriptor{
			Addr:  binary.LittleEndian.Uint64(d[0:8]),
			Len:   binary.LittleEndian.Uint32(d[8:12]),
			Flags: binary.LittleEndian.Uint16(d[12:14]),
			Next:  binary.LittleEndian.Uint16(d[14:16]),
		}
		chain.Descs = append(chain.Descs, desc)
		if desc.Flags&DescFlagNext == 0 {
			break
		}
		if i+1 >= size {
			return chain, fmt.Errorf("descriptor chain cycle or exceeds queue size")
		}
		idx = desc.Next
	}
	return chain, nil
}

// PushUsed publishes a completed chain to the used ring and advances
// used.idx. The chain (not just its head) must be passed so the queue can
// reject completions from a drain that predates a reset: such a completion
// would write into a used ring the driver has since re-initialised from slot
// zero (chain-replay/used-ring-overwrite in audit finding 27).
//
// Callers hold the owning device's lock and raise the interrupt after
// publishing.
func (q *Queue) PushUsed(c *Chain, length uint32) error {
	if c == nil {
		return fmt.Errorf("no chain to complete")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.Ready {
		return fmt.Errorf("queue not ready")
	}
	if c.Gen != q.gen {
		return fmt.Errorf("stale chain from before queue reset")
	}
	size := q.Size
	usedAddr := q.UsedAddr
	mem := q.mem
	if size == 0 || mem == nil || usedAddr == 0 {
		return fmt.Errorf("queue not ready")
	}
	usedIdx := q.usedIdx
	slot := usedIdx % size
	var elem [8]byte
	binary.LittleEndian.PutUint32(elem[0:4], uint32(c.Head))
	binary.LittleEndian.PutUint32(elem[4:8], length)
	if err := mem.Write(usedAddr+4+uint64(slot)*8, elem[:]); err != nil {
		return fmt.Errorf("write used ring: %w", err)
	}
	q.usedIdx = usedIdx + 1
	var idx [2]byte
	binary.LittleEndian.PutUint16(idx[:], q.usedIdx)
	if err := mem.Write(usedAddr+2, idx[:]); err != nil {
		return fmt.Errorf("write used idx: %w", err)
	}
	return nil
}

// IsWritable reports whether a descriptor is device-writable.
func (d Descriptor) IsWritable() bool { return d.Flags&DescFlagWrite != 0 }

// totalLen sums descriptor lengths filtered by direction, saturating on
// uint64 overflow.
func (c *Chain) totalLen(writableOnly, readableOnly bool) uint64 {
	total := uint64(0)
	for _, d := range c.Descs {
		if writableOnly && !d.IsWritable() {
			continue
		}
		if readableOnly && d.IsWritable() {
			continue
		}
		total += uint64(d.Len)
		if total < uint64(d.Len) {
			return ^uint64(0)
		}
	}
	return total
}

// ReadableLen returns the total length of device-readable descriptors.
func (c *Chain) ReadableLen() uint64 {
	return c.totalLen(false, true)
}

// validateRanges proves, without allocating anything, that every descriptor
// range the caller is about to touch lies inside guest memory. Called before
// the single allocation in the read helpers so a descriptor with a huge Len
// and an invalid Addr cannot cause allocate-then-fail churn (finding 15).
func (c *Chain) validateRanges(mem Memory, writableOnly, readableOnly bool) error {
	if mem == nil {
		return fmt.Errorf("no guest memory")
	}
	for _, d := range c.Descs {
		if d.Len == 0 {
			continue
		}
		if writableOnly && !d.IsWritable() {
			continue
		}
		if readableOnly && d.IsWritable() {
			continue
		}
		if err := mem.Validate(d.Addr, uint64(d.Len)); err != nil {
			return err
		}
	}
	return nil
}

// ReadAll concatenates and returns the data of every descriptor in the chain.
func (c *Chain) ReadAll(mem Memory) ([]byte, error) {
	return c.ReadAllCapped(mem, 64<<20)
}

// ReadAllCapped is ReadAll with an explicit byte cap checked, and every
// descriptor range validated against guest memory, before any allocation.
// It allocates the destination exactly once.
func (c *Chain) ReadAllCapped(mem Memory, max uint64) ([]byte, error) {
	total := c.totalLen(false, false)
	if total > max {
		return nil, fmt.Errorf("descriptor chain too large: %d bytes (cap %d)", total, max)
	}
	if err := c.validateRanges(mem, false, false); err != nil {
		return nil, err
	}
	buf := make([]byte, total)
	off := uint64(0)
	for _, d := range c.Descs {
		if d.Len == 0 {
			continue
		}
		if err := mem.Read(d.Addr, buf[off:off+uint64(d.Len)]); err != nil {
			return nil, err
		}
		off += uint64(d.Len)
	}
	return buf, nil
}

// ReadOut concatenates only the device-readable (non-WRITE) descriptors.
func (c *Chain) ReadOut(mem Memory) ([]byte, error) {
	return c.ReadOutCapped(mem, 64<<20)
}

// ReadOutCapped is ReadOut with an explicit byte cap checked, and every
// readable descriptor range validated, before any allocation. It allocates
// the destination exactly once.
func (c *Chain) ReadOutCapped(mem Memory, max uint64) ([]byte, error) {
	total := c.totalLen(false, true)
	if total > max {
		return nil, fmt.Errorf("readable chain too large: %d bytes (cap %d)", total, max)
	}
	if err := c.validateRanges(mem, false, true); err != nil {
		return nil, err
	}
	buf := make([]byte, total)
	off := uint64(0)
	for _, d := range c.Descs {
		if d.IsWritable() || d.Len == 0 {
			continue
		}
		if err := mem.Read(d.Addr, buf[off:off+uint64(d.Len)]); err != nil {
			return nil, err
		}
		off += uint64(d.Len)
	}
	return buf, nil
}

// ReadOutPrefix reads at most want bytes from the leading device-readable
// descriptors without reading the rest of the chain. Used by devices that
// must inspect a header before deciding whether the payload size is sane.
// Ranges are validated before the buffer is allocated.
func (c *Chain) ReadOutPrefix(mem Memory, want int) ([]byte, error) {
	if want <= 0 {
		return nil, nil
	}
	// First pass: compute and validate the ranges the prefix will cover so a
	// bad address cannot trigger the allocation.
	type span struct {
		addr uint64
		n    uint64
	}
	var spans []span
	remaining := uint64(want)
	for _, d := range c.Descs {
		if d.IsWritable() || d.Len == 0 || remaining == 0 {
			continue
		}
		take := uint64(d.Len)
		if take > remaining {
			take = remaining
		}
		if err := mem.Validate(d.Addr, take); err != nil {
			return nil, err
		}
		spans = append(spans, span{d.Addr, take})
		remaining -= take
	}
	buf := make([]byte, want)
	filled := 0
	for _, s := range spans {
		if err := mem.Read(s.addr, buf[filled:filled+int(s.n)]); err != nil {
			return nil, err
		}
		filled += int(s.n)
	}
	return buf[:filled], nil
}

// WritableLen returns the total capacity of device-writable descriptors.
func (c *Chain) WritableLen() uint64 {
	var total uint64
	for _, d := range c.Descs {
		if d.IsWritable() {
			total += uint64(d.Len)
			if total < uint64(d.Len) {
				return ^uint64(0)
			}
		}
	}
	return total
}

// WriteWritable copies data sequentially into the device-writable
// descriptors of the chain starting at writable offset zero.
func (c *Chain) WriteWritable(mem Memory, data []byte) error {
	return c.WriteWritableAt(mem, 0, data)
}

// WriteWritableAt copies data into the device-writable descriptors of the
// chain starting at byte offset within the concatenated writable region.
//
// Every destination range is validated against guest memory before any byte
// is written, so devices that call this after doing real I/O (block reads,
// FUSE replies) cannot fail halfway through with a partially-completed DMA.
func (c *Chain) WriteWritableAt(mem Memory, offset uint64, data []byte) error {
	capacity := c.WritableLen()
	if offset+uint64(len(data)) < offset || offset+uint64(len(data)) > capacity {
		return fmt.Errorf("write [%d, %d) exceeds writable capacity %d", offset, offset+uint64(len(data)), capacity)
	}
	if mem == nil {
		return fmt.Errorf("no guest memory")
	}
	// First pass: compute the intersection of [offset, offset+len(data))
	// with each writable descriptor and validate those ranges.
	type span struct {
		addr   uint64
		srcOff uint64
		n      uint64
	}
	var spans []span
	var region uint64
	for _, d := range c.Descs {
		if !d.IsWritable() || d.Len == 0 {
			continue
		}
		start := region
		end := region + uint64(d.Len)
		region = end
		if end <= offset {
			continue
		}
		limit := offset + uint64(len(data))
		if start >= limit {
			continue
		}
		lo := start
		if lo < offset {
			lo = offset
		}
		hi := end
		if hi > limit {
			hi = limit
		}
		if hi <= lo {
			continue
		}
		if err := mem.Validate(d.Addr+(lo-start), hi-lo); err != nil {
			return err
		}
		spans = append(spans, span{addr: d.Addr + (lo - start), srcOff: lo - offset, n: hi - lo})
	}
	for _, s := range spans {
		if err := mem.Write(s.addr, data[s.srcOff:s.srcOff+s.n]); err != nil {
			return err
		}
	}
	return nil
}
