package virtio

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"sync"
)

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
type Chain struct {
	Head  uint16
	Descs []Descriptor
}

// Queue implements one split virtqueue backed by guest memory. The transport
// writes the guest-programmed configuration fields (Size, addresses, Ready);
// the owning device consumes and completes chains under its own lock.
//
// mu is the wave-1 transport snapshot guard. It serializes reads/writes of the
// guest-programmed fields and ring indices so PopChain/PushUsed never observe
// a torn Size/address and cannot divide by a mid-loop zeroed Size (the
// divide-by-zero panic window from the audit). It deliberately does NOT
// implement the full virtio queue/device state machine — config writes while
// Ready, reset/download races and descriptor validation remain wave-3 work.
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
}

// NewQueue returns a queue with the given maximum size.
func NewQueue(maxSize uint16, mem Memory) *Queue {
	return &Queue{MaxSize: maxSize, mem: mem}
}

// Reset returns the queue to its power-on state (used when the driver resets
// the device). MaxSize and the memory reference are preserved.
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
}

// InitIndices resets the device-side ring indices when the guest marks the
// queue ready.
func (q *Queue) InitIndices() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.initIndicesLocked()
}

func (q *Queue) initIndicesLocked() {
	q.lastAvail = 0
	q.usedIdx = 0
	q.broken = false
	if q.UsedAddr != 0 {
		var idx [2]byte
		_ = q.mem.Write(q.UsedAddr+2, idx[:])
	}
}

// --- transport-facing accessors ------------------------------------------

func (q *Queue) SetSize(size uint16) {
	q.mu.Lock()
	q.Size = size
	q.mu.Unlock()
}

// SetReady updates the Ready bit and resets device-side indices on the 0->1
// transition, matching the original transport behaviour.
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
	q.DescAddr = addr
	q.mu.Unlock()
}

func (q *Queue) SetAvailAddr(addr uint64) {
	q.mu.Lock()
	q.AvailAddr = addr
	q.mu.Unlock()
}

func (q *Queue) SetUsedAddr(addr uint64) {
	q.mu.Lock()
	q.UsedAddr = addr
	q.mu.Unlock()
}

func (q *Queue) SetDescLow(v uint32) {
	q.mu.Lock()
	q.DescAddr = (q.DescAddr & 0xffffffff00000000) | uint64(v)
	q.mu.Unlock()
}

func (q *Queue) SetDescHigh(v uint32) {
	q.mu.Lock()
	q.DescAddr = (q.DescAddr & 0xffffffff) | uint64(v)<<32
	q.mu.Unlock()
}

func (q *Queue) SetAvailLow(v uint32) {
	q.mu.Lock()
	q.AvailAddr = (q.AvailAddr & 0xffffffff00000000) | uint64(v)
	q.mu.Unlock()
}

func (q *Queue) SetAvailHigh(v uint32) {
	q.mu.Lock()
	q.AvailAddr = (q.AvailAddr & 0xffffffff) | uint64(v)<<32
	q.mu.Unlock()
}

func (q *Queue) SetUsedLow(v uint32) {
	q.mu.Lock()
	q.UsedAddr = (q.UsedAddr & 0xffffffff00000000) | uint64(v)
	q.mu.Unlock()
}

func (q *Queue) SetUsedHigh(v uint32) {
	q.mu.Lock()
	q.UsedAddr = (q.UsedAddr & 0xffffffff) | uint64(v)<<32
	q.mu.Unlock()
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

// PopChain returns the next available descriptor chain, or (nil, nil) if no
// new chain is available. On malformed chains it returns a Chain with a valid
// Head plus an error so the caller can still return the head descriptor to
// the used ring and avoid wedging the guest.
func (q *Queue) PopChain() (*Chain, error) {
	// Snapshot the transport configuration into locals for the whole call so
	// an MMIO write that changes Size/addresses can never make arithmetic
	// later in this function divide by zero or follow a torn ring. The lock
	// is the minimal wave-1 guard; full state-machine locking is wave 3.
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.Ready {
		return nil, nil
	}
	size := q.Size
	descAddr := q.DescAddr
	availAddr := q.AvailAddr
	mem := q.mem
	if size == 0 || mem == nil || availAddr == 0 || descAddr == 0 || q.broken {
		return nil, nil
	}
	var hdr [4]byte
	if err := mem.Read(availAddr, hdr[:]); err != nil {
		return nil, fmt.Errorf("read avail header: %w", err)
	}
	availIdx := binary.LittleEndian.Uint16(hdr[2:4])
	lastAvail := q.lastAvail
	if availIdx == lastAvail {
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
		return nil, nil
	}
	slot := lastAvail % size
	var ent [2]byte
	if err := mem.Read(availAddr+4+uint64(slot)*2, ent[:]); err != nil {
		return nil, fmt.Errorf("read avail ring: %w", err)
	}
	head := binary.LittleEndian.Uint16(ent[:])
	q.lastAvail = lastAvail + 1
	chain := &Chain{Head: head}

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
// used.idx. Callers hold the owning device's lock and raise the interrupt
// after publishing.
func (q *Queue) PushUsed(head uint16, length uint32) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	size := q.Size
	usedAddr := q.UsedAddr
	mem := q.mem
	if !q.Ready || size == 0 || mem == nil || usedAddr == 0 {
		return fmt.Errorf("queue not ready")
	}
	usedIdx := q.usedIdx
	slot := usedIdx % size
	var elem [8]byte
	binary.LittleEndian.PutUint32(elem[0:4], uint32(head))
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

// ReadAll concatenates and returns the data of every descriptor in the chain.
func (c *Chain) ReadAll(mem Memory) ([]byte, error) {
	return c.ReadAllCapped(mem, 64<<20)
}

// ReadAllCapped is ReadAll with an explicit byte cap checked before any
// allocation. It allocates the destination exactly once.
func (c *Chain) ReadAllCapped(mem Memory, max uint64) ([]byte, error) {
	total := c.totalLen(false, false)
	if total > max {
		return nil, fmt.Errorf("descriptor chain too large: %d bytes (cap %d)", total, max)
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

// ReadOutCapped is ReadOut with an explicit byte cap checked before any
// allocation. It allocates the destination exactly once.
func (c *Chain) ReadOutCapped(mem Memory, max uint64) ([]byte, error) {
	total := c.totalLen(false, true)
	if total > max {
		return nil, fmt.Errorf("readable chain too large: %d bytes (cap %d)", total, max)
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
func (c *Chain) ReadOutPrefix(mem Memory, want int) ([]byte, error) {
	if want <= 0 {
		return nil, nil
	}
	buf := make([]byte, want)
	filled := 0
	for _, d := range c.Descs {
		if d.IsWritable() || d.Len == 0 || filled == len(buf) {
			continue
		}
		take := uint64(d.Len)
		if rem := uint64(len(buf) - filled); take > rem {
			take = rem
		}
		if err := mem.Read(d.Addr, buf[filled:filled+int(take)]); err != nil {
			return nil, err
		}
		filled += int(take)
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
func (c *Chain) WriteWritableAt(mem Memory, offset uint64, data []byte) error {
	capacity := c.WritableLen()
	if offset+uint64(len(data)) < offset || offset+uint64(len(data)) > capacity {
		return fmt.Errorf("write [%d, %d) exceeds writable capacity %d", offset, offset+uint64(len(data)), capacity)
	}
	var region uint64
	written := 0
	for _, d := range c.Descs {
		if !d.IsWritable() || d.Len == 0 {
			continue
		}
		start := region
		end := region + uint64(d.Len)
		region = end
		if end <= offset || written == len(data) {
			continue
		}
		// Intersect [start,end) with [offset, offset+len(data)).
		lo := start
		if lo < offset {
			lo = offset
		}
		hi := end
		limit := offset + uint64(len(data))
		if hi > limit {
			hi = limit
		}
		if hi <= lo {
			continue
		}
		srcOff := lo - offset
		if err := mem.Write(d.Addr+(lo-start), data[srcOff:srcOff+(hi-lo)]); err != nil {
			return err
		}
		written += int(hi - lo)
	}
	return nil
}
