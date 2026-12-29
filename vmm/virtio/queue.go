package virtio

import (
	"encoding/binary"
	"fmt"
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
}

// NewQueue returns a queue with the given maximum size.
func NewQueue(maxSize uint16, mem Memory) *Queue {
	return &Queue{MaxSize: maxSize, mem: mem}
}

// Reset returns the queue to its power-on state (used when the driver resets
// the device). MaxSize and the memory reference are preserved.
func (q *Queue) Reset() {
	q.Size = 0
	q.Ready = false
	q.DescAddr = 0
	q.AvailAddr = 0
	q.UsedAddr = 0
	q.lastAvail = 0
	q.usedIdx = 0
}

// InitIndices resets the device-side ring indices when the guest marks the
// queue ready.
func (q *Queue) InitIndices() {
	q.lastAvail = 0
	q.usedIdx = 0
	if q.UsedAddr != 0 {
		var idx [2]byte
		_ = q.mem.Write(q.UsedAddr+2, idx[:])
	}
}

// PopChain returns the next available descriptor chain, or (nil, nil) if no
// new chain is available. On malformed chains it returns a Chain with a valid
// Head plus an error so the caller can still return the head descriptor to
// the used ring and avoid wedging the guest.
func (q *Queue) PopChain() (*Chain, error) {
	if !q.Ready || q.Size == 0 || q.mem == nil || q.AvailAddr == 0 || q.DescAddr == 0 {
		return nil, nil
	}
	var hdr [4]byte
	if err := q.mem.Read(q.AvailAddr, hdr[:]); err != nil {
		return nil, fmt.Errorf("read avail header: %w", err)
	}
	availIdx := binary.LittleEndian.Uint16(hdr[2:4])
	if availIdx == q.lastAvail {
		return nil, nil
	}
	slot := q.lastAvail % q.Size
	var ent [2]byte
	if err := q.mem.Read(q.AvailAddr+4+uint64(slot)*2, ent[:]); err != nil {
		return nil, fmt.Errorf("read avail ring: %w", err)
	}
	head := binary.LittleEndian.Uint16(ent[:])
	q.lastAvail++
	chain := &Chain{Head: head}

	idx := head
	for i := uint16(0); ; i++ {
		if idx >= q.Size {
			return chain, fmt.Errorf("descriptor index %d out of range (size %d)", idx, q.Size)
		}
		var d [16]byte
		if err := q.mem.Read(q.DescAddr+uint64(idx)*16, d[:]); err != nil {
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
		if i+1 >= q.Size {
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
	if !q.Ready || q.Size == 0 || q.mem == nil || q.UsedAddr == 0 {
		return fmt.Errorf("queue not ready")
	}
	slot := q.usedIdx % q.Size
	var elem [8]byte
	binary.LittleEndian.PutUint32(elem[0:4], uint32(head))
	binary.LittleEndian.PutUint32(elem[4:8], length)
	if err := q.mem.Write(q.UsedAddr+4+uint64(slot)*8, elem[:]); err != nil {
		return fmt.Errorf("write used ring: %w", err)
	}
	q.usedIdx++
	var idx [2]byte
	binary.LittleEndian.PutUint16(idx[:], q.usedIdx)
	if err := q.mem.Write(q.UsedAddr+2, idx[:]); err != nil {
		return fmt.Errorf("write used idx: %w", err)
	}
	return nil
}

// IsWritable reports whether a descriptor is device-writable.
func (d Descriptor) IsWritable() bool { return d.Flags&DescFlagWrite != 0 }

// ReadAll concatenates and returns the data of every descriptor in the chain.
func (c *Chain) ReadAll(mem Memory) ([]byte, error) {
	total := uint64(0)
	for _, d := range c.Descs {
		total += uint64(d.Len)
	}
	if total > 64<<20 {
		return nil, fmt.Errorf("descriptor chain too large: %d bytes", total)
	}
	buf := make([]byte, 0, total)
	for _, d := range c.Descs {
		start := len(buf)
		buf = append(buf, make([]byte, d.Len)...)
		if d.Len > 0 {
			if err := mem.Read(d.Addr, buf[start:]); err != nil {
				return nil, err
			}
		}
	}
	return buf, nil
}

// ReadOut concatenates only the device-readable (non-WRITE) descriptors.
func (c *Chain) ReadOut(mem Memory) ([]byte, error) {
	total := uint64(0)
	for _, d := range c.Descs {
		if !d.IsWritable() {
			total += uint64(d.Len)
		}
	}
	if total > 64<<20 {
		return nil, fmt.Errorf("readable chain too large: %d bytes", total)
	}
	buf := make([]byte, 0, total)
	for _, d := range c.Descs {
		if d.IsWritable() || d.Len == 0 {
			continue
		}
		start := len(buf)
		buf = append(buf, make([]byte, d.Len)...)
		if err := mem.Read(d.Addr, buf[start:]); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

// WritableLen returns the total capacity of device-writable descriptors.
func (c *Chain) WritableLen() uint64 {
	var total uint64
	for _, d := range c.Descs {
		if d.IsWritable() {
			total += uint64(d.Len)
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
