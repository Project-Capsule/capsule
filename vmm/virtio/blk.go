package virtio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync"
)

// Virtio block feature bits (virtio spec 5.2).
const (
	blkFeatureRO    uint64 = 1 << 5
	blkFeatureFlush uint64 = 1 << 9
)

// Block request types (virtio_blk.h).
const (
	blkReqIn      uint32 = 0
	blkReqOut     uint32 = 1
	blkReqFlush   uint32 = 4
	blkReqGetID   uint32 = 8
	blkReqDiscard uint32 = 11
)

// Block status bytes.
const (
	blkStatusOK     byte = 0
	blkStatusIOErr  byte = 1
	blkStatusUnsupp byte = 2
)

const blkSectorSize uint64 = 512

// BlockDevice is a virtio-blk device backed by a raw file or block device.
// It uses a single request virtqueue and performs I/O synchronously in the
// notification path (the guest may have multiple requests in flight, which
// are processed one after another).
type BlockDevice struct {
	mu       sync.Mutex
	file     *os.File
	size     uint64 // bytes
	readOnly bool
	mem      Memory
	queue    *Queue
	irq      func()
	closed   bool
}

// NewBlockDevice creates a virtio-blk device over file. size is the backing
// device's size in bytes (required because block-device Stat sizes are 0 on
// Linux; callers query BLKGETSIZE64). The device takes ownership of file and
// closes it on Close.
func NewBlockDevice(file *os.File, size uint64, readOnly bool, mem Memory) *BlockDevice {
	return &BlockDevice{
		file:     file,
		size:     size,
		readOnly: readOnly,
		mem:      mem,
		queue:    NewQueue(256, mem),
	}
}

func (b *BlockDevice) DeviceID() uint32 { return DeviceIDBlk }

func (b *BlockDevice) Features() uint64 {
	f := FeatureVersion1 | blkFeatureFlush
	if b.readOnly {
		f |= blkFeatureRO
	}
	return f
}

func (b *BlockDevice) ReadConfig(offset uint64, p []byte) {
	var conf [8]byte
	binary.LittleEndian.PutUint64(conf[:], b.size/blkSectorSize)
	for i := range p {
		o := offset + uint64(i)
		if o < uint64(len(conf)) {
			p[i] = conf[o]
		} else {
			p[i] = 0
		}
	}
}

func (b *BlockDevice) WriteConfig(uint64, []byte) {}

func (b *BlockDevice) Queues() []*Queue { return []*Queue{b.queue} }

func (b *BlockDevice) SetIRQ(raise func()) { b.irq = raise }

func (b *BlockDevice) Activate() {}

func (b *BlockDevice) Reset() {
	// No persistent request state; the queue is reset by the transport.
}

// Close closes the backing file. Safe to call more than once.
func (b *BlockDevice) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	if b.file != nil {
		return b.file.Close()
	}
	return nil
}

func (b *BlockDevice) Notify(q int) {
	if q != 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	usedAny := false
	for {
		chain, err := b.queue.PopChain()
		if chain == nil {
			break
		}
		usedLen := b.handleChain(chain, err)
		if perr := b.queue.PushUsed(chain.Head, usedLen); perr != nil {
			break
		}
		usedAny = true
	}
	if usedAny && b.irq != nil {
		b.irq()
	}
}

// handleChain processes one virtio-blk request chain and returns the used
// length to report.
func (b *BlockDevice) handleChain(chain *Chain, chainErr error) uint32 {
	inCap := chain.WritableLen()
	if inCap == 0 {
		return 0
	}
	writeStatus := func(status byte) uint32 {
		if err := chain.WriteWritableAt(b.mem, inCap-1, []byte{status}); err != nil {
			return 0
		}
		return 1
	}
	if chainErr != nil {
		return writeStatus(blkStatusIOErr)
	}
	out, err := chain.ReadOut(b.mem)
	if err != nil || len(out) < 16 {
		return writeStatus(blkStatusIOErr)
	}
	reqType := binary.LittleEndian.Uint32(out[0:4])
	sector := binary.LittleEndian.Uint64(out[8:16])
	// Guard sector*512 overflow and backing device bounds.
	if sector > math.MaxUint64/blkSectorSize {
		return writeStatus(blkStatusIOErr)
	}
	offset := sector * blkSectorSize

	switch reqType {
	case blkReqIn:
		readLen := inCap - 1
		if offset > b.size || readLen > b.size-offset {
			return writeStatus(blkStatusIOErr)
		}
		buf := make([]byte, readLen)
		n, rerr := b.file.ReadAt(buf, int64(offset))
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return writeStatus(blkStatusIOErr)
		}
		if uint64(n) != readLen {
			return writeStatus(blkStatusIOErr)
		}
		if err := chain.WriteWritableAt(b.mem, 0, buf); err != nil {
			return 0
		}
		status := blkStatusOK
		if err := chain.WriteWritableAt(b.mem, inCap-1, []byte{status}); err != nil {
			return 0
		}
		return uint32(readLen + 1)

	case blkReqOut:
		if b.readOnly {
			return writeStatus(blkStatusIOErr)
		}
		data := out[16:]
		if offset > b.size || uint64(len(data)) > b.size-offset {
			return writeStatus(blkStatusIOErr)
		}
		if _, err := b.file.WriteAt(data, int64(offset)); err != nil {
			return writeStatus(blkStatusIOErr)
		}
		return writeStatus(blkStatusOK)

	case blkReqFlush:
		if err := b.file.Sync(); err != nil {
			return writeStatus(blkStatusIOErr)
		}
		return writeStatus(blkStatusOK)

	case blkReqGetID:
		id := make([]byte, 20)
		copy(id, "capsule-vmm-blk")
		avail := int(inCap - 1)
		if avail > len(id) {
			avail = len(id)
		}
		if err := chain.WriteWritableAt(b.mem, 0, id[:avail]); err != nil {
			return 0
		}
		status := blkStatusOK
		if err := chain.WriteWritableAt(b.mem, inCap-1, []byte{status}); err != nil {
			return 0
		}
		return uint32(avail + 1)

	case blkReqDiscard:
		return writeStatus(blkStatusUnsupp)

	default:
		return writeStatus(blkStatusUnsupp)
	}
}

// sanity check that BlockDevice satisfies Device (compile-time assertion).
var _ Device = (*BlockDevice)(nil)

// String helps debug logs.
func (b *BlockDevice) String() string {
	return fmt.Sprintf("virtio-blk(size=%d ro=%v)", b.size, b.readOnly)
}
