package virtio

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"sync"
)

// Virtio block feature bits (virtio spec 5.2).
const (
	blkFeatureSizeMax uint64 = 1 << 1
	blkFeatureRO      uint64 = 1 << 5
	blkFeatureFlush   uint64 = 1 << 9
)

// blkMaxRequestBytes caps the data payload of a single virtio-blk request.
// Without it, a guest can post writable descriptors claiming the whole disk
// image (or up to ~1 TiB via 256 overlapping descriptors) and make the host
// allocate/read that much RAM in one notification. 4 MiB is far beyond any
// normal filesystem read/write and is advertised via VIRTIO_BLK_F_SIZE_MAX.
// Large reads are streamed in fixed chunks instead of one disk-sized buffer.
const (
	blkMaxRequestBytes uint64 = 4 << 20
	blkReadChunkBytes  int    = 64 << 10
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
	f := FeatureVersion1 | blkFeatureFlush | blkFeatureSizeMax
	if b.readOnly {
		f |= blkFeatureRO
	}
	return f
}

func (b *BlockDevice) ReadConfig(offset uint64, p []byte) {
	// struct virtio_blk_config: le64 capacity; le32 size_max (present when
	// VIRTIO_BLK_F_SIZE_MAX is offered).
	var conf [12]byte
	binary.LittleEndian.PutUint64(conf[0:8], b.size/blkSectorSize)
	binary.LittleEndian.PutUint32(conf[8:12], uint32(blkMaxRequestBytes))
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

// Notify processes a block request chain. The IRQ is raised after releasing
// the device mutex (see the lock-ordering comment in queue.go): the callback
// enters the transport lock and can block on a KVM ioctl, and must never be
// invoked while the device mutex serializes other work.
func (b *BlockDevice) Notify(q int) {
	if q != 0 {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	usedAny := false
	limit := int(b.queue.SizeSnapshot())
	for processed := 0; processed < limit; processed++ {
		chain, err := b.queue.PopChain()
		if chain == nil {
			break
		}
		usedLen := b.handleChain(chain, err)
		if perr := b.queue.PushUsed(chain, usedLen); perr != nil {
			break
		}
		usedAny = true
	}
	b.mu.Unlock()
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
	// Reject absent/over-cap requests before doing any allocation or I/O.
	// inCap includes the trailing status byte, so data capacity is inCap-1.
	if inCap-1 > blkMaxRequestBytes {
		return writeStatus(blkStatusIOErr)
	}
	out, err := chain.ReadOutCapped(b.mem, 16+blkMaxRequestBytes)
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
		if readLen > blkMaxRequestBytes || offset > b.size || readLen > b.size-offset {
			return writeStatus(blkStatusIOErr)
		}
		// Prove the whole destination range is real guest memory before
		// reading a byte from the disk, so an invalid descriptor cannot
		// trigger disk I/O that fails halfway through the DMA.
		if verr := chain.validateRanges(b.mem, true, false); verr != nil {
			return writeStatus(blkStatusIOErr)
		}
		// Stream the read in bounded chunks descriptor-by-descriptor rather
		// than allocating a buffer the size of the request/disk. At most one
		// 64 KiB chunk exists at a time.
		chunkBuf := make([]byte, blkReadChunkBytes)
		written := uint64(0)
		pos := offset
		for written < readLen {
			n := readLen - written
			if n > uint64(len(chunkBuf)) {
				n = uint64(len(chunkBuf))
			}
			rn, rerr := b.file.ReadAt(chunkBuf[:n], int64(pos))
			if uint64(rn) != n || (rerr != nil && uint64(rn) < n) {
				return writeStatus(blkStatusIOErr)
			}
			if werr := chain.WriteWritableAt(b.mem, written, chunkBuf[:n]); werr != nil {
				return 0
			}
			written += n
			pos += n
		}
		status := blkStatusOK
		if err := chain.WriteWritableAt(b.mem, inCap-1, []byte{status}); err != nil {
			return 0
		}
		// readLen is capped well below uint32 max, so this cannot truncate.
		return uint32(readLen + 1)

	case blkReqOut:
		if b.readOnly {
			return writeStatus(blkStatusIOErr)
		}
		data := out[16:]
		if uint64(len(data)) > blkMaxRequestBytes {
			return writeStatus(blkStatusIOErr)
		}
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
