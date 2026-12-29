package virtio

import (
	"encoding/binary"
	"os"
	"testing"
)

// blkTestEnv lays out a tiny virtqueue in memory, plus request/data/status
// buffers for one block request at a time.
type blkTestEnv struct {
	mem       []byte
	dev       *BlockDevice
	file      *os.File
	irqRaised int
}

const (
	blkReqBufAddr = 0x10000
	blkDataAddr   = 0x11000
	blkStatusAddr = 0x20000
)

func newBlkTestEnv(t *testing.T, content []byte, readOnly bool) *blkTestEnv {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "blk-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	e := &blkTestEnv{mem: make([]byte, 0x30000), file: f}
	dev := NewBlockDevice(f, uint64(len(content)), readOnly, SliceMemory(e.mem))
	dev.queue = &Queue{
		MaxSize:   256,
		Size:      8,
		Ready:     true,
		DescAddr:  testDescAddr,
		AvailAddr: testAvailAddr,
		UsedAddr:  testUsedAddr,
		mem:       SliceMemory(e.mem),
	}
	dev.SetIRQ(func() { e.irqRaised++ })
	e.dev = dev
	return e
}

// submit builds a 3-descriptor block request chain, makes it available, and
// notifies the device.
func (e *blkTestEnv) submit(reqType uint32, sector uint64, writeData []byte, readCap int) (usedLen uint32) {
	mem := e.mem
	// Reset queue ring indices for a simple single-request test.
	clear(mem[testDescAddr : testDescAddr+0x100])
	clear(mem[testAvailAddr : testAvailAddr+0x100])
	clear(mem[testUsedAddr : testUsedAddr+0x100])
	e.dev.queue.InitIndices()
	// Request header.
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:4], reqType)
	binary.LittleEndian.PutUint64(hdr[8:16], sector)
	copy(mem[blkReqBufAddr:], hdr)
	// Data descriptor is writable for READ, readable for WRITE, and absent
	// for FLUSH (we still include a zero-length descriptor chain shape).
	nDescs := uint16(2)
	writeDesc(mem, 0, blkReqBufAddr, 16, DescFlagNext, 1)
	if reqType == blkReqOut {
		copy(mem[blkDataAddr:], writeData)
		writeDesc(mem, 1, blkDataAddr, uint32(len(writeData)), DescFlagNext, 2)
		writeDesc(mem, 2, blkStatusAddr, 1, DescFlagWrite, 0)
		nDescs = 3
	} else if reqType == blkReqIn {
		writeDesc(mem, 1, blkDataAddr, uint32(readCap), DescFlagWrite|DescFlagNext, 2)
		writeDesc(mem, 2, blkStatusAddr, 1, DescFlagWrite, 0)
		nDescs = 3
	} else if reqType == blkReqGetID {
		writeDesc(mem, 1, blkDataAddr, 20, DescFlagWrite|DescFlagNext, 2)
		writeDesc(mem, 2, blkStatusAddr, 1, DescFlagWrite, 0)
		nDescs = 3
	} else {
		writeDesc(mem, 1, blkStatusAddr, 1, DescFlagWrite, 0)
	}
	_ = nDescs
	setAvail(mem, 1, 0)
	e.dev.Notify(0)
	if got := usedIdx(mem); got != 1 {
		// For early-exit cases (e.g. malformed) notify may not complete.
		return 0
	}
	_, l := usedElem(mem, 0)
	return l
}

func (e *blkTestEnv) status() byte { return e.mem[blkStatusAddr] }

func TestBlockReadWriteAndSectorMath(t *testing.T) {
	initial := make([]byte, 4096)
	for i := range initial {
		initial[i] = byte(i)
	}
	e := newBlkTestEnv(t, initial, false)
	defer e.dev.Close()

	// READ 2 sectors starting at sector 1 (offset 512).
	used := e.submit(blkReqIn, 1, nil, 1024)
	if used != 1025 || e.status() != blkStatusOK {
		t.Fatalf("read used=%d status=%d", used, e.status())
	}
	got := e.mem[blkDataAddr : blkDataAddr+1024]
	for i := 0; i < 1024; i++ {
		if got[i] != byte(512+i) {
			t.Fatalf("read byte %d = %d want %d", i, got[i], byte(512+i))
		}
	}
	if e.irqRaised == 0 {
		t.Fatalf("expected interrupt after request completion")
	}

	// WRITE 1 sector of 0xAA at sector 3 (offset 1536).
	wdata := make([]byte, 512)
	for i := range wdata {
		wdata[i] = 0xAA
	}
	used = e.submit(blkReqOut, 3, wdata, 0)
	if used != 1 || e.status() != blkStatusOK {
		t.Fatalf("write used=%d status=%d", used, e.status())
	}
	// Read it back.
	used = e.submit(blkReqIn, 3, nil, 512)
	if used != 513 || e.status() != blkStatusOK {
		t.Fatalf("readback used=%d status=%d", used, e.status())
	}
	for i := 0; i < 512; i++ {
		if e.mem[blkDataAddr+i] != 0xAA {
			t.Fatalf("readback byte %d = %#x", i, e.mem[blkDataAddr+i])
		}
	}

	// Out-of-range read returns IOERR.
	used = e.submit(blkReqIn, 100, nil, 512)
	if used != 1 || e.status() != blkStatusIOErr {
		t.Fatalf("oob read used=%d status=%d", used, e.status())
	}
}

func TestBlockReadOnlyAndFlush(t *testing.T) {
	e := newBlkTestEnv(t, make([]byte, 1024), true)
	defer e.dev.Close()
	if e.dev.Features()&blkFeatureRO == 0 {
		t.Fatalf("read-only device did not advertise VIRTIO_BLK_F_RO")
	}
	used := e.submit(blkReqOut, 0, make([]byte, 512), 0)
	if used != 1 || e.status() != blkStatusIOErr {
		t.Fatalf("readonly write used=%d status=%d", used, e.status())
	}
	used = e.submit(blkReqFlush, 0, nil, 0)
	if used != 1 || e.status() != blkStatusOK {
		t.Fatalf("flush used=%d status=%d", used, e.status())
	}
	used = e.submit(blkReqGetID, 0, nil, 0)
	if used != 21 || e.status() != blkStatusOK {
		t.Fatalf("get id used=%d status=%d", used, e.status())
	}
}

func TestBlockConfigAndQueueSetup(t *testing.T) {
	e := newBlkTestEnv(t, make([]byte, 4096), false)
	defer e.dev.Close()
	// Capacity config space is sectors = size/512 = 8.
	var cfg [8]byte
	e.dev.ReadConfig(0, cfg[:])
	if got := binary.LittleEndian.Uint64(cfg[:]); got != 8 {
		t.Fatalf("capacity = %d, want 8", got)
	}
	// Queue count and max.
	if len(e.dev.Queues()) != 1 || e.dev.Queues()[0].MaxSize != 256 {
		t.Fatalf("unexpected queue layout")
	}
	// Unknown request type -> UNSUPP.
	used := e.submit(blkReqDiscard, 0, nil, 0)
	if used != 1 || e.status() != blkStatusUnsupp {
		t.Fatalf("unsupported used=%d status=%d", used, e.status())
	}
}

func TestBlockMultiDescriptorRead(t *testing.T) {
	initial := []byte("0123456789abcdef")
	e := newBlkTestEnv(t, initial, false)
	defer e.dev.Close()
	// Build a READ request whose writable data region is split across two
	// writable descriptors (8 + 8 bytes) followed by a status byte.
	mem := e.mem
	clear(mem[testDescAddr : testDescAddr+0x100])
	clear(mem[testAvailAddr : testAvailAddr+0x100])
	clear(mem[testUsedAddr : testUsedAddr+0x100])
	e.dev.queue.InitIndices()
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:4], blkReqIn)
	copy(mem[blkReqBufAddr:], hdr)
	writeDesc(mem, 0, blkReqBufAddr, 16, DescFlagNext, 1)
	writeDesc(mem, 1, blkDataAddr, 8, DescFlagWrite|DescFlagNext, 2)
	writeDesc(mem, 2, blkDataAddr+8, 8, DescFlagWrite|DescFlagNext, 3)
	writeDesc(mem, 3, blkStatusAddr, 1, DescFlagWrite, 0)
	setAvail(mem, 1, 0)
	e.dev.Notify(0)
	if usedIdx(mem) != 1 {
		t.Fatalf("request not completed")
	}
	if string(mem[blkDataAddr:blkDataAddr+16]) != string(initial) {
		t.Fatalf("split read data = %q", mem[blkDataAddr:blkDataAddr+16])
	}
	if mem[blkStatusAddr] != blkStatusOK {
		t.Fatalf("status = %d", mem[blkStatusAddr])
	}
}
