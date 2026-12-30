package virtio

import (
	"bytes"
	"encoding/binary"
	"os"
	"runtime"
	"testing"
)

func TestBlockOverCapRequestRejectedWithoutAllocation(t *testing.T) {
	dir := t.TempDir()
	f, err := os.CreateTemp(dir, "blk-huge-*")
	if err != nil {
		t.Fatal(err)
	}
	const diskSize = 512 << 20 // sparse backing file, never actually read
	if err := f.Truncate(diskSize); err != nil {
		t.Fatal(err)
	}
	mem := make([]byte, 0x30000)
	dev := NewBlockDevice(f, diskSize, false, SliceMemory(mem))
	dev.queue = &Queue{
		MaxSize:   256,
		Size:      8,
		Ready:     true,
		DescAddr:  testDescAddr,
		AvailAddr: testAvailAddr,
		UsedAddr:  testUsedAddr,
		mem:       SliceMemory(mem),
	}
	defer dev.Close()

	// Header (readable), a writable "data" descriptor claiming 512 MiB (whose
	// address is intentionally not backed by the tiny test memory), and a
	// one-byte writable status descriptor. The status write at capacity-1
	// lands in the status descriptor even though the data region is absurd.
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:4], blkReqIn)
	copy(mem[blkReqBufAddr:], hdr)
	writeDesc(mem, 0, blkReqBufAddr, 16, DescFlagNext, 1)
	writeDesc(mem, 1, blkDataAddr, uint32(diskSize), DescFlagWrite|DescFlagNext, 2)
	writeDesc(mem, 2, blkStatusAddr, 1, DescFlagWrite, 0)
	setAvail(mem, 1, 0)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	dev.Notify(0)
	runtime.ReadMemStats(&after)
	if usedIdx(mem) != 1 {
		t.Fatalf("request not completed: usedIdx=%d", usedIdx(mem))
	}
	if _, usedLen := usedElem(mem, 0); usedLen != 1 {
		t.Fatalf("used len = %d, want 1", usedLen)
	}
	if mem[blkStatusAddr] != blkStatusIOErr {
		t.Fatalf("status = %d, want IOERR", mem[blkStatusAddr])
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 16<<20 {
		t.Fatalf("over-cap request allocated %d bytes; expected bounded allocation", delta)
	}
}

func TestBlockSector0ReadStreamsCappedLength(t *testing.T) {
	const contentLen = 200 * 1024 // > 64 KiB chunk size, exercises streaming
	content := make([]byte, contentLen)
	for i := range content {
		content[i] = byte(i * 31)
	}
	f, err := os.CreateTemp(t.TempDir(), "blk-stream-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(content); err != nil {
		t.Fatal(err)
	}
	mem := make([]byte, 0x100000)
	dev := NewBlockDevice(f, uint64(contentLen), false, SliceMemory(mem))
	dev.queue = &Queue{
		MaxSize:   256,
		Size:      8,
		Ready:     true,
		DescAddr:  0x1000,
		AvailAddr: 0x2000,
		UsedAddr:  0x3000,
		mem:       SliceMemory(mem),
	}
	defer dev.Close()

	var cfg [12]byte
	dev.ReadConfig(0, cfg[:])
	if got := binary.LittleEndian.Uint64(cfg[0:8]); got != uint64(contentLen/512) {
		t.Fatalf("capacity = %d", got)
	}
	if got := binary.LittleEndian.Uint32(cfg[8:12]); uint64(got) != blkMaxRequestBytes {
		t.Fatalf("size_max = %d, want %d", got, blkMaxRequestBytes)
	}
	if dev.Features()&blkFeatureSizeMax == 0 {
		t.Fatalf("VIRTIO_BLK_F_SIZE_MAX not advertised")
	}

	const reqAddr = 0x10000
	const dataAddr = 0x11000
	const statusAddr = 0x50000
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:4], blkReqIn)
	binary.LittleEndian.PutUint64(hdr[8:16], 0) // sector 0
	copy(mem[reqAddr:], hdr)
	writeDescRaw(mem, 0x1000, 0, reqAddr, 16, DescFlagNext, 1)
	writeDescRaw(mem, 0x1000, 1, dataAddr, contentLen, DescFlagWrite|DescFlagNext, 2)
	writeDescRaw(mem, 0x1000, 2, statusAddr, 1, DescFlagWrite, 0)
	binary.LittleEndian.PutUint16(mem[0x2004:], 0)
	binary.LittleEndian.PutUint16(mem[0x2002:], 1)
	dev.Notify(0)
	if got := binary.LittleEndian.Uint16(mem[0x3002:]); got != 1 {
		t.Fatalf("used idx = %d", got)
	}
	usedLen := binary.LittleEndian.Uint32(mem[0x3008:])
	if usedLen != contentLen+1 {
		t.Fatalf("used len = %d, want %d", usedLen, contentLen+1)
	}
	if mem[statusAddr] != blkStatusOK {
		t.Fatalf("status = %d", mem[statusAddr])
	}
	if !bytes.Equal(mem[dataAddr:dataAddr+contentLen], content) {
		t.Fatalf("streamed read data mismatch")
	}
}

func writeDescRaw(mem []byte, table int, idx uint16, addr uint64, length uint32, flags, next uint16) {
	off := table + int(idx)*16
	binary.LittleEndian.PutUint64(mem[off:], addr)
	binary.LittleEndian.PutUint32(mem[off+8:], length)
	binary.LittleEndian.PutUint16(mem[off+12:], flags)
	binary.LittleEndian.PutUint16(mem[off+14:], next)
}
