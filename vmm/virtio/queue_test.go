package virtio

import (
	"encoding/binary"
	"testing"
)

const (
	testDescAddr  = 0x1000
	testAvailAddr = 0x4000
	testUsedAddr  = 0x6000
	testDataAddr  = 0x8000
)

func newTestQueue(mem []byte, size uint16) *Queue {
	q := &Queue{
		MaxSize: size,
		mem:     SliceMemory(mem),
	}
	q.configureForTest(size, testDescAddr, testAvailAddr, testUsedAddr)
	return q
}

// configureQueue is the test equivalent of a driver programming a queue
// before marking it ready: it takes the queue lock (the fields are
// lock-protected) and installs size/addresses/indices in one step.
func configureQueue(q *Queue, size uint16, desc, avail, used uint64) {
	q.MaxSize = size
	q.configureForTest(size, desc, avail, used)
}

func writeDesc(mem []byte, idx uint16, addr uint64, length uint32, flags, next uint16) {
	off := testDescAddr + int(idx)*16
	binary.LittleEndian.PutUint64(mem[off:], addr)
	binary.LittleEndian.PutUint32(mem[off+8:], length)
	binary.LittleEndian.PutUint16(mem[off+12:], flags)
	binary.LittleEndian.PutUint16(mem[off+14:], next)
}

func setAvail(mem []byte, idx uint16, ring ...uint16) {
	binary.LittleEndian.PutUint16(mem[testAvailAddr+2:], idx)
	for i, e := range ring {
		binary.LittleEndian.PutUint16(mem[testAvailAddr+4+i*2:], e)
	}
}

func usedIdx(mem []byte) uint16 {
	return binary.LittleEndian.Uint16(mem[testUsedAddr+2:])
}

func usedElem(mem []byte, i int) (uint32, uint32) {
	off := testUsedAddr + 4 + i*8
	return binary.LittleEndian.Uint32(mem[off:]), binary.LittleEndian.Uint32(mem[off+4:])
}

func TestQueuePopChainAndUsedRing(t *testing.T) {
	mem := make([]byte, 0x10000)
	q := newTestQueue(mem, 8)
	copy(mem[testDataAddr:], []byte("hello world"))
	writeDesc(mem, 0, testDataAddr, 5, DescFlagNext, 1)
	writeDesc(mem, 1, testDataAddr+5, 6, 0, 0)
	setAvail(mem, 1, 0)

	chain, err := q.PopChain()
	if err != nil {
		t.Fatalf("PopChain: %v", err)
	}
	if chain == nil || chain.Head != 0 || len(chain.Descs) != 2 {
		t.Fatalf("unexpected chain: %+v", chain)
	}
	data, err := chain.ReadAll(SliceMemory(mem))
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(data) != "hello world" {
		t.Fatalf("ReadAll = %q", data)
	}
	out, err := chain.ReadOut(SliceMemory(mem))
	if err != nil || string(out) != "hello world" {
		t.Fatalf("ReadOut = %q, %v", out, err)
	}
	// Queue is drained now.
	if c, err := q.PopChain(); c != nil || err != nil {
		t.Fatalf("expected empty queue, got %+v, %v", c, err)
	}
	if err := q.PushUsed(chain, uint32(len(data))); err != nil {
		t.Fatalf("PushUsed: %v", err)
	}
	if idx := usedIdx(mem); idx != 1 {
		t.Fatalf("used idx = %d, want 1", idx)
	}
	id, length := usedElem(mem, 0)
	if id != 0 || length != uint32(len(data)) {
		t.Fatalf("used elem = (%d,%d)", id, length)
	}
}

func TestQueueIndicesWrap(t *testing.T) {
	mem := make([]byte, 0x10000)
	q := newTestQueue(mem, 4)
	// Two batches of 4 chains each exercise ring index wrapping.
	total := 0
	for batch := 0; batch < 3; batch++ {
		for i := 0; i < 4; i++ {
			idx := uint16(i)
			writeDesc(mem, idx, testDataAddr+uint64(total), 1, 0, 0)
			total++
		}
		setAvail(mem, uint16((batch+1)*4), uint16(batch*4%4), uint16((batch*4+1)%4), uint16((batch*4+2)%4), uint16((batch*4+3)%4))
		for i := 0; i < 4; i++ {
			chain, err := q.PopChain()
			if err != nil || chain == nil {
				t.Fatalf("batch %d chain %d: %+v %v", batch, i, chain, err)
			}
			if err := q.PushUsed(chain, 0); err != nil {
				t.Fatalf("PushUsed: %v", err)
			}
		}
	}
	if idx := usedIdx(mem); idx != 12 {
		t.Fatalf("used idx = %d, want 12", idx)
	}
	// Entry 8 should have wrapped into slot 0 with head id 0.
	id, _ := usedElem(mem, 0)
	if id != 0 {
		t.Fatalf("wrapped used elem id = %d, want 0", id)
	}
}

func TestChainWritableHelpers(t *testing.T) {
	mem := make([]byte, 0x10000)
	q := newTestQueue(mem, 8)
	// head: writable 3 bytes, next writable 4 bytes -> capacity 7.
	writeDesc(mem, 0, testDataAddr, 3, DescFlagWrite|DescFlagNext, 1)
	writeDesc(mem, 1, testDataAddr+3, 4, DescFlagWrite, 0)
	setAvail(mem, 1, 0)
	chain, err := q.PopChain()
	if err != nil || chain == nil {
		t.Fatalf("PopChain: %v", err)
	}
	if got := chain.WritableLen(); got != 7 {
		t.Fatalf("WritableLen = %d, want 7", got)
	}
	if err := chain.WriteWritable(SliceMemory(mem), []byte("abcdefg")); err != nil {
		t.Fatalf("WriteWritable: %v", err)
	}
	if string(mem[testDataAddr:testDataAddr+7]) != "abcdefg" {
		t.Fatalf("writable bytes = %q", mem[testDataAddr:testDataAddr+7])
	}
	if err := chain.WriteWritableAt(SliceMemory(mem), 5, []byte("XY")); err != nil {
		t.Fatalf("WriteWritableAt: %v", err)
	}
	if string(mem[testDataAddr:testDataAddr+7]) != "abcdeXY" {
		t.Fatalf("after WriteWritableAt = %q", mem[testDataAddr:testDataAddr+7])
	}
	if err := chain.WriteWritable(SliceMemory(mem), make([]byte, 8)); err == nil {
		t.Fatalf("expected overflow error")
	}
}

func TestQueueMalformedChain(t *testing.T) {
	mem := make([]byte, 0x10000)
	q := newTestQueue(mem, 4)
	writeDesc(mem, 0, testDataAddr, 1, DescFlagNext, 9) // next out of range
	setAvail(mem, 1, 0)
	chain, err := q.PopChain()
	if err == nil {
		t.Fatalf("expected malformed chain error")
	}
	if chain == nil || chain.Head != 0 {
		t.Fatalf("expected chain with head for used-ring recovery, got %+v", chain)
	}
}

func TestSliceMemoryBounds(t *testing.T) {
	m := SliceMemory(make([]byte, 16))
	if err := m.Write(12, []byte("12345")); err == nil {
		t.Fatalf("expected out-of-bounds write error")
	}
	if err := m.Read(0xfffffffffffffff0, make([]byte, 32)); err == nil {
		t.Fatalf("expected overflow read error")
	}
	if err := m.Write(8, []byte("12345678")); err != nil {
		t.Fatalf("in-bounds write: %v", err)
	}
	var got [8]byte
	if err := m.Read(8, got[:]); err != nil || string(got[:]) != "12345678" {
		t.Fatalf("read back %q %v", got, err)
	}
}
