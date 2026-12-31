package virtio

import (
	"runtime"
	"testing"
)

// TestValidateBeforeAllocation pins finding 15: a descriptor with a huge Len
// and an invalid address must fail BEFORE any buffer is allocated, instead
// of the old allocate-then-fail churn (up to 128 MiB of transient
// allocations per doorbell for a 64 MiB Len descriptor).
func TestValidateBeforeAllocation(t *testing.T) {
	type descSpec struct {
		addr uint64
		len  uint32
	}
	buildChain := func(specs ...descSpec) (*Chain, SliceMemory) {
		m := SliceMemory(make([]byte, 0x10000))
		qq := &Queue{MaxSize: 8, Size: 8, Ready: true, DescAddr: testDescAddr, AvailAddr: testAvailAddr, UsedAddr: testUsedAddr, mem: m}
		qq.initIndicesLocked()
		for i, s := range specs {
			flags, next := uint16(0), uint16(0)
			if i+1 < len(specs) {
				flags, next = DescFlagNext, uint16(i+1)
			}
			writeDesc(m, uint16(i), s.addr, s.len, flags, next)
		}
		setAvail(m, uint16(len(specs)))
		for i := range specs {
			binaryPutU16(m, int(testAvailAddr+4+i*2), uint16(i))
		}
		chain, err := qq.PopChain()
		if err != nil || chain == nil {
			panic("PopChain failed in test setup")
		}
		return chain, m
	}

	chain, m := buildChain(descSpec{addr: 0xDEADBEEF, len: 64 << 20})

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	const attempts = 20
	for i := 0; i < attempts; i++ {
		if _, err := chain.ReadAllCapped(SliceMemory(m), 64<<20); err == nil {
			t.Fatalf("invalid descriptor accepted by ReadAllCapped")
		}
		if _, err := chain.ReadOutCapped(SliceMemory(m), 64<<20); err == nil {
			t.Fatalf("invalid descriptor accepted by ReadOutCapped")
		}
	}
	runtime.ReadMemStats(&after)
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 1<<20 {
		t.Fatalf("ReadAll/ReadOut with invalid descriptor allocated %d bytes for %d attempts — validation is not happening before allocation", delta, attempts*2)
	}

	// ReadOutPrefix validates only the prefix it will touch.
	chain2, m2 := buildChain(
		descSpec{addr: uint64(testDataAddr), len: 16}, // valid prefix
		descSpec{addr: 0xDEADBEEF, len: 64 << 20},     // invalid tail
	)
	if _, err := chain2.ReadOutPrefix(SliceMemory(m2), 8); err != nil {
		t.Fatalf("valid prefix rejected: %v", err)
	}
	if _, err := chain2.ReadOutPrefix(SliceMemory(m2), 1<<20); err == nil {
		t.Fatalf("prefix spanning the invalid tail accepted")
	}
}

// TestValidateBeforeWritableVerify pins the WriteWritableAt half: devices
// learn about an invalid destination before doing the I/O they were about to
// DMA from.
func TestValidateBeforeWritableVerify(t *testing.T) {
	m := SliceMemory(make([]byte, 0x10000))
	q := &Queue{MaxSize: 8, Size: 8, Ready: true, DescAddr: testDescAddr, AvailAddr: testAvailAddr, UsedAddr: testUsedAddr, mem: m}
	q.initIndicesLocked()
	// Two writable descriptors: first valid, second invalid.
	writeDesc(m, 0, uint64(testDataAddr), 4, DescFlagWrite|DescFlagNext, 1)
	writeDesc(m, 1, 0xDEADBEEF, 1<<20, DescFlagWrite, 0)
	setAvail(m, 2, 0, 1)
	chain, err := q.PopChain()
	if err != nil || chain == nil {
		t.Fatalf("PopChain: %+v %v", chain, err)
	}
	if err := chain.WriteWritable(m, make([]byte, 1<<21)); err == nil {
		t.Fatalf("write spanning invalid destination accepted")
	}
	if got := m[testDataAddr]; got != 0 {
		t.Fatalf("first descriptor written despite later validation failure")
	}
}

// TestSliceMemoryValidate covers the direct Validate implementations.
func TestSliceMemoryValidate(t *testing.T) {
	m := SliceMemory(make([]byte, 16))
	if err := m.Validate(0, 16); err != nil {
		t.Fatalf("valid range rejected: %v", err)
	}
	if err := m.Validate(8, 9); err == nil {
		t.Fatalf("overflow range accepted")
	}
	if err := m.Validate(0xfffffffffffffff0, 32); err == nil {
		t.Fatalf("wrap range accepted")
	}
	if err := m.Validate(0, 0); err != nil {
		t.Fatalf("empty range rejected: %v", err)
	}
}
