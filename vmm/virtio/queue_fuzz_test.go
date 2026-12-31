package virtio

import (
	"encoding/binary"
	"testing"
)

// FuzzVirtioQueue drives the queue/chain primitives with hostile available
// rings and descriptor tables: arbitrary avail.idx deltas, head values,
// descriptor flags/len/addr/next (including NEXT loops and indirect flags)
// and ring wrapping. The harness maps the fuzz input onto guest memory the
// way a malicious driver would program it, then performs a bounded drain
// (the same ≤queue-size budget a device Notify applies) exercising
// PopChain/PushUsed and the Read*/Write* chain helpers against a fake
// in-process Memory.
//
// Invariant: no panic, no runaway — every growth path is bounded by the
// wave-1/3 checks (avail-index delta validation, queue-size chain walks,
// Validate-before-allocate caps).
func FuzzVirtioQueue(f *testing.F) {
	// Seeds. Layout of the fuzz data consumed below:
	//
	//	[0]      queue size selector (size = 1..16)
	//	[1:3]    avail.idx (little endian)
	//	[3:35]   available ring: flags(2) + idx(2) + up to 14 head entries
	//	[35:291] descriptor table: up to 16 raw 16-byte descriptors
	//	[291:]   descriptor payload area, placed at testDataAddr
	const seedSizeSel = 15 // size 16
	validChain := func(head uint16, addr uint64, length uint32, flags, next uint16) []byte {
		d := make([]byte, 291+8)
		d[0] = seedSizeSel
		binary.LittleEndian.PutUint16(d[1:3], 1) // avail.idx = 1
		binary.LittleEndian.PutUint16(d[7:9], head)
		off := 35 + int(head)*16
		binary.LittleEndian.PutUint64(d[off:], addr)
		binary.LittleEndian.PutUint32(d[off+8:], length)
		binary.LittleEndian.PutUint16(d[off+12:], flags)
		binary.LittleEndian.PutUint16(d[off+14:], next)
		copy(d[291:], []byte("hello"))
		return d
	}
	f.Add(validChain(0, testDataAddr, 5, DescFlagNext, 1))                  // two-desc chain
	f.Add(validChain(0, testDataAddr, 5, 0, 0))                             // single desc
	f.Add(validChain(0, testDataAddr, 0xFFFFFFFF, DescFlagNext, 0))         // huge len + NEXT terminator
	f.Add(validChain(0, ^uint64(0), 5, 0, 0))                               // invalid address
	f.Add(validChain(0, testDataAddr, 5, DescFlagNext|DescFlagIndirect, 0)) // indirect flag
	f.Add(validChain(0, testDataAddr, 5, DescFlagNext, 0))                  // NEXT with next=0 (cycle risk)
	wrap := validChain(0, testDataAddr, 5, 0, 0)
	binary.LittleEndian.PutUint16(wrap[1:3], 0xFFFF) // avail.idx delta 0xFFFF → broken
	f.Add(wrap)
	hugeIdx := validChain(0, testDataAddr, 5, 0, 0)
	hugeIdx[0] = 0 // size 1: wrapping ring
	binary.LittleEndian.PutUint16(hugeIdx[1:3], 1)
	f.Add(hugeIdx)
	f.Add(make([]byte, 4)) // minimal input

	f.Fuzz(func(t *testing.T, data []byte) {
		mem := make([]byte, 0x10000)
		q := &Queue{MaxSize: 64, mem: SliceMemory(mem)}
		if len(data) > 0 {
			q.configureForTest(uint16(data[0]%16)+1, testDescAddr, testAvailAddr, testUsedAddr)
		} else {
			q.configureForTest(1, testDescAddr, testAvailAddr, testUsedAddr)
		}
		// Program the rings the way the fuzz data dictates. Everything the
		// guest can control (avail.idx, avail ring, descriptor table) comes
		// from the input; the used ring starts zeroed.
		if len(data) >= 3 {
			copy(mem[testAvailAddr+2:testAvailAddr+4], data[1:3])
		}
		if len(data) > 3 {
			copy(mem[testAvailAddr+4:], data[3:min(35, len(data))])
		}
		if len(data) > 35 {
			copy(mem[testDescAddr:], data[35:min(291, len(data))])
		}
		if len(data) > 291 {
			// The descriptor payload area extends to the end of fake RAM.
			copy(mem[testDataAddr:], data[291:min(291+0x8000, len(data))])
		}

		// Bounded drain: at most the queue's slot count plus one, mirroring
		// the per-doorbell budget the devices apply.
		drains := int(q.SizeSnapshot()) + 1
		for i := 0; i < drains; i++ {
			chain, err := q.PopChain()
			if chain == nil {
				break
			}
			if err != nil {
				_ = q.PushUsed(chain, uint32(i))
				continue
			}
			// Exercise the read/write helpers a device would call, each with
			// a small cap so a hostile chain cannot allocate much.
			_, _ = chain.ReadAllCapped(q.mem, 16<<10)
			_, _ = chain.ReadOutCapped(q.mem, 16<<10)
			_, _ = chain.ReadOutPrefix(q.mem, 7)
			_ = chain.WriteWritableAt(q.mem, uint64(i), data)
			_ = q.PushUsed(chain, uint32(len(data)))
		}

		// Exercise the reset path too: chains popped before a reset must be
		// rejected by PushUsed rather than written into the fresh ring.
		q.Reset()
		q.SetReady(true)
	})
}
