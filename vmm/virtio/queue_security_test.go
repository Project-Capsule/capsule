package virtio

import (
	"encoding/binary"
	"runtime"
	"sync"
	"testing"
)

func TestQueueMalformedAvailDelta(t *testing.T) {
	mem := make([]byte, 0x10000)
	q := newTestQueue(mem, 8)
	writeDesc(mem, 0, testDataAddr, 1, 0, 0)
	// Every slot points at a valid chain head 0; idx = lastAvail-1 wraps to
	// 0xffff. Without delta validation this replays slot after slot 65,535
	// times in one drain.
	setAvail(mem, 0xffff, 0, 0, 0, 0, 0, 0, 0, 0)
	chain, err := q.PopChain()
	if chain != nil || err != nil {
		t.Fatalf("malformed delta processed chain=%+v err=%v", chain, err)
	}
	if !q.Broken() {
		t.Fatalf("queue not marked broken after malformed delta")
	}
	if q.lastAvail != 0 {
		t.Fatalf("lastAvail advanced to %d", q.lastAvail)
	}
	if idx := usedIdx(mem); idx != 0 {
		t.Fatalf("used idx = %d, want 0", idx)
	}

	// Even if the guest repairs avail.idx, a broken queue stays broken until
	// reset/reinitialisation so the device cannot be wedged/amplified again.
	setAvail(mem, 1, 0)
	if c, e := q.PopChain(); c != nil || e != nil {
		t.Fatalf("broken queue processed chain=%+v err=%v", c, e)
	}
	q.InitIndices()
	if q.Broken() {
		t.Fatalf("InitIndices did not clear broken state")
	}
	c, e := q.PopChain()
	if e != nil || c == nil || c.Head != 0 {
		t.Fatalf("valid chain after reset: %+v, %v", c, e)
	}

	// A delta larger than Size but not full-wrap is also malformed.
	q2 := newTestQueue(make([]byte, 0x10000), 8)
	mem2 := make([]byte, 0x10000)
	q2.mem = SliceMemory(mem2)
	writeDesc(mem2, 0, testDataAddr, 1, 0, 0)
	q2.lastAvail = 10
	setAvail(mem2, 19, 0) // delta = 9 > size 8
	if c, e := q2.PopChain(); c != nil || e != nil {
		t.Fatalf("delta > size processed: %+v %v", c, e)
	}
	if !q2.Broken() {
		t.Fatalf("delta > size did not mark broken")
	}

	// Legal uint16 wraparound with delta <= Size must still work.
	q3mem := make([]byte, 0x10000)
	q3 := newTestQueue(q3mem, 8)
	writeDesc(q3mem, 0, testDataAddr, 1, 0, 0)
	q3.lastAvail = 0xfffc
	binary.LittleEndian.PutUint16(q3mem[testAvailAddr+4+4*2:], 0) // slot 4
	setAvail(q3mem, 2)                                            // delta = 6 <= 8
	c, e = q3.PopChain()
	if e != nil || c == nil || c.Head != 0 {
		t.Fatalf("legal wrap delta rejected: %+v %v", c, e)
	}
	if q3.lastAvail != 0xfffd {
		t.Fatalf("lastAvail after wrap = %#x", q3.lastAvail)
	}
}

func TestQueueConcurrentConfigWrites(t *testing.T) {
	mem := make([]byte, 0x10000)
	q := NewQueue(256, SliceMemory(mem))
	q.Size = 8
	q.Ready = true
	q.DescAddr = testDescAddr
	q.AvailAddr = testAvailAddr
	q.UsedAddr = testUsedAddr
	writeDesc(mem, 0, testDataAddr, 1, 0, 0)
	setAvail(mem, 1, 0)

	dev := &dummyDevice{id: DeviceIDBlk, features: FeatureVersion1, queues: []*Queue{q}}
	tr := NewTransport(dev, func() {})

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			for i := 0; i < 64; i++ {
				// Hammer QueueNum 256<->0, QueueReady and Status toggles while
				// the device path is popping/pushing the same queue.
				tr.Write(mmioQueueSel, u32le(0))
				tr.Write(mmioQueueNum, u32le(256))
				tr.Write(mmioQueueNum, u32le(0))
				tr.Write(mmioQueueReady, u32le(1))
				tr.Write(mmioStatus, u32le(0))
				tr.Write(mmioQueueNum, u32le(256))
				tr.Write(mmioQueueDescLow, u32le(testDescAddr))
				tr.Write(mmioQueueDescHigh, u32le(0))
				tr.Write(mmioQueueDriverLow, u32le(testAvailAddr))
				tr.Write(mmioQueueDriverHigh, u32le(0))
				tr.Write(mmioQueueDeviceLow, u32le(testUsedAddr))
				tr.Write(mmioQueueDeviceHigh, u32le(0))
				tr.Write(mmioStatus, u32le(0x0f))
				tr.Write(mmioQueueReady, u32le(1))
				tr.Write(mmioInterruptACK, u32le(1))
			}
		}
	}()

	doneReader := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(doneReader)
		for i := 0; i < 5000; i++ {
			if chain, err := q.PopChain(); chain != nil && err == nil {
				_ = q.PushUsed(chain.Head, 0)
			}
			runtime.Gosched()
		}
	}()
	<-doneReader
	close(stop)
	wg.Wait()
}
