package virtio

import (
	"sync"
	"testing"
	"time"
)

// TestTransportStateMachine pins the virtio status/queue state machine
// (finding 27) against the exact sequences the Linux virtio-mmio driver
// emits (see the comment on Transport.handleStatus) and the ones an
// adversarial driver would use to reach invalid states.
func TestTransportStateMachine(t *testing.T) {
	newDev := func() (*dummyDevice, *Transport, func(off uint64, v uint32)) {
		dev := &dummyDevice{id: DeviceIDBlk, features: FeatureVersion1, queues: []*Queue{NewQueue(64, SliceMemory(make([]byte, 0x10000)))}}
		tr := NewTransport(dev, func() {})
		return dev, tr, func(off uint64, v uint32) { tr.Write(off, u32le(v)) }
	}

	status := func(off uint64, v uint32) func(*Transport) {
		return func(tr *Transport) { tr.Write(off, u32le(v)) }
	}

	t.Run("FEATURES_OK requires DRIVER", func(t *testing.T) {
		dev, tr, wr := newDev()
		wr(mmioStatus, virtioStatusACK|virtioStatusFeaturesOK)
		if got := tr.deviceStatus; got&(virtioStatusACK|virtioStatusFeaturesOK) != virtioStatusACK {
			t.Fatalf("FEATURES_OK set without DRIVER: %#x", got)
		}
		wr(mmioStatus, virtioStatusDriver)
		wr(mmioStatus, virtioStatusFeaturesOK)
		if tr.deviceStatus&virtioStatusFeaturesOK == 0 {
			t.Fatalf("FEATURES_OK rejected after DRIVER: %#x", tr.deviceStatus)
		}
		if dev.activated != 0 {
			t.Fatalf("premature activation")
		}
	})

	t.Run("DRIVER_OK requires FEATURES_OK and activates once", func(t *testing.T) {
		dev, tr, wr := newDev()
		wr(mmioStatus, virtioStatusACK|virtioStatusDriver)
		wr(mmioStatus, virtioStatusDriverOK)
		if tr.deviceStatus&virtioStatusDriverOK != 0 || dev.activated != 0 {
			t.Fatalf("DRIVER_OK accepted without FEATURES_OK: %#x activated=%d", tr.deviceStatus, dev.activated)
		}
		wr(mmioStatus, virtioStatusFeaturesOK)
		wr(mmioStatus, virtioStatusDriverOK)
		if dev.activated != 1 {
			t.Fatalf("activation missing after full sequence")
		}
		wr(mmioStatus, virtioStatusDriverOK)
		if dev.activated != 1 {
			t.Fatalf("double activation: %d", dev.activated)
		}
	})

	t.Run("single-write full status is gated per-bit", func(t *testing.T) {
		_, tr, wr := newDev()
		// One write of all bits: FEATURES_OK/DRIVER_OK bits must be dropped
		// because the required predecessors are not yet set.
		wr(mmioStatus, virtioStatusACK|virtioStatusDriver|virtioStatusFeaturesOK|virtioStatusDriverOK)
		if tr.deviceStatus&(virtioStatusFeaturesOK|virtioStatusDriverOK) != 0 {
			t.Fatalf("ordering skipped in a single write: %#x", tr.deviceStatus)
		}
	})

	t.Run("status never clears bits without reset", func(t *testing.T) {
		dev, tr, wr := newDev()
		wr(mmioStatus, virtioStatusACK)
		wr(mmioStatus, virtioStatusDriver)
		wr(mmioStatus, virtioStatusFeaturesOK)
		wr(mmioStatus, virtioStatusDriverOK)
		before := tr.deviceStatus
		// A write that omits bits cannot clear them.
		wr(mmioStatus, virtioStatusACK)
		if tr.deviceStatus != before {
			t.Fatalf("status write cleared bits: %#x -> %#x", before, tr.deviceStatus)
		}
		// Only a zero write resets; that is the one legal bit-clearing
		// write (virtio_reset_device).
		wr(mmioStatus, 0)
		if tr.deviceStatus != 0 || dev.reset != 1 {
			t.Fatalf("reset not performed: %#x reset=%d", tr.deviceStatus, dev.reset)
		}
	})

	t.Run("queue config rejected while activated", func(t *testing.T) {
		dev, _, wr := newDev()
		wr(mmioStatus, virtioStatusACK)
		wr(mmioStatus, virtioStatusDriver)
		wr(mmioStatus, virtioStatusFeaturesOK)
		wr(mmioQueueSel, 0)
		wr(mmioQueueNum, 8)
		wr(mmioQueueDescLow, 0x1000)
		wr(mmioQueueReady, 1)
		wr(mmioStatus, virtioStatusDriverOK)
		wr(mmioQueueNum, 16)
		wr(mmioQueueReady, 0)
		wr(mmioQueueNum, 16)
		wr(mmioQueueReady, 1)
		if got := dev.queues[0].SizeSnapshot(); got != 8 {
			t.Fatalf("queue reconfigured after DRIVER_OK: %d", got)
		}
	})

	t.Run("QueueReady rejected before FEATURES_OK", func(t *testing.T) {
		dev, _, wr := newDev()
		wr(mmioQueueSel, 0)
		wr(mmioQueueNum, 8)
		wr(mmioQueueDescLow, 0x1000)
		wr(mmioQueueReady, 1)
		if dev.queues[0].ReadySnapshot() {
			t.Fatalf("queue marked ready before FEATURES_OK")
		}
	})

	t.Run("notify requires DRIVER_OK and ready queue", func(t *testing.T) {
		dev, _, wr := newDev()
		wr(mmioStatus, virtioStatusACK)
		wr(mmioStatus, virtioStatusDriver)
		wr(mmioStatus, virtioStatusFeaturesOK)
		wr(mmioQueueSel, 0)
		wr(mmioQueueNum, 8)
		wr(mmioQueueDescLow, 0x1000)
		wr(mmioQueueReady, 1)
		wr(mmioQueueNotify, 0)
		if len(dev.notifies) != 0 {
			t.Fatalf("notify delivered before DRIVER_OK")
		}
		wr(mmioStatus, virtioStatusDriverOK)
		// After DRIVER_OK, QueueReady writes are rejected outright
		// (reconfiguration requires a reset), so a Ready toggle cannot
		// replay consumed chains.
		wr(mmioQueueReady, 0)
		wr(mmioQueueReady, 1)
		wr(mmioQueueNotify, 0)
		if len(dev.notifies) != 1 {
			t.Fatalf("notify missing after activation")
		}
	})

	_ = status
}

// TestQueueResetInvalidatesInflightChains checks that a chain popped before
// a queue reset cannot be completed into the re-initialized used ring
// (finding 27, reset quiescing).
func TestQueueResetInvalidatesInflightChains(t *testing.T) {
	mem := make([]byte, 0x10000)
	q := newTestQueue(mem, 8)
	writeDesc(mem, 0, testDataAddr, 1, 0, 0)
	setAvail(mem, 1, 0)
	chain, err := q.PopChain()
	if err != nil || chain == nil {
		t.Fatalf("PopChain: %+v %v", chain, err)
	}
	q.Reset()
	// The queue is not ready after reset, so the completion fails either
	// way; re-readying must not resurrect the stale chain either.
	q.configureForTest(8, testDescAddr, testAvailAddr, testUsedAddr)
	if err := q.PushUsed(chain, 0); err == nil {
		t.Fatalf("stale chain completed into a fresh used ring")
	}
	if got := usedIdx(mem); got != 0 {
		t.Fatalf("used idx advanced by stale chain: %d", got)
	}
}

// TestQueueConcurrentConfigWrites hammers the transport-level queue config
// and status registers against concurrent queue operations (finding 4).
// Run with -race: every path that previously raced vCPU MMIO threads against
// device goroutines is now covered by this.
func TestQueueConcurrentConfigWrites(t *testing.T) {
	mem := make([]byte, 0x10000)
	q := NewQueue(256, SliceMemory(mem))
	writeDesc(mem, 0, testDataAddr, 1, 0, 0)

	dev := &dummyDevice{id: DeviceIDBlk, features: FeatureVersion1, queues: []*Queue{q}}
	tr := NewTransport(dev, func() {})

	var wg sync.WaitGroup
	stop := make(chan struct{})
	// MMIO hammer: the spec-compliant configure/activate/notify/reset cycle
	// (what an honest driver emits) interleaved with adversarial status
	// writes that must be ignored.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			for i := 0; i < 16; i++ {
				tr.Write(mmioStatus, u32le(virtioStatusACK))
				tr.Write(mmioStatus, u32le(virtioStatusACK|virtioStatusDriver))
				tr.Write(mmioStatus, u32le(virtioStatusACK|virtioStatusDriver|virtioStatusFeaturesOK))
				tr.Write(mmioQueueSel, u32le(0))
				tr.Write(mmioQueueReady, u32le(0))
				tr.Write(mmioQueueNum, u32le(256))
				tr.Write(mmioQueueNum, u32le(8))
				tr.Write(mmioQueueDescLow, u32le(testDescAddr))
				tr.Write(mmioQueueDescHigh, u32le(0))
				tr.Write(mmioQueueDriverLow, u32le(testAvailAddr))
				tr.Write(mmioQueueDriverHigh, u32le(0))
				tr.Write(mmioQueueDeviceLow, u32le(testUsedAddr))
				tr.Write(mmioQueueDeviceHigh, u32le(0))
				tr.Write(mmioQueueReady, u32le(1))
				tr.Write(mmioStatus, u32le(virtioStatusDriverOK))
				tr.Write(mmioQueueNotify, u32le(0))
				tr.Write(mmioStatus, u32le(0)) // full reset
				// Adversarial: status skip-ahead and config while live.
				tr.Write(mmioStatus, u32le(0x0f))
				tr.Write(mmioQueueNum, u32le(0))
				tr.Write(mmioQueueReady, u32le(1))
				tr.Write(mmioInterruptACK, u32le(1))
			}
		}
	}()
	// Device-side queue consumers, like real device goroutines.
	doneReader := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(doneReader)
		for i := 0; i < 5000; i++ {
			if chain, err := q.PopChain(); chain != nil && err == nil {
				_ = q.PushUsed(chain, 0)
			}
			_ = q.Broken()
			_ = q.SizeSnapshot()
			_ = q.ReadySnapshot()
			_, _, _ = q.AddrsSnapshot()
		}
	}()
	<-doneReader
	close(stop)
	wg.Wait()
}

// TestDeviceConcurrentMMIOAndNotify runs the same hammer against every real
// device's Notify path: transport MMIO config/status/reset racing the device
// work the way up-to-32 vCPU threads race the device goroutines (finding 4).
func TestDeviceConcurrentMMIOAndNotify(t *testing.T) {
	newMem := func() []byte { return make([]byte, 0x40000) }

	builders := map[string]func(t *testing.T) (Device, *Transport, func()){
		"blk": func(t *testing.T) (Device, *Transport, func()) {
			e := newBlkTestEnv(t, make([]byte, 4096), false)
			tr := NewTransport(e.dev, func() {})
			return e.dev, tr, func() { _ = e.dev.Close() }
		},
		"net": func(t *testing.T) (Device, *Transport, func()) {
			backend := newFakeBackend()
			dev := NewNetDevice(SliceMemory(newMem()), backend, [6]byte{2, 0, 0, 0, 0, 1})
			tr := NewTransport(dev, func() {})
			return dev, tr, func() { _ = dev.Close() }
		},
		"vsock": func(t *testing.T) (Device, *Transport, func()) {
			dev := NewVsockDevice(SliceMemory(newMem()), 0x1000)
			tr := NewTransport(dev, func() {})
			return dev, tr, func() { _ = dev.Close() }
		},
		"ninep": func(t *testing.T) (Device, *Transport, func()) {
			dev := NewNinePDevice(SliceMemory(newMem()), "capsule-payload", t.TempDir(), 0, 0)
			tr := NewTransport(dev, func() {})
			return dev, tr, func() { _ = dev.Close() }
		},
		"virtiofs": func(t *testing.T) (Device, *Transport, func()) {
			dev := NewVirtioFSDevice(SliceMemory(newMem()), "capsule-rootfs", t.TempDir(), 0, 0)
			tr := NewTransport(dev, func() {})
			return dev, tr, func() { _ = dev.Close() }
		},
	}

	for name, build := range builders {
		t.Run(name, func(t *testing.T) {
			dev, tr, cleanup := build(t)
			defer cleanup()

			var wg sync.WaitGroup
			stop := make(chan struct{})
			// One goroutine plays the vCPU MMIO threads.
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					tr.Write(mmioStatus, u32le(virtioStatusACK))
					tr.Write(mmioStatus, u32le(virtioStatusACK|virtioStatusDriver))
					tr.Write(mmioStatus, u32le(virtioStatusACK|virtioStatusDriver|virtioStatusFeaturesOK))
					tr.Write(mmioQueueSel, u32le(0))
					tr.Write(mmioQueueReady, u32le(0))
					tr.Write(mmioQueueNum, u32le(8))
					tr.Write(mmioQueueReady, u32le(1))
					tr.Write(mmioStatus, u32le(virtioStatusDriverOK))
					tr.Write(mmioQueueNotify, u32le(0))
					tr.Write(mmioStatus, u32le(0))
				}
			}()
			// Another plays a host-side device driver goroutine hitting the
			// queues the way devices do (PopChain/PushUsed).
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 3000; i++ {
					for _, q := range dev.Queues() {
						if chain, err := q.PopChain(); chain != nil && err == nil {
							_ = q.PushUsed(chain, 0)
						}
					}
				}
			}()
			// Third: device Notify races (bounded by the transport gate).
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 3000; i++ {
					dev.Notify(0)
					dev.Notify(1)
				}
			}()
			<-time.After(100 * time.Millisecond)
			close(stop)
			wg.Wait()
		})
	}
}
