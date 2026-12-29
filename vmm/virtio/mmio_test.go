package virtio

import (
	"encoding/binary"
	"testing"
)

type dummyDevice struct {
	id        uint32
	features  uint64
	cfg       []byte
	queues    []*Queue
	activated int
	reset     int
	notifies  []int
	irq       func()
}

func (d *dummyDevice) DeviceID() uint32 { return d.id }
func (d *dummyDevice) Features() uint64 { return d.features }
func (d *dummyDevice) Queues() []*Queue { return d.queues }
func (d *dummyDevice) SetIRQ(f func())  { d.irq = f }
func (d *dummyDevice) Activate()        { d.activated++ }
func (d *dummyDevice) Reset()           { d.reset++ }
func (d *dummyDevice) Notify(q int)     { d.notifies = append(d.notifies, q) }
func (d *dummyDevice) ReadConfig(off uint64, p []byte) {
	for i := range p {
		if off+uint64(i) < uint64(len(d.cfg)) {
			p[i] = d.cfg[off+uint64(i)]
		} else {
			p[i] = 0
		}
	}
}
func (d *dummyDevice) WriteConfig(off uint64, p []byte) {
	for i := range p {
		if off+uint64(i) < uint64(len(d.cfg)) {
			d.cfg[off+uint64(i)] = p[i]
		}
	}
}

func u32le(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func TestTransportRegistersAndQueueSetup(t *testing.T) {
	dev := &dummyDevice{
		id:       DeviceID9P,
		features: ninePFeatureMountTag | FeatureVersion1,
		cfg:      []byte{0x0c, 0x00, 'x', 'y', 'z'},
		queues:   []*Queue{NewQueue(64, SliceMemory(make([]byte, 0x10000)))},
	}
	irqCount := 0
	tr := NewTransport(dev, func() { irqCount++ })

	readReg := func(off uint64) uint32 {
		b := make([]byte, 4)
		tr.Read(off, b)
		return binary.LittleEndian.Uint32(b)
	}
	writeReg := func(off uint64, v uint32) {
		tr.Write(off, u32le(v))
	}

	if got := readReg(mmioMagicValue); got != mmioMagicValueConstant {
		t.Fatalf("magic = %#x", got)
	}
	if got := readReg(mmioVersion); got != 2 {
		t.Fatalf("version = %d", got)
	}
	if got := readReg(mmioDeviceID); got != DeviceID9P {
		t.Fatalf("device id = %d", got)
	}
	if got := readReg(mmioDeviceFeatures); got != uint32(ninePFeatureMountTag) {
		t.Fatalf("features page0 = %#x", got)
	}
	writeReg(mmioDeviceFeaturesSel, 1)
	if got := readReg(mmioDeviceFeatures); got != 1 {
		t.Fatalf("features page1 = %#x", got)
	}

	// Config space reads/writes are passed through at offset 0x100.
	cfg := make([]byte, 5)
	tr.Read(mmioConfigSpace, cfg)
	if string(cfg) != "\x0c\x00xyz" {
		t.Fatalf("config read = %x", cfg)
	}
	tr.Write(mmioConfigSpace+2, []byte{'A'})
	if dev.cfg[2] != 'A' {
		t.Fatalf("config write not delivered")
	}

	// Queue configuration.
	writeReg(mmioQueueSel, 0)
	if got := readReg(mmioQueueNumMax); got != 64 {
		t.Fatalf("QueueNumMax = %d", got)
	}
	writeReg(mmioQueueNum, 8)
	writeReg(mmioQueueDescLow, 0x1000)
	writeReg(mmioQueueDescHigh, 0x1)
	writeReg(mmioQueueDriverLow, 0x2000)
	writeReg(mmioQueueDriverHigh, 0x2)
	writeReg(mmioQueueDeviceLow, 0x3000)
	writeReg(mmioQueueDeviceHigh, 0x3)
	writeReg(mmioQueueReady, 1)
	if got := readReg(mmioQueueNum); got != 8 {
		t.Fatalf("QueueNum = %d", got)
	}
	if got := readReg(mmioQueueReady); got != 1 {
		t.Fatalf("QueueReady = %d", got)
	}
	q := dev.queues[0]
	if q.DescAddr != 0x100001000 || q.AvailAddr != 0x200002000 || q.UsedAddr != 0x300003000 {
		t.Fatalf("queue addresses = %#x %#x %#x", q.DescAddr, q.AvailAddr, q.UsedAddr)
	}

	// Status ACK|DRIVER|FEATURES_OK|DRIVER_OK activates once.
	writeReg(mmioStatus, 0x01)
	writeReg(mmioStatus, 0x03)
	writeReg(mmioStatus, 0x0b)
	if dev.activated != 0 {
		t.Fatalf("activated too early")
	}
	writeReg(mmioStatus, 0x0f)
	if dev.activated != 1 {
		t.Fatalf("activated = %d, want 1", dev.activated)
	}

	// Queue notify reaches the device by queue index.
	writeReg(mmioQueueNotify, 0)
	if len(dev.notifies) != 1 || dev.notifies[0] != 0 {
		t.Fatalf("notifies = %v", dev.notifies)
	}
	// Unknown queue notify is ignored.
	writeReg(mmioQueueNotify, 3)
	if len(dev.notifies) != 1 {
		t.Fatalf("notify for missing queue was not ignored")
	}
	// Invalid queue size is rejected.
	writeReg(mmioQueueNum, 100)
	if q.Size != 8 {
		t.Fatalf("oversized QueueNum accepted: %d", q.Size)
	}

	// Interrupt status set by device Raise, cleared by InterruptACK.
	dev.irq()
	if got := readReg(mmioInterruptStatus); got != mmioInterruptUsedBuffer {
		t.Fatalf("interrupt status = %#x", got)
	}
	if irqCount == 0 {
		t.Fatalf("irq callback not invoked")
	}
	writeReg(mmioInterruptACK, mmioInterruptUsedBuffer)
	if got := readReg(mmioInterruptStatus); got != 0 {
		t.Fatalf("interrupt status after ACK = %#x", got)
	}

	// Status 0 resets state and device.
	writeReg(mmioStatus, 0)
	if dev.reset != 1 || dev.activated == 0 {
		t.Fatalf("reset count = %d activated=%d", dev.reset, dev.activated)
	}
	if got := readReg(mmioQueueReady); got != 0 {
		t.Fatalf("queue ready after reset = %d", got)
	}
}
