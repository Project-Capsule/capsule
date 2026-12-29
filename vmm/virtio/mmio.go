package virtio

import (
	"encoding/binary"
	"sync"
)

// Virtio device type IDs (virtio spec).
const (
	DeviceIDNet   uint32 = 1
	DeviceIDBlk   uint32 = 2
	DeviceID9P    uint32 = 9
	DeviceIDVsock uint32 = 19
)

// Feature bit shared by all modern (virtio 1.x) devices. It lives in feature
// page 1 bit 0.
const FeatureVersion1 uint64 = 1 << 32

// Virtio-mmio register offsets (virtio spec 4.2.4, modern interface).
const (
	mmioMagicValue          = 0x000
	mmioVersion             = 0x004
	mmioDeviceID            = 0x008
	mmioVendorID            = 0x00c
	mmioDeviceFeatures      = 0x010
	mmioDeviceFeaturesSel   = 0x014
	mmioDriverFeatures      = 0x020
	mmioDriverFeaturesSel   = 0x024
	mmioQueueSel            = 0x030
	mmioQueueNumMax         = 0x034
	mmioQueueNum            = 0x038
	mmioQueueAlign          = 0x03c
	mmioQueuePFN            = 0x040
	mmioQueueReady          = 0x044
	mmioQueueNotify         = 0x050
	mmioInterruptStatus     = 0x060
	mmioInterruptACK        = 0x064
	mmioStatus              = 0x070
	mmioQueueDescLow        = 0x080
	mmioQueueDescHigh       = 0x084
	mmioQueueDriverLow      = 0x090
	mmioQueueDriverHigh     = 0x094
	mmioQueueDeviceLow      = 0x0a0
	mmioQueueDeviceHigh     = 0x0a4
	mmioConfigGeneration    = 0x0fc
	mmioConfigSpace         = 0x100
	mmioMagicValueConstant  = 0x74726976 // "virt" little-endian
	mmioModernVersion       = 2
	mmioInterruptUsedBuffer = 1
)

// Device is implemented by virtio devices attached behind a Transport.
type Device interface {
	// DeviceID returns the virtio device type ID.
	DeviceID() uint32
	// Features returns the 64-bit feature set offered by the device
	// (including FeatureVersion1).
	Features() uint64
	// ReadConfig copies device configuration bytes at offset into p.
	ReadConfig(offset uint64, p []byte)
	// WriteConfig handles driver writes into device configuration space.
	WriteConfig(offset uint64, p []byte)
	// Queues returns the device's queues in virtqueue index order.
	Queues() []*Queue
	// Notify handles a driver notification ("kick") for queue index q.
	Notify(q int)
	// Activate is called once when the driver sets DRIVER_OK.
	Activate()
	// Reset is called when the driver resets the device status to zero.
	Reset()
	// SetIRQ installs the callback the device invokes to raise a used
	// buffer interrupt.
	SetIRQ(raise func())
}

// Transport implements a virtio-mmio device transport (modern/version 2)
// around a Device. It is driven synchronously from the vCPU thread's MMIO
// exits; host-side device activity raises interrupts via Raise.
type Transport struct {
	dev    Device
	queues []*Queue
	irq    func()

	mu                sync.Mutex
	isr               uint32
	featuresSel       uint32
	driverFeaturesSel uint32
	ackedFeatures     uint64
	queueSel          uint32
	deviceStatus      uint32
	activated         bool
}

// NewTransport wraps dev in a virtio-mmio transport. irq is the callback used
// to deliver a used-buffer interrupt to the guest (typically pulsing the
// device's IRQ line via KVM_IRQ_LINE).
func NewTransport(dev Device, irq func()) *Transport {
	t := &Transport{
		dev:    dev,
		queues: dev.Queues(),
		irq:    irq,
	}
	dev.SetIRQ(t.Raise)
	return t
}

// Raise marks a used-buffer interrupt pending and notifies the guest.
func (t *Transport) Raise() {
	t.mu.Lock()
	t.isr |= mmioInterruptUsedBuffer
	t.mu.Unlock()
	if t.irq != nil {
		t.irq()
	}
}

// Device returns the wrapped device.
func (t *Transport) Device() Device { return t.dev }

func (t *Transport) selectedQueue() *Queue {
	if int(t.queueSel) < len(t.queues) {
		return t.queues[t.queueSel]
	}
	return nil
}

func (t *Transport) readRegister(off uint32) uint32 {
	switch off {
	case mmioMagicValue:
		return mmioMagicValueConstant
	case mmioVersion:
		return mmioModernVersion
	case mmioDeviceID:
		return t.dev.DeviceID()
	case mmioVendorID:
		return 0
	case mmioDeviceFeatures:
		if t.featuresSel < 2 {
			return uint32(t.dev.Features() >> (32 * t.featuresSel))
		}
		return 0
	case mmioDeviceFeaturesSel:
		return t.featuresSel
	case mmioDriverFeatures:
		if t.driverFeaturesSel < 2 {
			return uint32(t.ackedFeatures >> (32 * t.driverFeaturesSel))
		}
		return 0
	case mmioDriverFeaturesSel:
		return t.driverFeaturesSel
	case mmioQueueSel:
		return t.queueSel
	case mmioQueueNumMax:
		if q := t.selectedQueue(); q != nil {
			return uint32(q.MaxSize)
		}
		return 0
	case mmioQueueNum:
		if q := t.selectedQueue(); q != nil {
			return uint32(q.Size)
		}
		return 0
	case mmioQueueReady:
		if q := t.selectedQueue(); q != nil && q.Ready {
			return 1
		}
		return 0
	case mmioInterruptStatus:
		t.mu.Lock()
		v := t.isr
		t.mu.Unlock()
		return v
	case mmioStatus:
		return t.deviceStatus
	case mmioQueueDescLow:
		if q := t.selectedQueue(); q != nil {
			return uint32(q.DescAddr)
		}
	case mmioQueueDescHigh:
		if q := t.selectedQueue(); q != nil {
			return uint32(q.DescAddr >> 32)
		}
	case mmioQueueDriverLow:
		if q := t.selectedQueue(); q != nil {
			return uint32(q.AvailAddr)
		}
	case mmioQueueDriverHigh:
		if q := t.selectedQueue(); q != nil {
			return uint32(q.AvailAddr >> 32)
		}
	case mmioQueueDeviceLow:
		if q := t.selectedQueue(); q != nil {
			return uint32(q.UsedAddr)
		}
	case mmioQueueDeviceHigh:
		if q := t.selectedQueue(); q != nil {
			return uint32(q.UsedAddr >> 32)
		}
	case mmioConfigGeneration:
		return 0
	}
	return 0
}

// Read handles an MMIO read at offset (relative to the device base). p is the
// destination buffer of length equal to the guest access width.
func (t *Transport) Read(offset uint64, p []byte) {
	if offset >= mmioConfigSpace {
		t.dev.ReadConfig(offset-mmioConfigSpace, p)
		return
	}
	for i := range p {
		off := uint32((offset + uint64(i)) &^ 0x3)
		word := t.readRegister(off)
		shift := uint((offset+uint64(i))&0x3) * 8
		p[i] = byte(word >> shift)
	}
}

// Write handles an MMIO write at offset (relative to the device base).
func (t *Transport) Write(offset uint64, p []byte) {
	if offset >= mmioConfigSpace {
		t.dev.WriteConfig(offset-mmioConfigSpace, p)
		return
	}
	// Virtio-mmio control registers are 32-bit; support narrower writes by
	// read-modify-writing the containing word (device config space above is
	// handled as a raw byte copy).
	for pos := 0; pos < len(p); {
		abs := offset + uint64(pos)
		wordOff := uint32(abs &^ 0x3)
		shift := uint(abs & 0x3)
		n := 4 - int(shift)
		if n > len(p)-pos {
			n = len(p) - pos
		}
		word := t.readRegister(wordOff)
		for i := 0; i < n; i++ {
			shiftByte := (shift + uint(i)) * 8
			word = (word &^ (0xff << shiftByte)) | uint32(p[pos+i])<<shiftByte
		}
		t.writeRegister(wordOff, word)
		pos += n
	}
}

func (t *Transport) writeRegister(off uint32, v uint32) {
	switch off {
	case mmioDeviceFeaturesSel:
		t.featuresSel = v
	case mmioDriverFeaturesSel:
		t.driverFeaturesSel = v
	case mmioDriverFeatures:
		if t.driverFeaturesSel < 2 {
			shift := 32 * t.driverFeaturesSel
			mask := uint64(0xffffffff) << shift
			avail := t.dev.Features() & mask
			val := (uint64(v) << shift) & avail
			t.ackedFeatures = (t.ackedFeatures &^ mask) | val
		}
	case mmioQueueSel:
		t.queueSel = v
	case mmioQueueNum:
		if q := t.selectedQueue(); q != nil {
			size := uint16(v)
			if size <= q.MaxSize && (size == 0 || size&(size-1) == 0) {
				q.Size = size
			}
		}
	case mmioQueueReady:
		if q := t.selectedQueue(); q != nil {
			ready := v == 1
			if ready && !q.Ready {
				q.Ready = true
				q.InitIndices()
			} else if !ready {
				q.Ready = false
			}
		}
	case mmioQueueNotify:
		if int(v) < len(t.queues) {
			if q := t.queues[v]; q != nil && q.Ready {
				t.dev.Notify(int(v))
			}
		}
	case mmioInterruptACK:
		t.mu.Lock()
		t.isr &^= v
		t.mu.Unlock()
	case mmioStatus:
		if v == 0 {
			t.reset()
			return
		}
		t.deviceStatus = v
		if v&0x4 != 0 && !t.activated {
			t.activated = true
			t.dev.Activate()
		}
	case mmioQueueDescLow:
		if q := t.selectedQueue(); q != nil {
			q.DescAddr = (q.DescAddr & 0xffffffff00000000) | uint64(v)
		}
	case mmioQueueDescHigh:
		if q := t.selectedQueue(); q != nil {
			q.DescAddr = (q.DescAddr & 0xffffffff) | uint64(v)<<32
		}
	case mmioQueueDriverLow:
		if q := t.selectedQueue(); q != nil {
			q.AvailAddr = (q.AvailAddr & 0xffffffff00000000) | uint64(v)
		}
	case mmioQueueDriverHigh:
		if q := t.selectedQueue(); q != nil {
			q.AvailAddr = (q.AvailAddr & 0xffffffff) | uint64(v)<<32
		}
	case mmioQueueDeviceLow:
		if q := t.selectedQueue(); q != nil {
			q.UsedAddr = (q.UsedAddr & 0xffffffff00000000) | uint64(v)
		}
	case mmioQueueDeviceHigh:
		if q := t.selectedQueue(); q != nil {
			q.UsedAddr = (q.UsedAddr & 0xffffffff) | uint64(v)<<32
		}
	}
}

func (t *Transport) reset() {
	t.featuresSel = 0
	t.driverFeaturesSel = 0
	t.ackedFeatures = 0
	t.queueSel = 0
	t.deviceStatus = 0
	t.activated = false
	t.mu.Lock()
	t.isr = 0
	t.mu.Unlock()
	for _, q := range t.queues {
		q.Reset()
	}
	t.dev.Reset()
}

// little-endian helpers shared by devices.
func putLE16(b []byte, v uint16) { binary.LittleEndian.PutUint16(b, v) }
func putLE32(b []byte, v uint32) { binary.LittleEndian.PutUint32(b, v) }
func putLE64(b []byte, v uint64) { binary.LittleEndian.PutUint64(b, v) }
