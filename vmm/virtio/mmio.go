package virtio

import (
	"encoding/binary"
	"log/slog"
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

// Virtio device status bits (virtio spec 2.1). The transport enforces the
// spec-mandated ordering on the ones an honest driver sets: the Linux
// virtio-mmio driver (drivers/virtio/virtio_mmio.c + virtio core) writes
// ACK, then DRIVER, then FEATURES_OK inside virtio_finalize_features, then —
// only after the driver probe has programmed the queues (QueueNum, ring
// addresses, QUEUE_READY=1 in vm_setup_vq) — DRIVER_OK from
// virtio_device_ready(). The kernel never clears individual status bits: the
// only status write that removes bits is the full reset (0) in
// virtio_reset_device/virtio_mmio removal.
const (
	virtioStatusACK        uint32 = 1 << 0
	virtioStatusDriver     uint32 = 1 << 1
	virtioStatusDriverOK   uint32 = 1 << 2
	virtioStatusFeaturesOK uint32 = 1 << 3
	virtioStatusFailed     uint32 = 1 << 7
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
	// The transport only delivers it once the driver is DRIVER_OK and the
	// target queue is Ready (spec 2.6.4: the driver MUST set DRIVER_OK
	// before notifying).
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
//
// See the lock-ordering comment at the top of queue.go: mu guards the
// register state below and is the innermost lock; MMIO handlers must not
// hold it while calling into the device or a queue.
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
//
// ISR bookkeeping happens under mu, but the IRQ line is pulsed without it:
// the callback can block on KVM ioctls, and Raise may legitimately be called
// while a device mutex is held, so nothing slower than the register update
// may run under mu.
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
		t.mu.Lock()
		sel := t.featuresSel
		t.mu.Unlock()
		if sel < 2 {
			return uint32(t.dev.Features() >> (32 * sel))
		}
		return 0
	case mmioDeviceFeaturesSel:
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.featuresSel
	case mmioDriverFeatures:
		t.mu.Lock()
		defer t.mu.Unlock()
		if t.driverFeaturesSel < 2 {
			return uint32(t.ackedFeatures >> (32 * t.driverFeaturesSel))
		}
		return 0
	case mmioDriverFeaturesSel:
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.driverFeaturesSel
	case mmioQueueSel:
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.queueSel
	case mmioQueueNumMax:
		t.mu.Lock()
		q := t.selectedQueue()
		t.mu.Unlock()
		if q != nil {
			return uint32(q.MaxSize)
		}
		return 0
	case mmioQueueNum:
		t.mu.Lock()
		q := t.selectedQueue()
		t.mu.Unlock()
		if q != nil {
			return uint32(q.SizeSnapshot())
		}
		return 0
	case mmioQueueReady:
		t.mu.Lock()
		q := t.selectedQueue()
		t.mu.Unlock()
		if q != nil && q.ReadySnapshot() {
			return 1
		}
		return 0
	case mmioInterruptStatus:
		t.mu.Lock()
		v := t.isr
		t.mu.Unlock()
		return v
	case mmioStatus:
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.deviceStatus
	case mmioQueueDescLow:
		if q := t.selectedQueueSnapshot(); q != nil {
			desc, _, _ := q.AddrsSnapshot()
			return uint32(desc)
		}
	case mmioQueueDescHigh:
		if q := t.selectedQueueSnapshot(); q != nil {
			desc, _, _ := q.AddrsSnapshot()
			return uint32(desc >> 32)
		}
	case mmioQueueDriverLow:
		if q := t.selectedQueueSnapshot(); q != nil {
			_, avail, _ := q.AddrsSnapshot()
			return uint32(avail)
		}
	case mmioQueueDriverHigh:
		if q := t.selectedQueueSnapshot(); q != nil {
			_, avail, _ := q.AddrsSnapshot()
			return uint32(avail >> 32)
		}
	case mmioQueueDeviceLow:
		if q := t.selectedQueueSnapshot(); q != nil {
			_, _, used := q.AddrsSnapshot()
			return uint32(used)
		}
	case mmioQueueDeviceHigh:
		if q := t.selectedQueueSnapshot(); q != nil {
			_, _, used := q.AddrsSnapshot()
			return uint32(used >> 32)
		}
	case mmioConfigGeneration:
		return 0
	}
	return 0
}

// selectedQueueSnapshot resolves the currently selected queue under the
// transport lock. Queue indices are set via QueueSel and read by the
// register handlers on up to 32 vCPU threads, so queueSel itself must be
// read under t.mu (finding 4: queueSel cross-talk).
func (t *Transport) selectedQueueSnapshot() *Queue {
	t.mu.Lock()
	q := t.selectedQueue()
	t.mu.Unlock()
	return q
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
		t.mu.Lock()
		t.featuresSel = v
		t.mu.Unlock()
	case mmioDriverFeaturesSel:
		t.mu.Lock()
		t.driverFeaturesSel = v
		t.mu.Unlock()
	case mmioDriverFeatures:
		t.mu.Lock()
		if t.driverFeaturesSel < 2 {
			shift := 32 * t.driverFeaturesSel
			mask := uint64(0xffffffff) << shift
			avail := t.dev.Features() & mask
			val := (uint64(v) << shift) & avail
			t.ackedFeatures = (t.ackedFeatures &^ mask) | val
		}
		t.mu.Unlock()
	case mmioQueueSel:
		t.mu.Lock()
		t.queueSel = v
		t.mu.Unlock()
	case mmioQueueNum:
		if t.driverOK() {
			// Spec 2.5.1: queue configuration is part of device
			// initialization; after DRIVER_OK the only legal path to
			// reconfigure is a full reset (finding 27: mid-flight
			// reconfiguration would retarget the rings a running device
			// is draining).
			return
		}
		if q := t.selectedQueueSnapshot(); q != nil {
			size := uint16(v)
			if size <= q.MaxSize && (size == 0 || size&(size-1) == 0) {
				// Rejected by the queue itself while Ready (finding 27:
				// config immutable while Ready).
				q.SetSize(size)
			}
		}
	case mmioQueueReady:
		if t.driverOK() {
			return
		}
		if q := t.selectedQueueSnapshot(); q != nil {
			if v == 1 && !t.statusHas(virtioStatusFeaturesOK) {
				// Spec 2.5.1/4.2.4: the driver must negotiate features
				// (FEATURES_OK read back) before marking a queue ready.
				// Linux's vm_setup_vq runs inside the driver probe, after
				// virtio_finalize_features set FEATURES_OK, so the honest
				// boot path always satisfies this.
				slog.Debug("virtio: QueueReady ignored before FEATURES_OK")
				return
			}
			q.SetReady(v == 1)
		}
	case mmioQueueNotify:
		// Spec 2.6.4: driver MUST set DRIVER_OK before notifying. The kernel
		// virtio core kicks only after virtio_device_ready(), so honest
		// guests never notify before DRIVER_OK; the check closes the
		// "queue usable pre-DRIVER_OK" hole from finding 27.
		if !t.statusHas(virtioStatusDriverOK) {
			return
		}
		if int(v) < len(t.queues) {
			if q := t.queues[v]; q != nil && q.ReadySnapshot() {
				t.dev.Notify(int(v))
			}
		}
	case mmioInterruptACK:
		t.mu.Lock()
		t.isr &^= v
		t.mu.Unlock()
	case mmioStatus:
		t.handleStatus(v)
	case mmioQueueDescLow:
		if t.driverOK() {
			return
		}
		if q := t.selectedQueueSnapshot(); q != nil {
			q.SetDescLow(v)
		}
	case mmioQueueDescHigh:
		if t.driverOK() {
			return
		}
		if q := t.selectedQueueSnapshot(); q != nil {
			q.SetDescHigh(v)
		}
	case mmioQueueDriverLow:
		if t.driverOK() {
			return
		}
		if q := t.selectedQueueSnapshot(); q != nil {
			q.SetAvailLow(v)
		}
	case mmioQueueDriverHigh:
		if t.driverOK() {
			return
		}
		if q := t.selectedQueueSnapshot(); q != nil {
			q.SetAvailHigh(v)
		}
	case mmioQueueDeviceLow:
		if t.driverOK() {
			return
		}
		if q := t.selectedQueueSnapshot(); q != nil {
			q.SetUsedLow(v)
		}
	case mmioQueueDeviceHigh:
		if t.driverOK() {
			return
		}
		if q := t.selectedQueueSnapshot(); q != nil {
			q.SetUsedHigh(v)
		}
	}
}

// driverOK reports whether the driver is past DRIVER_OK (device activated).
func (t *Transport) driverOK() bool {
	return t.statusHas(virtioStatusDriverOK)
}

// statusHas reports whether the current device status contains bit under the
// transport lock.
func (t *Transport) statusHas(bit uint32) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.deviceStatus&bit != 0
}

// handleStatus implements the spec's monotonic status state machine
// (finding 27). Reference behavior of the honest guest kernel (virtio_mmio +
// virtio core, Linux 6.1): virtio_add_status ORs new bits into the current
// status word one step at a time — ACK, DRIVER, FEATURES_OK (set in
// virtio_finalize_features only after DRIVER), DRIVER_OK (in
// virtio_device_ready only after the probe configured the queues) — and the
// only bit-clearing write is a full reset (0) from virtio_reset_device.
//
// Consequently:
//   - 0 is the reset signal and performs a full transport+device reset.
//   - Every other write is treated as "set these bits": bits are ORed in,
//     never cleared. A write that would clear bits is simply ignored in that
//     respect; the honest driver never does it and an adversarial one gains
//     nothing (it cannot undo activation or features this way).
//   - FEATURES_OK is only accepted once ACK|DRIVER are set.
//   - DRIVER_OK is only accepted once FEATURES_OK is set; setting it
//     activates the device exactly once per reset.
func (t *Transport) handleStatus(v uint32) {
	if v == 0 {
		t.reset()
		return
	}
	var added uint32
	var activate bool
	t.mu.Lock()
	prev := t.deviceStatus
	added = v &^ prev
	// Monotonic OR: never clear bits.
	newStatus := prev | v
	// Spec ordering gates on the bits the driver is adding right now.
	if added&virtioStatusFeaturesOK != 0 && prev&(virtioStatusACK|virtioStatusDriver) != (virtioStatusACK|virtioStatusDriver) {
		newStatus &^= virtioStatusFeaturesOK
		added &^= virtioStatusFeaturesOK
	}
	if added&virtioStatusDriverOK != 0 && newStatus&virtioStatusFeaturesOK == 0 {
		newStatus &^= virtioStatusDriverOK
		added &^= virtioStatusDriverOK
	}
	if added&virtioStatusDriverOK != 0 && !t.activated {
		t.activated = true
		activate = true
	}
	t.deviceStatus = newStatus
	t.mu.Unlock()
	if activate {
		t.dev.Activate()
	}
}

// reset performs the full transport reset (status write of 0). Every queue
// is returned to its power-on state — clearing Size, ring addresses, Ready
// and the device-side indices, so the next activation re-initialises them —
// and the device's own Reset quiesces its per-device state.
//
// mu is released around the queue/device calls: they acquire device and
// queue locks, and the lock discipline forbids holding the transport lock
// while doing so. Between the two critical sections a concurrent MMIO write
// can only add status bits to a status word that is about to be zeroed; the
// device state they could reach is no worse than what the racing guest
// programmed itself.
func (t *Transport) reset() {
	t.mu.Lock()
	t.featuresSel = 0
	t.driverFeaturesSel = 0
	t.ackedFeatures = 0
	t.queueSel = 0
	t.deviceStatus = 0
	t.activated = false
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
