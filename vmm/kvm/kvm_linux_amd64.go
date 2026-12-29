//go:build linux && amd64

// KVM object/vCPU wrappers adapted from github.com/bobuhiro11/gokvm
// (MIT License; see vmm/LICENSE).

package kvm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const kvmAPIVersion = 12

// ioctlRetry issues an ioctl, retrying on EINTR. KVM_RUN must NOT use this
// because EINTR is a normal wakeup there; see VCPU.Run.
func ioctlRetry(fd int, req, arg uintptr) (uintptr, error) {
	for {
		r1, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, arg)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return r1, errno
		}
		return r1, nil
	}
}

// KVM is an open /dev/kvm handle.
type KVM struct {
	f        *os.File
	mmapSize int
}

// Open opens the KVM device (path defaults to /dev/kvm), verifies the KVM API
// version, and checks the capabilities the engine depends on. Failures here
// are the first place an unsupported host or missing /dev/kvm permission is
// reported.
func Open(path string) (*KVM, error) {
	if path == "" {
		path = "/dev/kvm"
	}
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	fd := int(f.Fd())
	ver, err := ioctlRetry(fd, ioctlGetAPIVersion, 0)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("KVM_GET_API_VERSION: %w", err)
	}
	if int(ver) != kvmAPIVersion {
		f.Close()
		return nil, fmt.Errorf("unexpected KVM API version %d (want %d)", ver, kvmAPIVersion)
	}
	k := &KVM{f: f}
	for _, cap := range []struct {
		id   uintptr
		name string
	}{
		{CapIRQChip, "KVM_CAP_IRQCHIP"},
		{CapUserMemory, "KVM_CAP_USER_MEMORY"},
		{CapSetTSSAddr, "KVM_CAP_SET_TSS_ADDR"},
		{CapPIT2, "KVM_CAP_PIT2"},
	} {
		ok, err := k.CheckExtension(uint32(cap.id))
		if err != nil {
			k.Close()
			return nil, fmt.Errorf("KVM_CHECK_EXTENSION %s: %w", cap.name, err)
		}
		if ok == 0 {
			k.Close()
			return nil, fmt.Errorf("required KVM capability %s missing", cap.name)
		}
	}
	sz, err := ioctlRetry(fd, ioctlGetVCPUMmapSize, 0)
	if err != nil {
		k.Close()
		return nil, fmt.Errorf("KVM_GET_VCPU_MMAP_SIZE: %w", err)
	}
	k.mmapSize = int(sz)
	return k, nil
}

// Close releases the /dev/kvm descriptor.
func (k *KVM) Close() error {
	if k == nil || k.f == nil {
		return nil
	}
	err := k.f.Close()
	k.f = nil
	return err
}

// CheckExtension queries a KVM capability (see Cap* constants). The returned
// value is KVM_CHECK_EXTENSION's result: 0 for absent, positive for present,
// or a capability-specific number (e.g. max vCPUs).
func (k *KVM) CheckExtension(capability uint32) (int, error) {
	r, err := ioctlRetry(int(k.f.Fd()), ioctlCheckExtension, uintptr(capability))
	return int(r), err
}

// VCPUMmapSize returns the number of bytes to mmap from a vCPU fd.
func (k *KVM) VCPUMmapSize() int { return k.mmapSize }

// GetSupportedCPUID returns the host KVM's supported (and KVM-emulated) CPUID
// leaves. The engine passes the list (with minor normalization) to
// KVM_SET_CPUID2 per vCPU.
func (k *KVM) GetSupportedCPUID() ([]CPUIDEntry, error) {
	c := &cpuid2{Nent: 256}
	_, err := ioctlRetry(int(k.f.Fd()), ioctlGetSupportedCPUID, uintptr(unsafe.Pointer(c)))
	runtime.KeepAlive(c)
	if err != nil {
		return nil, fmt.Errorf("KVM_GET_SUPPORTED_CPUID: %w", err)
	}
	n := int(c.Nent)
	if n > len(c.Entries) {
		return nil, fmt.Errorf("KVM_GET_SUPPORTED_CPUID returned %d entries", n)
	}
	out := make([]CPUIDEntry, n)
	copy(out, c.Entries[:n])
	return out, nil
}

// VM is an open KVM VM fd.
type VM struct {
	f        *os.File
	mmapSize int
}

// CreateVM creates a new KVM VM. The returned VM owns its file descriptor.
func (k *KVM) CreateVM() (*VM, error) {
	r, err := ioctlRetry(int(k.f.Fd()), ioctlCreateVM, 0)
	if err != nil {
		return nil, fmt.Errorf("KVM_CREATE_VM: %w", err)
	}
	return &VM{f: os.NewFile(r, "kvm-vm"), mmapSize: k.mmapSize}, nil
}

// Close releases the VM descriptor. vCPUs must be closed separately.
func (v *VM) Close() error {
	if v == nil || v.f == nil {
		return nil
	}
	err := v.f.Close()
	v.f = nil
	return err
}

// SetUserMemoryRegion establishes a guest-physical -> host-virtual memory
// mapping in the VM. userspaceAddr is the host address of the backing memory
// (must be page aligned; size must be a multiple of the page size).
func (v *VM) SetUserMemoryRegion(slot uint32, flags uint32, guestPhysAddr, size, userspaceAddr uint64) error {
	region := userspaceMemoryRegion{
		Slot:          slot,
		Flags:         flags,
		GuestPhysAddr: guestPhysAddr,
		MemorySize:    size,
		UserspaceAddr: userspaceAddr,
	}
	_, err := ioctlRetry(int(v.f.Fd()), ioctlSetUserMemoryRegion, uintptr(unsafe.Pointer(&region)))
	runtime.KeepAlive(&region)
	if err != nil {
		return fmt.Errorf("KVM_SET_USER_MEMORY_REGION slot %d: %w", slot, err)
	}
	return nil
}

// SetTSSAddress configures the guest physical TSS address used by KVM's
// emulated IRQ chip setup.
func (v *VM) SetTSSAddress(addr uint64) error {
	_, err := ioctlRetry(int(v.f.Fd()), ioctlSetTSSAddr, uintptr(addr))
	if err != nil {
		return fmt.Errorf("KVM_SET_TSS_ADDR: %w", err)
	}
	return nil
}

// SetIdentityMapAddress sets KVM's identity-map page address (optional on
// modern kernels; kept for completeness).
func (v *VM) SetIdentityMapAddress(addr uint64) error {
	a := addr
	_, err := ioctlRetry(int(v.f.Fd()), ioctlSetIdentityMapAddr, uintptr(unsafe.Pointer(&a)))
	runtime.KeepAlive(&a)
	if err != nil {
		return fmt.Errorf("KVM_SET_IDENTITY_MAP_ADDR: %w", err)
	}
	return nil
}

// CreateIRQCHIP creates the in-kernel PIC + IOAPIC + LAPIC device model.
func (v *VM) CreateIRQCHIP() error {
	if _, err := ioctlRetry(int(v.f.Fd()), ioctlCreateIRQChip, 0); err != nil {
		return fmt.Errorf("KVM_CREATE_IRQCHIP: %w", err)
	}
	return nil
}

// CreatePIT2 creates the in-kernel 8254 PIT. The speaker-dummy flag keeps
// port 0x61 accesses inside KVM.
func (v *VM) CreatePIT2() error {
	cfg := pitConfig{Flags: pitSpeakerDummy}
	if _, err := ioctlRetry(int(v.f.Fd()), ioctlCreatePIT2, uintptr(unsafe.Pointer(&cfg))); err != nil {
		return fmt.Errorf("KVM_CREATE_PIT2: %w", err)
	}
	return nil
}

// IRQLine asserts or deasserts a GSI line in the in-kernel irqchip. Device
// models use a short high pulse for edge-triggered ISA/PCI interrupts.
func (v *VM) IRQLine(gsi uint32, level uint32) error {
	l := irqLevel{IRQ: gsi, Level: level}
	_, err := ioctlRetry(int(v.f.Fd()), ioctlIRQLine, uintptr(unsafe.Pointer(&l)))
	runtime.KeepAlive(&l)
	if err != nil {
		return fmt.Errorf("KVM_IRQ_LINE gsi %d level %d: %w", gsi, level, err)
	}
	return nil
}

// VCPU is a created vCPU with its kvm_run page mapped.
type VCPU struct {
	f        *os.File
	runBytes []byte
	RunData  *RunData
}

// CreateVCPU creates vCPU id (0-based, also its initial APIC ID) and maps the
// shared kvm_run page.
func (v *VM) CreateVCPU(id uint32) (*VCPU, error) {
	r, err := ioctlRetry(int(v.f.Fd()), ioctlCreateVCPU, uintptr(id))
	if err != nil {
		return nil, fmt.Errorf("KVM_CREATE_VCPU %d: %w", id, err)
	}
	f := os.NewFile(r, fmt.Sprintf("kvm-vcpu-%d", id))
	mem, err := syscall.Mmap(int(r), 0, v.mmapSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("mmap kvm_run: %w", err)
	}
	vcpu := &VCPU{f: f, runBytes: mem}
	vcpu.RunData = (*RunData)(unsafe.Pointer(&mem[0]))
	return vcpu, nil
}

// Close unmaps the run page and closes the vCPU descriptor. The caller must
// ensure the vCPU is no longer running KVM_RUN.
func (c *VCPU) Close() error {
	if c == nil {
		return nil
	}
	var err error
	if c.runBytes != nil {
		err = syscall.Munmap(c.runBytes)
		c.runBytes = nil
		c.RunData = nil
	}
	if c.f != nil {
		if cerr := c.f.Close(); err == nil {
			err = cerr
		}
		c.f = nil
	}
	return err
}

// Run enters the guest. It intentionally does not retry EINTR: a signal
// (used for stopping a vCPU) or an immediate_exit request surfaces as an
// error to the caller's exit loop.
func (c *VCPU) Run() error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, c.f.Fd(), ioctlRun, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// RequestExit asks the kernel to make an in-progress KVM_RUN return. Setting
// immediate_exit also makes the next KVM_RUN return immediately; the caller
// should also signal the vCPU thread (as the engine does with SIGURG) to
// interrupt a KVM_RUN already sleeping in the guest.
func (c *VCPU) RequestExit() {
	if len(c.runBytes) < 4 {
		return
	}
	// bytes 0..3 are request_interrupt_window=0, immediate_exit=1, pad=0,0.
	atomic.StoreUint32((*uint32)(unsafe.Pointer(&c.runBytes[0])), 0x00000100)
}

// RunBytes returns the raw kvm_run mmap backing array, needed to reach the
// I/O data payload via io.data_offset.
func (c *VCPU) RunBytes() []byte { return c.runBytes }

// ExitReason returns the exit reason reported by the last KVM_RUN.
func (c *VCPU) ExitReason() uint32 { return c.RunData.ExitReason }

// IOPort reads an I/O exit descriptor from the run page.
func (c *VCPU) IOPort() (direction uint8, size uint8, port uint16, count uint32, dataOffset uint64) {
	d := c.RunData.Data[0]
	direction = uint8(d & 0xff)
	size = uint8((d >> 8) & 0xff)
	port = uint16((d >> 16) & 0xffff)
	count = uint32((d >> 32) & 0xffffffff)
	dataOffset = c.RunData.Data[1]
	return
}

// MMIO reads a memory-mapped I/O exit descriptor from the run page. The
// returned data slice aliases the run page (8 bytes) and must be filled by
// the caller for device reads before re-entering the guest.
func (c *VCPU) MMIO() (physAddr uint64, data []byte, length uint32, isWrite bool) {
	raw := c.runBytes[32:]
	physAddr = binary.LittleEndian.Uint64(raw[0:8])
	length = binary.LittleEndian.Uint32(raw[16:20])
	isWrite = raw[20] != 0
	data = raw[8:16]
	return
}

// GetRegs returns the current general-purpose register state.
func (c *VCPU) GetRegs() (*Regs, error) {
	regs := &Regs{}
	_, err := ioctlRetry(int(c.f.Fd()), ioctlGetRegs, uintptr(unsafe.Pointer(regs)))
	runtime.KeepAlive(regs)
	if err != nil {
		return nil, fmt.Errorf("KVM_GET_REGS: %w", err)
	}
	return regs, nil
}

// SetRegs loads general-purpose register state.
func (c *VCPU) SetRegs(regs *Regs) error {
	_, err := ioctlRetry(int(c.f.Fd()), ioctlSetRegs, uintptr(unsafe.Pointer(regs)))
	runtime.KeepAlive(regs)
	if err != nil {
		return fmt.Errorf("KVM_SET_REGS: %w", err)
	}
	return nil
}

// GetSregs returns the current special/segment register state.
func (c *VCPU) GetSregs() (*Sregs, error) {
	sregs := &Sregs{}
	_, err := ioctlRetry(int(c.f.Fd()), ioctlGetSregs, uintptr(unsafe.Pointer(sregs)))
	runtime.KeepAlive(sregs)
	if err != nil {
		return nil, fmt.Errorf("KVM_GET_SREGS: %w", err)
	}
	return sregs, nil
}

// SetSregs loads special/segment register state.
func (c *VCPU) SetSregs(sregs *Sregs) error {
	_, err := ioctlRetry(int(c.f.Fd()), ioctlSetSregs, uintptr(unsafe.Pointer(sregs)))
	runtime.KeepAlive(sregs)
	if err != nil {
		return fmt.Errorf("KVM_SET_SREGS: %w", err)
	}
	return nil
}

// SetCPUID2 installs the guest CPUID leaves for this vCPU.
func (c *VCPU) SetCPUID2(entries []CPUIDEntry) error {
	if len(entries) > 256 {
		return fmt.Errorf("too many CPUID entries: %d", len(entries))
	}
	buf := &cpuid2{Nent: uint32(len(entries))}
	copy(buf.Entries[:], entries)
	_, err := ioctlRetry(int(c.f.Fd()), ioctlSetCPUID2, uintptr(unsafe.Pointer(buf)))
	runtime.KeepAlive(buf)
	if err != nil {
		return fmt.Errorf("KVM_SET_CPUID2: %w", err)
	}
	return nil
}

// SetMSRs writes model-specific registers. KVM_SET_MSRS returns the number of
// entries accepted; a short write is reported as an error.
func (c *VCPU) SetMSRs(entries []MSREntry) error {
	buf := make([]byte, 8+16*len(entries))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(entries)))
	for i, e := range entries {
		off := 8 + i*16
		binary.LittleEndian.PutUint32(buf[off:], e.Index)
		// bits 32..63 reserved, left zero
		binary.LittleEndian.PutUint64(buf[off+8:], e.Data)
	}
	r, err := ioctlRetry(int(c.f.Fd()), ioctlSetMSRs, uintptr(unsafe.Pointer(&buf[0])))
	runtime.KeepAlive(buf)
	if err != nil {
		return fmt.Errorf("KVM_SET_MSRS: %w", err)
	}
	if int(r) != len(entries) {
		return fmt.Errorf("KVM_SET_MSRS wrote %d of %d entries", r, len(entries))
	}
	return nil
}

// GetLAPIC returns the 1024-byte local APIC register state.
func (c *VCPU) GetLAPIC() ([1024]byte, error) {
	var state [1024]byte
	_, err := ioctlRetry(int(c.f.Fd()), ioctlGetLAPIC, uintptr(unsafe.Pointer(&state[0])))
	runtime.KeepAlive(&state)
	if err != nil {
		return state, fmt.Errorf("KVM_GET_LAPIC: %w", err)
	}
	return state, nil
}

// SetLAPIC loads the 1024-byte local APIC register state.
func (c *VCPU) SetLAPIC(state []byte) error {
	if len(state) != 1024 {
		return fmt.Errorf("KVM_SET_LAPIC: invalid state length %d", len(state))
	}
	_, err := ioctlRetry(int(c.f.Fd()), ioctlSetLAPIC, uintptr(unsafe.Pointer(&state[0])))
	runtime.KeepAlive(state)
	if err != nil {
		return fmt.Errorf("KVM_SET_LAPIC: %w", err)
	}
	return nil
}

// GetMPState returns the vCPU's multiprocessing state.
func (c *VCPU) GetMPState() (uint32, error) {
	mp := MPState{}
	_, err := ioctlRetry(int(c.f.Fd()), ioctlGetMPState, uintptr(unsafe.Pointer(&mp)))
	runtime.KeepAlive(&mp)
	if err != nil {
		return 0, err
	}
	return mp.State, nil
}

// SetMPState sets the vCPU's multiprocessing state (e.g. RUNNABLE for the BSP
// if a kernel leaves it otherwise).
func (c *VCPU) SetMPState(state uint32) error {
	mp := MPState{State: state}
	_, err := ioctlRetry(int(c.f.Fd()), ioctlSetMPState, uintptr(unsafe.Pointer(&mp)))
	runtime.KeepAlive(&mp)
	if err != nil {
		return fmt.Errorf("KVM_SET_MP_STATE: %w", err)
	}
	return nil
}

// ErrUnsupported is returned by the non-Linux/non-amd64 stub.
var ErrUnsupported = errors.New("kvm is only supported on linux/amd64")
