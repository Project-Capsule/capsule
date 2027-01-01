//go:build linux && amd64

// Package kvm is a minimal, pure-Go wrapper around the Linux x86_64 KVM
// userspace ABI: /dev/kvm open/create-vm/create-vcpu, guest memory slots,
// in-kernel irqchip/PIT, vCPU registers/control state, and the KVM_RUN exit
// loop data layout.
//
// The ioctl encoding helpers and register/state structure layouts in this
// package are adapted from github.com/bobuhiro11/gokvm (MIT License; see
// vmm/LICENSE), generalized for a reusable multi-VM library API and extended
// with the CPUID/MSR/LAPIC/IRQ-line operations needed by the in-process VMM.
//
// No cgo, no libc: only raw ioctl syscalls on /dev/kvm file descriptors.
package kvm

// Linux ioctl encoding for the KVM multiplexor. Matches <linux/kvm.h> on
// x86_64 (generic ioctl encoding used by all Linux architectures).
const (
	ioctlNRBits   = 8
	ioctlTypeBits = 8
	ioctlSizeBits = 14
	ioctlDirBits  = 2

	ioctlNRShift   = 0
	ioctlTypeShift = ioctlNRBits
	ioctlSizeShift = ioctlTypeShift + ioctlTypeBits
	ioctlDirShift  = ioctlSizeShift + ioctlSizeBits

	ioctlDirNone  = 0
	ioctlDirWrite = 1
	ioctlDirRead  = 2
	ioctlDirRW    = 3

	kvmIO = 0xAE
)

func ioc(dir, nr, size uintptr) uintptr {
	return ((dir & ((1 << ioctlDirBits) - 1)) << ioctlDirShift) |
		((kvmIO & ((1 << ioctlTypeBits) - 1)) << ioctlTypeShift) |
		((nr & ((1 << ioctlNRBits) - 1)) << ioctlNRShift) |
		((size & ((1 << ioctlSizeBits) - 1)) << ioctlSizeShift)
}

func iocNone(nr uintptr) uintptr            { return ioc(ioctlDirNone, nr, 0) }
func iocWrite(nr, size uintptr) uintptr     { return ioc(ioctlDirWrite, nr, size) }
func iocRead(nr, size uintptr) uintptr      { return ioc(ioctlDirRead, nr, size) }
func iocReadWrite(nr, size uintptr) uintptr { return ioc(ioctlDirRW, nr, size) }

// KVM ioctl numbers. Sizes are the base structure sizes defined by the KVM
// ABI; variable-length structures (kvm_msrs, kvm_cpuid2) use only their
// fixed header size.
var (
	ioctlGetAPIVersion     = iocNone(0x00)
	ioctlCreateVM          = iocNone(0x01)
	ioctlCheckExtension    = iocNone(0x03)
	ioctlGetVCPUMmapSize   = iocNone(0x04)
	ioctlGetSupportedCPUID = iocReadWrite(0x05, 8) // struct kvm_cpuid2 header

	ioctlCreateVCPU          = iocNone(0x41)
	ioctlSetUserMemoryRegion = iocWrite(0x46, 32) // struct kvm_userspace_memory_region
	ioctlSetTSSAddr          = iocNone(0x47)
	ioctlSetIdentityMapAddr  = iocWrite(0x48, 8)
	ioctlCreateIRQChip       = iocNone(0x60)
	ioctlIRQLine             = iocWrite(0x61, 8)  // struct kvm_irq_level
	ioctlCreatePIT2          = iocWrite(0x77, 64) // struct kvm_pit_config
	ioctlSetGSIRouting       = iocWrite(0x6a, 8)  // struct kvm_irq_routing header

	ioctlRun           = iocNone(0x80)
	ioctlGetRegs       = iocRead(0x81, 144)
	ioctlSetRegs       = iocWrite(0x82, 144)
	ioctlGetSregs      = iocRead(0x83, 312)
	ioctlSetSregs      = iocWrite(0x84, 312)
	ioctlGetMSRs       = iocReadWrite(0x88, 8) // struct kvm_msrs header
	ioctlSetMSRs       = iocWrite(0x89, 8)
	ioctlGetLAPIC      = iocRead(0x8e, 1024)
	ioctlSetLAPIC      = iocWrite(0x8f, 1024)
	ioctlSetCPUID2     = iocWrite(0x90, 8)
	ioctlGetCPUID2     = iocReadWrite(0x91, 8)
	ioctlGetMPState    = iocRead(0x98, 4)
	ioctlSetMPState    = iocWrite(0x99, 4)
	ioctlGetVCPUEvents = iocRead(0x9f, 64)
	ioctlSetVCPUEvents = iocWrite(0xa0, 64)
)

// KVM capability identifiers used by the engine.
const (
	CapIRQChip            = 0
	CapHLT                = 1
	CapUserMemory         = 3
	CapSetTSSAddr         = 4
	CapMPState            = 14
	CapNRVCPUs            = 4
	CapPIT2               = 33
	CapSetIdentityMapAddr = 37
	CapX86DisableExits    = 143
)
