//go:build linux && amd64

package kvm

import (
	"testing"
	"unsafe"
)

func TestIoctlNumbersAndStructSizes(t *testing.T) {
	if got := iocNone(0x00); got != 0xAE00 {
		t.Fatalf("KVM_GET_API_VERSION = %#x", got)
	}
	if got := ioctlCreateVM; got != 0xAE01 {
		t.Fatalf("KVM_CREATE_VM = %#x", got)
	}
	if got := ioctlGetSupportedCPUID; got != 0xC008AE05 {
		t.Fatalf("KVM_GET_SUPPORTED_CPUID = %#x", got)
	}
	if got := ioctlCreateVCPU; got != 0xAE41 {
		t.Fatalf("KVM_CREATE_VCPU = %#x", got)
	}
	if got := ioctlSetUserMemoryRegion; got != 0x4020AE46 {
		t.Fatalf("KVM_SET_USER_MEMORY_REGION = %#x", got)
	}
	if got := ioctlSetTSSAddr; got != 0xAE47 {
		t.Fatalf("KVM_SET_TSS_ADDR = %#x", got)
	}
	if got := ioctlCreateIRQChip; got != 0xAE60 {
		t.Fatalf("KVM_CREATE_IRQCHIP = %#x", got)
	}
	if got := ioctlIRQLine; got != 0x4008AE61 {
		t.Fatalf("KVM_IRQ_LINE = %#x", got)
	}
	if got := ioctlCreatePIT2; got != 0x4040AE77 {
		t.Fatalf("KVM_CREATE_PIT2 = %#x", got)
	}
	if got := ioctlRun; got != 0xAE80 {
		t.Fatalf("KVM_RUN = %#x", got)
	}
	if got := ioctlGetRegs; got != 0x4090AE81 {
		t.Fatalf("KVM_GET_REGS = %#x", got)
	}
	if got := ioctlGetSregs; got != 0x8138AE83 {
		t.Fatalf("KVM_GET_SREGS = %#x", got)
	}
	if got := ioctlGetMSRs; got != 0xC008AE88 {
		t.Fatalf("KVM_GET_MSRS = %#x", got)
	}
	if got := ioctlSetMSRs; got != 0x4008AE89 {
		t.Fatalf("KVM_SET_MSRS = %#x", got)
	}
	if got := ioctlGetLAPIC; got != 0x8400AE8E {
		t.Fatalf("KVM_GET_LAPIC = %#x", got)
	}
	if got := ioctlSetLAPIC; got != 0x4400AE8F {
		t.Fatalf("KVM_SET_LAPIC = %#x", got)
	}
	if got := ioctlSetCPUID2; got != 0x4008AE90 {
		t.Fatalf("KVM_SET_CPUID2 = %#x", got)
	}
	if got := ioctlGetMPState; got != 0x8004AE98 {
		t.Fatalf("KVM_GET_MP_STATE = %#x", got)
	}
	if got := ioctlSetMPState; got != 0x4004AE99 {
		t.Fatalf("KVM_SET_MP_STATE = %#x", got)
	}

	if sz := unsafe.Sizeof(Regs{}); sz != 144 {
		t.Fatalf("sizeof(Regs) = %d, want 144", sz)
	}
	if sz := unsafe.Sizeof(Sregs{}); sz != 312 {
		t.Fatalf("sizeof(Sregs) = %d, want 312", sz)
	}
	if sz := unsafe.Sizeof(Segment{}); sz != 24 {
		t.Fatalf("sizeof(Segment) = %d, want 24", sz)
	}
	if sz := unsafe.Sizeof(Descriptor{}); sz != 16 {
		t.Fatalf("sizeof(Descriptor) = %d, want 16", sz)
	}
	if sz := unsafe.Sizeof(RunData{}); sz != 288 {
		t.Fatalf("sizeof(RunData) = %d, want 288", sz)
	}
	if sz := unsafe.Sizeof(userspaceMemoryRegion{}); sz != 32 {
		t.Fatalf("sizeof(userspaceMemoryRegion) = %d, want 32", sz)
	}
}
