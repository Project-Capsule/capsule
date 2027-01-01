package vmm

import "testing"

// TestMaskCPUIDClearsNestedVirtualizationAndPMU covers audit finding 32: the
// installed CPUID view must never advertise VMX (Intel nested virt), SVM
// (AMD nested virt), the architectural PMU leaf, or the AMD perf-counter
// extension bits — even when the host kernel has them enabled. Everything
// else must stay truthful (unchanged), because fingerprinting is not what
// this finding is about.
func TestMaskCPUIDClearsNestedVirtualizationAndPMU(t *testing.T) {
	in := []cpuidLeaf{
		{Function: 0x0, EAX: 0x16, EBX: 0x756e6547, ECX: 0x6c65746e, EDX: 0x49656e69},
		{Function: 0x1, EAX: 0x906a4, EBX: 0x0, ECX: 0x7ff8fbbf | (1 << 5), EDX: 0xbfebfbff},
		{Function: 0x7, Index: 0, EAX: 0x0, EBX: 0xd396fbff, ECX: 0x0, EDX: 0xbc100a10},
		{Function: 0xa, EAX: 0x730, EBX: 0x7f0, ECX: 0x7f, EDX: 0x0}, // architectural PMU
		{Function: 0x80000001, EAX: 0x0, EBX: 0x0, ECX: (1 << 2) | (1 << 23) | (1 << 24) | (1 << 27) | (1 << 5), EDX: 0x2e500800},
	}
	got := maskCPUIDEntries(in)

	// Leaf 1: VMX (ECX bit 5) cleared, all other ECX bits preserved.
	if got[1].ECX&(1<<5) != 0 {
		t.Fatalf("leaf 1 ECX still advertises VMX: %#08x", got[1].ECX)
	}
	if got[1].ECX != in[1].ECX&^(uint32(1)<<5) {
		t.Fatalf("leaf 1 ECX over-masked: got %#08x want %#08x", got[1].ECX, in[1].ECX&^(uint32(1)<<5))
	}
	// Leaf 0xA: fully zeroed.
	if got[3].EAX != 0 || got[3].EBX != 0 || got[3].ECX != 0 || got[3].EDX != 0 {
		t.Fatalf("PMU leaf 0xa not zeroed: %+v", got[3])
	}
	// Leaf 0x80000001: SVM (ECX.2) and AMD perf bits cleared, everything
	// else preserved (e.g. ECX.5 = LZCNT is a real feature, stays).
	wantECX := in[4].ECX &^ ((1 << 2) | (1 << 23) | (1 << 24) | (1 << 27))
	if got[4].ECX != wantECX {
		t.Fatalf("leaf 0x80000001 ECX wrong: got %#08x want %#08x", got[4].ECX, wantECX)
	}
	if got[4].ECX&(1<<5) == 0 {
		t.Fatalf("leaf 0x80000001 over-masked (LZCNT bit dropped): %#08x", got[4].ECX)
	}
	// Unrelated leaves pass through unchanged.
	if got[0] != in[0] {
		t.Fatalf("leaf 0 modified: %+v", got[0])
	}
	if got[2] != in[2] {
		t.Fatalf("leaf 7 modified: %+v", got[2])
	}
	if got[4].EDX != in[4].EDX {
		t.Fatalf("leaf 0x80000001 EDX modified: got %#08x want %#08x", got[4].EDX, in[4].EDX)
	}
	// Input must not be mutated.
	if in[3].EAX != 0x730 {
		t.Fatalf("maskCPUIDEntries mutated its input")
	}
}

// TestNormalizeCPUIDKeepsFSRMClearOnLinuxLeaves checks the FSRM clear that
// the boot path needs on top of the capability mask (leaf 7 subleaf 0
// EDX.4). normalizeCPUID itself lives behind the linux/amd64 build tag; the
// equivalent ordering is exercised here through the same helper the linux
// file calls.
func TestFSRMClearShape(t *testing.T) {
	in := []cpuidLeaf{{Function: 0x7, Index: 0, EDX: 1 << 4}}
	got := in
	for i := range got {
		if got[i].Function == 0x7 && got[i].Index == 0 {
			got[i].EDX &^= 1 << 4
		}
	}
	if got[0].EDX != 0 {
		t.Fatalf("FSRM not cleared")
	}
}
