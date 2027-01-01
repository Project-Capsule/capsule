package vmm

// CPUID masking (audit finding 32).
//
// KVM_GET_SUPPORTED_CPUID hands back the union of host and KVM-emulated
// CPUID leaves, and the engine installs it per vCPU almost verbatim. That
// includes virtualization-extension bits when the host enables them (VMX on
// Intel, SVM on AMD) and the architectural performance-monitoring leaf.
// Advertising VMX/SVM lets a guest attempt nested virtualization, expanding
// the attack surface the host kernel exposes to guest code for zero benefit
// — Capsule never runs a hypervisor inside a VM. The PMU leaf exposes perf
// MSRs the engine does not model.
//
// This file holds the masking logic on a portable entry type so it is unit
// testable on any host; machine_linux_amd64.go converts between the KVM
// struct and this one. Everything else stays truthful: masking is about not
// advertising capabilities the engine cannot provide, not about hiding the
// host model (fingerprinting is not this finding's concern).

// cpuidLeaf is a portable snapshot of one CPUID leaf (function + subleaf
// index + the four result registers).
type cpuidLeaf struct {
	Function uint32
	Index    uint32
	EAX      uint32
	EBX      uint32
	ECX      uint32
	EDX      uint32
}

// CPUID leaf/function numbers used by the mask.
const (
	cpuidFeatureInfo     uint32 = 0x1        // leaf 1: ECX bit 5 is VMX (Intel)
	cpuidExtFeatureInfo  uint32 = 0x80000001 // ECX bit 2 is SVM (AMD); ECX 23/24/27 are AMD perf-counter extensions
	cpuidArchPerfMonLeaf uint32 = 0xa        // architectural PMU leaf (already zeroed by normalizeCPUID; kept here as documentation of the policy)
)

// CPUID ECX/EDX feature bits cleared by the mask.
const (
	cpuidECXVMXBit uint32 = 1 << 5 // leaf 1 ECX.5: virtual machine extensions (Intel nested virt)
	cpuidECXSVMBit uint32 = 1 << 2 // leaf 0x80000001 ECX.2: secure virtual machine (AMD nested virt)

	// AMD extended performance-counter bits in leaf 0x80000001 ECX. They
	// advertise PMU MSR surfaces the engine does not emulate; an honest
	// guest never enables them, a curious one gains nothing by trying.
	cpuidECXPerfCoreBit uint32 = 1 << 23
	cpuidECXPerfNBBit   uint32 = 1 << 24
	cpuidECXPerfLLCBit  uint32 = 1 << 27
)

// maskCPUIDEntries returns a copy of entries with the
// virtualization-extension and performance-monitoring bits cleared.
// The PMU leaf (0xA) is zeroed outright; VMX (leaf 1 ECX.5) and SVM
// (leaf 0x80000001 ECX.2) are cleared wherever present; the AMD
// perf-counter-extension bits in leaf 0x80000001 are cleared. All other
// leaves and bits pass through unchanged.
func maskCPUIDEntries(entries []cpuidLeaf) []cpuidLeaf {
	out := make([]cpuidLeaf, len(entries))
	copy(out, entries)
	for i := range out {
		switch {
		case out[i].Function == cpuidArchPerfMonLeaf:
			out[i].EAX, out[i].EBX, out[i].ECX, out[i].EDX = 0, 0, 0, 0
		case out[i].Function == cpuidFeatureInfo && out[i].Index == 0:
			out[i].ECX &^= cpuidECXVMXBit
		case out[i].Function == cpuidExtFeatureInfo:
			out[i].ECX &^= cpuidECXSVMBit | cpuidECXPerfCoreBit | cpuidECXPerfNBBit | cpuidECXPerfLLCBit
		}
	}
	return out
}
