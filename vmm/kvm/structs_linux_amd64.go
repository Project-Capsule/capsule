//go:build linux && amd64

package kvm

// The structures below mirror the x86_64 KVM ABI in <linux/kvm.h> and
// <asm/kvm.h>. Field order and padding are significant because the ioctls
// read/write raw memory using these layouts. Adapted from
// github.com/bobuhiro11/gokvm (MIT; see vmm/LICENSE).

// Regs are the x86_64 general-purpose registers returned by KVM_GET_REGS.
type Regs struct {
	RAX    uint64
	RBX    uint64
	RCX    uint64
	RDX    uint64
	RSI    uint64
	RDI    uint64
	RSP    uint64
	RBP    uint64
	R8     uint64
	R9     uint64
	R10    uint64
	R11    uint64
	R12    uint64
	R13    uint64
	R14    uint64
	R15    uint64
	RIP    uint64
	RFLAGS uint64
}

// Segment is a decoded x86 segment register.
type Segment struct {
	Base     uint64
	Limit    uint32
	Selector uint16
	Typ      uint8
	Present  uint8
	DPL      uint8
	DB       uint8
	S        uint8
	L        uint8
	G        uint8
	AVL      uint8
	Unusable uint8
	pad      uint8
}

// Descriptor is a GDTR/IDTR table pointer.
type Descriptor struct {
	Base  uint64
	Limit uint16
	pad   [3]uint16
}

// Sregs are the x86_64 special registers returned by KVM_GET_SREGS.
type Sregs struct {
	CS, DS, ES, FS, GS, SS  Segment
	TR, LDT                 Segment
	GDT, IDT                Descriptor
	CR0, CR2, CR3, CR4, CR8 uint64
	EFER                    uint64
	APICBase                uint64
	InterruptBitmap         [4]uint64
}

// MSREntry is one model-specific register value for KVM_SET_MSRS.
type MSREntry struct {
	Index uint32
	Data  uint64
}

// CPUIDEntry is one CPUID leaf entry in the kvm_cpuid2 format. The kernel's
// struct kvm_cpuid_entry2 ends with padding[3] so each entry is 40 bytes, not
// 28; omitting it shifts every leaf after the first.
type CPUIDEntry struct {
	Function uint32
	Index    uint32
	Flags    uint32
	EAX      uint32
	EBX      uint32
	ECX      uint32
	EDX      uint32
	Padding  [3]uint32
}

// cpuid2 is the variable-length kvm_cpuid2 buffer. KVM ioctl sizes only
// describe the 8-byte header (nent + padding), while the kernel reads
// entries[] following it; the maximum supported entry count is comfortably
// below 256.
type cpuid2 struct {
	Nent    uint32
	Padding uint32
	Entries [256]CPUIDEntry
}

// userspaceMemoryRegion matches struct kvm_userspace_memory_region.
type userspaceMemoryRegion struct {
	Slot          uint32
	Flags         uint32
	GuestPhysAddr uint64
	MemorySize    uint64
	UserspaceAddr uint64
}

// irqLevel matches struct kvm_irq_level.
type irqLevel struct {
	IRQ   uint32
	Level uint32
}

// pitConfig matches struct kvm_pit_config.
type pitConfig struct {
	Flags uint32
	Pad   [15]uint32
}

// KVM_PIT_SPEAKER_DUMMY makes KVM emulate port 0x61 so guest writes to the
// PC speaker control port don't exit to userspace.
const pitSpeakerDummy = 1

// MPState matches struct kvm_mp_state.
type MPState struct {
	State uint32
}

const (
	MPStateRunnable     uint32 = 0
	MPStateInitReceived uint32 = 2
	MPStateHalted       uint32 = 3
	MPStateSipiReceived uint32 = 4
)

// RunData is the x86_64 portion of struct kvm_run mapped from the vCPU fd.
// KVM writes the exit reason and union payload here; bytes of the mapped run
// page are also accessed directly (I/O data buffer at io.data_offset).
type RunData struct {
	RequestInterruptWindow     uint8
	ImmediateExit              uint8
	Pad1                       [6]uint8
	ExitReason                 uint32
	ReadyForInterruptInjection uint8
	IfFlag                     uint8
	Flags                      uint16
	CR8                        uint64
	ApicBase                   uint64
	// Data overlays the union of exit-specific payloads (offset 32 in
	// struct kvm_run). It is 256 bytes in the kernel ABI.
	Data [32]uint64
}

// KVM exit reasons (subset used by the engine).
const (
	ExitUnknown       = 0
	ExitException     = 1
	ExitIO            = 2
	ExitHypercall     = 3
	ExitDebug         = 4
	ExitHLT           = 5
	ExitMMIO          = 6
	ExitIRQWindowOpen = 7
	ExitShutdown      = 8
	ExitFailEntry     = 9
	ExitIntr          = 10
	ExitSetTPR        = 11
	ExitTPRAccess     = 12
	ExitInternalError = 17
	ExitSystemEvent   = 24
	ExitIOAPICEOI     = 26
	ExitX86RDMSR      = 29
	ExitX86WRMSR      = 30
	ExitNotify        = 37
)

// KVM_EXIT_IO direction values.
const (
	ExitIOIn  = 0
	ExitIOOut = 1
)
