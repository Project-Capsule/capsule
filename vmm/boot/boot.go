// Package boot implements the x86_64 Linux boot protocol pieces needed to
// start an uncompressed vmlinux ELF image under KVM: the boot_params "zero
// page", E820 memory map, command line placement, initial GDT/IDT/long-mode
// page tables, and the minimal ACPI tables (RSDP/XSDT/FADT/MADT/DSDT with
// AML) required by kernels built without CONFIG_X86_MPPARSE or
// CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES. The layouts follow the Linux x86 boot
// ABI/ACPI specification and reference VMM behavior noted in vmm/LICENSE.
//
// Everything in this package is pure Go and operates on a byte slice
// representing guest physical memory (at least the low region covering all
// boot structures and the loaded kernel image). It has no dependency on the
// KVM layer and is unit-testable on any host.
package boot

import (
	"encoding/binary"
	"fmt"
)

// Fixed guest physical addresses from the Linux x86_64 boot protocol and the
// traditional PC memory layout. These mirror the constants used by KVM
// microVM implementations that boot an ELF vmlinux directly in long mode.
const (
	// ZeroPageStart is where the 4 KiB boot_params ("zeropage") lives.
	ZeroPageStart = 0x7000
	// BootStackPointer is the initial RSP/RBP handed to the kernel.
	BootStackPointer = 0x8ff0
	// CmdlineStart is where the kernel command line string is copied.
	CmdlineStart = 0x20000
	// CmdlineMaxSize bounds the command line including the trailing NUL.
	CmdlineMaxSize = 2048
	// HimemStart is the first byte of conventional "high" RAM.
	HimemStart = 0x100000
	// BootGDTAddr and BootIDTAddr are the initial descriptor tables.
	BootGDTAddr = 0x500
	BootIDTAddr = 0x520
	// BootGDTLimit is sizeof(4 GDT entries) - 1.
	BootGDTLimit = 0x1f
	// BootIDTLimit is sizeof(uint64) - 1 (a minimal empty IDT slot).
	BootIDTLimit = 0x7
	// PML4Addr/PDPTEAddr/PDEAddr are the initial identity page tables
	// covering the first 1 GiB with 2 MiB pages.
	PML4Addr  = 0x9000
	PDPTEAddr = 0xa000
	PDEAddr   = 0xb000
	// SystemMemStart..SystemMemEnd is the MMIO/BIOS data region reserved in
	// E820 for ACPI tables and other firmware data (the traditional EBDA
	// through VGA hole).
	SystemMemStart = 0x9fc00
	SystemMemEnd   = 0xe0000
	// RsdpAddr is where the ACPI RSDP is written. Kept at the fixed legacy
	// search address; boot_params.acpi_rsdp_addr also points here.
	RsdpAddr = 0xe0000
	// MMIOGapStart is the start of the 768 MiB MMIO hole at the top of the
	// 32-bit address space (4 GiB - 768 MiB). Virtio-mmio devices live
	// starting here, and guest RAM above this point resumes at 4 GiB.
	MMIOGapStart = 0xd0000000
	// FirstAddrPast32Bits is where RAM resumes after the MMIO hole.
	FirstAddrPast32Bits = 1 << 32

	// E820 RAM / reserved entry types.
	E820Ram      = 1
	E820Reserved = 2
)

// SetupConfig describes the platform shape written into guest memory.
type SetupConfig struct {
	// MemoryBytes is the total guest RAM size (including any high region
	// above the MMIO gap). Used to synthesize the E820 map.
	MemoryBytes uint64
	// Cmdline is the kernel command line (without trailing NUL).
	Cmdline string
	// VCPUs is the number of Local APIC entries emitted in MADT/ACPI.
	VCPUs int
	// MMIODevices describes virtio-mmio devices so the DSDT can advertise
	// their address ranges and interrupts to the kernel.
	MMIODevices []MMIODevice
	// InitrdAddr/InitrdSize describe an optional initramfs image already
	// placed in guest physical memory. They populate the boot_params
	// ramdisk_image/ramdisk_size fields; zero disables initramfs delivery.
	InitrdAddr uint64
	InitrdSize uint64
}

// MMIODevice describes one virtio-mmio device for ACPI AML generation.
type MMIODevice struct {
	Base uint64
	Size uint64
	IRQ  uint32
}

// E820Entry is one entry of the legacy E820 memory map.
type E820Entry struct {
	Addr uint64
	Size uint64
	Type uint32
}

// E820Map returns the E820 layout for memoryBytes of RAM, matching the layout
// used by the platform: low RAM below the EBDA, a reserved firmware region
// used for ACPI tables, RAM from 1 MiB up to the MMIO hole, and (for larger
// machines) RAM resuming at 4 GiB.
func E820Map(memoryBytes uint64) []E820Entry {
	entries := []E820Entry{
		{Addr: 0, Size: SystemMemStart, Type: E820Ram},
		{Addr: SystemMemStart, Size: SystemMemEnd - SystemMemStart, Type: E820Reserved},
	}
	lowEnd := memoryBytes
	if lowEnd > MMIOGapStart {
		lowEnd = MMIOGapStart
	}
	if lowEnd > HimemStart {
		entries = append(entries, E820Entry{
			Addr: HimemStart,
			Size: lowEnd - HimemStart,
			Type: E820Ram,
		})
	}
	if memoryBytes > MMIOGapStart {
		high := memoryBytes - MMIOGapStart
		entries = append(entries, E820Entry{
			Addr: FirstAddrPast32Bits,
			Size: high,
			Type: E820Ram,
		})
	}
	return entries
}

// BuildZeroPage constructs the 4 KiB boot_params structure. It fills only the
// fields the Linux x86_64 entry path needs when booted directly as an ELF
// image: E820 map, command-line pointer/size, ACPI RSDP address, boot magic
// and loader type.
func BuildZeroPage(memoryBytes uint64, cmdline string, acpiRSDP uint64, initrdAddr, initrdSize uint64) ([]byte, error) {
	if len(cmdline) >= CmdlineMaxSize {
		return nil, fmt.Errorf("kernel cmdline too long: %d bytes (max %d)", len(cmdline), CmdlineMaxSize-1)
	}
	if memoryBytes <= HimemStart {
		return nil, fmt.Errorf("guest memory %d bytes is too small (need > %d)", memoryBytes, HimemStart)
	}
	if initrdSize > 0 && (initrdAddr == 0 || initrdAddr+initrdSize < initrdAddr || initrdAddr+initrdSize > memoryBytes) {
		return nil, fmt.Errorf("initrd [%#x, %#x) outside guest memory %#x", initrdAddr, initrdAddr+initrdSize, memoryBytes)
	}
	if initrdSize > 0xffffffff || initrdAddr > 0xffffffff {
		return nil, fmt.Errorf("initrd [%#x, %#x) exceeds 32-bit boot protocol limits", initrdAddr, initrdSize)
	}
	params := make([]byte, 4096)

	// acpi_rsdp_addr (u64 at 0x70).
	binary.LittleEndian.PutUint64(params[0x70:], acpiRSDP)

	// E820 table pointer is fixed at 0x2d0 in struct boot_params.
	entries := E820Map(memoryBytes)
	if len(entries) > 128 {
		return nil, fmt.Errorf("too many E820 entries: %d", len(entries))
	}
	params[0x1e8] = byte(len(entries))
	for i, e := range entries {
		off := 0x2d0 + i*20
		binary.LittleEndian.PutUint64(params[off:], e.Addr)
		binary.LittleEndian.PutUint64(params[off+8:], e.Size)
		binary.LittleEndian.PutUint32(params[off+16:], e.Type)
	}

	// setup_header starts at 0x1f1.
	const hdr = 0x1f1
	binary.LittleEndian.PutUint16(params[hdr+0x0d:], 0xaa55) // boot_flag
	binary.LittleEndian.PutUint32(params[hdr+0x11:], 0x53726448)
	params[hdr+0x1f] = 0xff // type_of_loader = "other"
	binary.LittleEndian.PutUint32(params[hdr+0x37:], CmdlineStart)
	binary.LittleEndian.PutUint32(params[hdr+0x3b:], 0x37ffffff) // initrd_addr_max
	binary.LittleEndian.PutUint32(params[hdr+0x3f:], 0x01000000) // kernel_alignment = 16 MiB
	binary.LittleEndian.PutUint32(params[hdr+0x47:], uint32(len(cmdline)+1))
	// ramdisk_image / ramdisk_size (setup_header offsets 0x27 / 0x2b).
	binary.LittleEndian.PutUint32(params[hdr+0x27:], uint32(initrdAddr))
	binary.LittleEndian.PutUint32(params[hdr+0x2b:], uint32(initrdSize))
	return params, nil
}

// Setup writes all platform structures into guest memory: the zeropage,
// command line, GDT/IDT, initial page tables and ACPI tables.
//
// mem must contain the low guest RAM region starting at physical address 0.
// It may be smaller than cfg.MemoryBytes when guest memory extends past the
// MMIO hole; every structure touched here lives below 1 MiB.
func Setup(mem []byte, cfg SetupConfig) error {
	if cfg.VCPUs < 1 || cfg.VCPUs > 32 {
		return fmt.Errorf("invalid vcpu count %d", cfg.VCPUs)
	}
	if len(mem) < int(HimemStart) {
		return fmt.Errorf("guest low memory %d bytes is too small", len(mem))
	}
	if len(mem) < CmdlineStart+CmdlineMaxSize {
		return fmt.Errorf("guest low memory %d bytes cannot hold cmdline area", len(mem))
	}
	if len(cfg.Cmdline)+1 > CmdlineMaxSize {
		return fmt.Errorf("kernel cmdline too long: %d bytes (max %d)", len(cfg.Cmdline), CmdlineMaxSize-1)
	}

	zp, err := BuildZeroPage(cfg.MemoryBytes, cfg.Cmdline, RsdpAddr, cfg.InitrdAddr, cfg.InitrdSize)
	if err != nil {
		return err
	}
	copy(mem[ZeroPageStart:ZeroPageStart+len(zp)], zp)

	// Command line string with trailing NUL.
	clear(mem[CmdlineStart : CmdlineStart+CmdlineMaxSize])
	copy(mem[CmdlineStart:], cfg.Cmdline)
	mem[CmdlineStart+len(cfg.Cmdline)] = 0

	if err := writeDescriptorTables(mem); err != nil {
		return err
	}
	if err := writePageTables(mem); err != nil {
		return err
	}
	if err := writeACPI(mem, cfg); err != nil {
		return err
	}
	return nil
}

// gdtEntry packs a standard x86 GDT descriptor, matching the bit layout used
// by the Linux boot protocol reference implementations.
func gdtEntry(flags uint16, base uint32, limit uint32) uint64 {
	return (uint64(base&0xff000000) << (56 - 24)) |
		(uint64(flags&0x0000f0ff) << 40) |
		(uint64(limit&0x000f0000) << (48 - 16)) |
		(uint64(base&0x00ffffff) << 16) |
		uint64(limit&0x0000ffff)
}

// BootGDT returns the four boot GDT descriptors: null, 64-bit code, flat data,
// and TSS.
func BootGDT() [4]uint64 {
	return [4]uint64{
		gdtEntry(0, 0, 0),            // null
		gdtEntry(0xa09b, 0, 0xfffff), // code: present, DPL0, code/read, L=1, G=1
		gdtEntry(0xc093, 0, 0xfffff), // data: present, DPL0, rw, DB=1, G=1
		gdtEntry(0x808b, 0, 0xfffff), // TSS: present, busy 64-bit TSS, G=1
	}
}

// SegmentInfo is the decoded form of a GDT descriptor, suitable for filling
// an x86 KVM segment register structure.
type SegmentInfo struct {
	Base     uint64
	Limit    uint32
	Selector uint16
	Type     uint8
	Present  uint8
	DPL      uint8
	DB       uint8
	S        uint8
	L        uint8
	G        uint8
	AVL      uint8
	Unusable uint8
}

// ParseGDTEntry decodes a GDT descriptor as if it were loaded from a table at
// index tableIndex (selector = index*8).
func ParseGDTEntry(entry uint64, tableIndex uint8) SegmentInfo {
	base := uint64((((entry) & 0xFF00000000000000) >> 32) |
		(((entry) & 0x000000FF00000000) >> 16) |
		(((entry) & 0x00000000FFFF0000) >> 16))
	limit := uint32((((entry) & 0x000F000000000000) >> 32) | (entry & 0xFFFF))
	get := func(mask uint64, shift uint8) uint8 { return uint8((entry & mask) >> shift) }
	seg := SegmentInfo{
		Base:     base,
		Limit:    limit,
		Selector: uint16(tableIndex) * 8,
		G:        get(0x0080000000000000, 55),
		DB:       get(0x0040000000000000, 54),
		L:        get(0x0020000000000000, 53),
		AVL:      get(0x0010000000000000, 52),
		Present:  get(0x0000800000000000, 47),
		DPL:      get(0x0000600000000000, 45),
		S:        get(0x0000100000000000, 44),
		Type:     get(0x00000F0000000000, 40),
	}
	if seg.Present == 0 {
		seg.Unusable = 1
	}
	return seg
}

func writeDescriptorTables(mem []byte) error {
	if len(mem) < BootIDTAddr+8 {
		return fmt.Errorf("guest memory too small for boot tables")
	}
	gdt := BootGDT()
	for i, e := range gdt {
		off := BootGDTAddr + i*8
		binary.LittleEndian.PutUint64(mem[off:], e)
	}
	// Minimal IDT entry: one zeroed 8-byte slot, matching the reference
	// boot protocol setup (limit = 7).
	for i := 0; i < 8; i++ {
		mem[BootIDTAddr+i] = 0
	}
	return nil
}

func writePageTables(mem []byte) error {
	if len(mem) < PDEAddr+512*8 {
		return fmt.Errorf("guest memory too small for page tables")
	}
	clear(mem[PML4Addr : PDEAddr+512*8])
	// PML4[0] -> PDPTE, PDPTE[0] -> PDE, both present + writable.
	binary.LittleEndian.PutUint64(mem[PML4Addr:], PDPTEAddr|0x03)
	binary.LittleEndian.PutUint64(mem[PDPTEAddr:], PDEAddr|0x03)
	// 512 2 MiB pages identity-map the first 1 GiB.
	for i := uint64(0); i < 512; i++ {
		entry := (i << 21) | 0x83 // present | writable | PS (2 MiB page)
		binary.LittleEndian.PutUint64(mem[PDEAddr+i*8:], entry)
	}
	return nil
}
