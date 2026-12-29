package boot

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestE820Map(t *testing.T) {
	small := E820Map(256 << 20)
	if len(small) != 3 {
		t.Fatalf("small map len = %d, want 3: %+v", len(small), small)
	}
	if small[0].Addr != 0 || small[0].Size != SystemMemStart || small[0].Type != E820Ram {
		t.Fatalf("entry 0 = %+v", small[0])
	}
	if small[1].Addr != SystemMemStart || small[1].Size != SystemMemEnd-SystemMemStart || small[1].Type != E820Reserved {
		t.Fatalf("entry 1 = %+v", small[1])
	}
	if small[2].Addr != HimemStart || small[2].Size != (256<<20)-HimemStart || small[2].Type != E820Ram {
		t.Fatalf("entry 2 = %+v", small[2])
	}

	big := E820Map(4 << 30)
	if len(big) != 4 {
		t.Fatalf("big map len = %d, want 4: %+v", len(big), big)
	}
	if big[2].Addr != HimemStart || big[2].Size != MMIOGapStart-HimemStart {
		t.Fatalf("big low RAM entry = %+v", big[2])
	}
	if big[3].Addr != FirstAddrPast32Bits || big[3].Size != (4<<30)-MMIOGapStart {
		t.Fatalf("big high RAM entry = %+v", big[3])
	}
}

func TestBuildZeroPage(t *testing.T) {
	cmdline := "console=ttyS0 root=/dev/vda"
	zp, err := BuildZeroPage(512<<20, cmdline, RsdpAddr, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(zp) != 4096 {
		t.Fatalf("zero page len = %d", len(zp))
	}
	if got := binary.LittleEndian.Uint64(zp[0x70:]); got != RsdpAddr {
		t.Fatalf("acpi_rsdp_addr = %#x", got)
	}
	if n := zp[0x1e8]; n != 3 {
		t.Fatalf("e820_entries = %d, want 3", n)
	}
	e0 := zp[0x2d0 : 0x2d0+20]
	if binary.LittleEndian.Uint64(e0[0:]) != 0 || binary.LittleEndian.Uint64(e0[8:]) != SystemMemStart || binary.LittleEndian.Uint32(e0[16:]) != E820Ram {
		t.Fatalf("e820 entry 0 encoded wrong: %x", e0)
	}
	if got := binary.LittleEndian.Uint16(zp[0x1f1+0x0d:]); got != 0xaa55 {
		t.Fatalf("boot_flag = %#x", got)
	}
	if got := binary.LittleEndian.Uint32(zp[0x1f1+0x11:]); got != 0x53726448 {
		t.Fatalf("header magic = %#x", got)
	}
	if zp[0x1f1+0x1f] != 0xff {
		t.Fatalf("type_of_loader = %#x", zp[0x1f1+0x1f])
	}
	if got := binary.LittleEndian.Uint32(zp[0x1f1+0x37:]); got != CmdlineStart {
		t.Fatalf("cmd_line_ptr = %#x", got)
	}
	if got := binary.LittleEndian.Uint32(zp[0x1f1+0x3f:]); got != 0x01000000 {
		t.Fatalf("kernel_alignment = %#x", got)
	}
	if got := binary.LittleEndian.Uint32(zp[0x1f1+0x47:]); got != uint32(len(cmdline)+1) {
		t.Fatalf("cmdline_size = %d", got)
	}
	if _, err := BuildZeroPage(512<<20, strings.Repeat("x", CmdlineMaxSize), 0, 0, 0); err == nil {
		t.Fatalf("expected too-long cmdline error")
	}
	if _, err := BuildZeroPage(HimemStart, "x", 0, 0, 0); err == nil {
		t.Fatalf("expected too-small memory error")
	}
}

func TestBuildZeroPageInitrdFields(t *testing.T) {
	const addr, size = uint64(0x03c00000), uint64(0x00123456)
	zp, err := BuildZeroPage(512<<20, "console=ttyS0", RsdpAddr, addr, size)
	if err != nil {
		t.Fatal(err)
	}
	const hdr = 0x1f1
	if got := binary.LittleEndian.Uint32(zp[hdr+0x27:]); got != uint32(addr) {
		t.Fatalf("ramdisk_image = %#x, want %#x", got, addr)
	}
	if got := binary.LittleEndian.Uint32(zp[hdr+0x2b:]); got != uint32(size) {
		t.Fatalf("ramdisk_size = %#x, want %#x", got, size)
	}
	if got := binary.LittleEndian.Uint32(zp[hdr+0x3b:]); got == 0 {
		t.Fatalf("initrd_addr_max not set")
	}
	if _, err := BuildZeroPage(64<<20, "x", 0, uint64(64<<20), 4096); err == nil {
		t.Fatalf("expected initrd outside memory error")
	}
}

func TestBootGDTAndSegments(t *testing.T) {
	gdt := BootGDT()
	if gdt[0] != 0 {
		t.Fatalf("null descriptor = %#x", gdt[0])
	}
	if gdt[1] != 0x00af9b000000ffff {
		t.Fatalf("code descriptor = %#x, want 0x00af9b000000ffff", gdt[1])
	}
	if gdt[2] != 0x00cf93000000ffff {
		t.Fatalf("data descriptor = %#x", gdt[2])
	}
	if gdt[3] != 0x008f8b000000ffff {
		t.Fatalf("tss descriptor = %#x", gdt[3])
	}
	cs := ParseGDTEntry(gdt[1], 1)
	if cs.Selector != 0x08 || cs.Present != 1 || cs.Type != 0xb || cs.L != 1 || cs.G != 1 || cs.Limit != 0xfffff {
		t.Fatalf("code segment parsed wrong: %+v", cs)
	}
	ds := ParseGDTEntry(gdt[2], 2)
	if ds.Selector != 0x10 || ds.DB != 1 || ds.Type != 3 || ds.L != 0 {
		t.Fatalf("data segment parsed wrong: %+v", ds)
	}
	tr := ParseGDTEntry(gdt[3], 3)
	if tr.Selector != 0x18 || tr.Type != 0xb {
		t.Fatalf("tss segment parsed wrong: %+v", tr)
	}
}

func TestSetupWritesBootStructuresAndACPI(t *testing.T) {
	mem := make([]byte, 64<<20)
	cmdline := "console=ttyS0 root=/dev/vda"
	err := Setup(mem, SetupConfig{
		MemoryBytes: 64 << 20,
		Cmdline:     cmdline,
		VCPUs:       2,
		MMIODevices: []MMIODevice{
			{Base: 0xd0000000, Size: 0x1000, IRQ: 5},
			{Base: 0xd0001000, Size: 0x1000, IRQ: 6},
		},
	})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	// Cmdline placement + NUL.
	if got := string(mem[CmdlineStart : CmdlineStart+len(cmdline)]); got != cmdline {
		t.Fatalf("cmdline = %q", got)
	}
	if mem[CmdlineStart+len(cmdline)] != 0 {
		t.Fatalf("cmdline not NUL terminated")
	}
	// GDT/IDT and page tables.
	if binary.LittleEndian.Uint64(mem[BootGDTAddr+8:]) != BootGDT()[1] {
		t.Fatalf("GDT entry 1 not written")
	}
	if binary.LittleEndian.Uint64(mem[PML4Addr:]) != PDPTEAddr|0x03 {
		t.Fatalf("PML4 entry wrong")
	}
	if binary.LittleEndian.Uint64(mem[PDEAddr+511*8:]) != (511<<21)|0x83 {
		t.Fatalf("last PDE wrong")
	}

	// RSDP at fixed address, with both checksums valid.
	rsdp := mem[RsdpAddr : RsdpAddr+36]
	if string(rsdp[0:8]) != "RSD PTR " {
		t.Fatalf("RSDP signature = %q", rsdp[0:8])
	}
	if sum(rsdp[:20]) != 0 || sum(rsdp) != 0 {
		t.Fatalf("RSDP checksums invalid")
	}
	xsdtAddr := binary.LittleEndian.Uint64(rsdp[24:32])
	xsdt := mem[xsdtAddr:]
	if string(xsdt[0:4]) != "XSDT" || sum(xsdt[:int(binary.LittleEndian.Uint32(xsdt[4:8]))]) != 0 {
		t.Fatalf("XSDT invalid")
	}
	fadtAddr := binary.LittleEndian.Uint64(xsdt[36:44])
	madtAddr := binary.LittleEndian.Uint64(xsdt[44:52])
	fadt := mem[fadtAddr:]
	if string(fadt[0:4]) != "FACP" || binary.LittleEndian.Uint32(fadt[4:8]) != 276 || sum(fadt[:276]) != 0 {
		t.Fatalf("FADT invalid len=%d", binary.LittleEndian.Uint32(fadt[4:8]))
	}
	dsdtAddr := binary.LittleEndian.Uint64(fadt[140:148])
	if dsdtAddr == 0 {
		t.Fatalf("FADT X_DSDT is zero")
	}
	dsdt := mem[dsdtAddr:]
	if string(dsdt[:4]) != "DSDT" || sum(dsdt[:int(binary.LittleEndian.Uint32(dsdt[4:8]))]) != 0 {
		t.Fatalf("DSDT checksum/signature invalid")
	}
	dsdtText := string(dsdt[:int(binary.LittleEndian.Uint32(dsdt[4:8]))])
	if !strings.Contains(dsdtText, "LNRO0005") || !strings.Contains(dsdtText, "V000") || !strings.Contains(dsdtText, "V001") {
		t.Fatalf("DSDT missing virtio-mmio AML devices")
	}
	// PNP0501 is encoded as a compressed EISA ID DWord: 0c 41 d0 05 01.
	if !strings.Contains(dsdtText, string([]byte{0x0c, 0x41, 0xd0, 0x05, 0x01})) {
		t.Fatalf("DSDT missing serial devices")
	}

	madt := mem[madtAddr:]
	madtLen := binary.LittleEndian.Uint32(madt[4:8])
	if string(madt[:4]) != "APIC" || sum(madt[:madtLen]) != 0 {
		t.Fatalf("MADT invalid")
	}
	// 44-byte header + IOAPIC (12) + 2 LocalAPIC (8 each) = 72.
	if madtLen != 44+12+2*8 {
		t.Fatalf("MADT length = %d, want 72", madtLen)
	}
	if binary.LittleEndian.Uint32(madt[36:40]) != apicBaseAddr {
		t.Fatalf("MADT lapic addr wrong")
	}
	if binary.LittleEndian.Uint32(madt[44+4:]) != ioapicAddr {
		t.Fatalf("MADT IOAPIC addr wrong")
	}
}

func sum(b []byte) byte {
	var s byte
	for _, x := range b {
		s += x
	}
	return s
}

func TestAMLEisaIDAndResourceTemplate(t *testing.T) {
	got := amlEISAID("PNP0501")
	want := []byte{0x0c, 0x41, 0xd0, 0x05, 0x01}
	if string(got) != string(want) {
		t.Fatalf("amlEISAID = %x, want %x", got, want)
	}
	// Memory32Fixed + Interrupt resource template checksums/existence.
	dev := amlVirtioMMIODevice(MMIODevice{Base: 0xd0000000, Size: 0x1000, IRQ: 5})
	if len(dev) == 0 || dev[0] != 0x5b || dev[1] != 0x82 {
		t.Fatalf("AML device header wrong: %x", dev)
	}
	// ResourceTemplate byte layout for Memory32Fixed(0xd0000000, 0x1000) +
	// Interrupt(5): BufferOp(0x11), PkgLength(26), BytePrefix(0x0a),
	// size(23), Memory32Fixed tag(0x86 0x09 0x00 0x01), base LE, length LE,
	// Interrupt(0x89 0x06 0x00 0x03 0x01 irq LE), EndTag(0x79 0x00).
	rt := amlResourceTemplate(amlMemory32Fixed(0xd0000000, 0x1000), amlInterrupt(5))
	wantPrefix := []byte{0x11, 0x1a, 0x0a, 0x17, 0x86, 0x09, 0x00, 0x01, 0x00, 0x00, 0x00, 0xd0, 0x00, 0x10, 0x00, 0x00}
	if string(rt[:len(wantPrefix)]) != string(wantPrefix) {
		t.Fatalf("resource template prefix = %x, want %x", rt[:len(wantPrefix)], wantPrefix)
	}
	if rt[len(rt)-2] != 0x79 || rt[len(rt)-1] != 0x00 {
		t.Fatalf("resource template missing EndTag: %x", rt[len(rt)-2:])
	}
}

func TestLoadKernelELF(t *testing.T) {
	// Hand-build a minimal ELF64 x86_64 image with one PT_LOAD segment.
	ehdr := make([]byte, 64)
	copy(ehdr[0:4], []byte{0x7f, 'E', 'L', 'F'})
	ehdr[4] = 2                                      // ELFCLASS64
	ehdr[5] = 1                                      // little endian
	ehdr[6] = 1                                      // version
	binary.LittleEndian.PutUint16(ehdr[16:], 2)      // ET_EXEC
	binary.LittleEndian.PutUint16(ehdr[18:], 62)     // EM_X86_64
	binary.LittleEndian.PutUint32(ehdr[20:], 1)      // version
	binary.LittleEndian.PutUint64(ehdr[24:], 0x1000) // entry
	binary.LittleEndian.PutUint64(ehdr[32:], 64)     // phoff
	binary.LittleEndian.PutUint16(ehdr[52:], 64)     // ehsize
	binary.LittleEndian.PutUint16(ehdr[54:], 56)     // phentsize
	binary.LittleEndian.PutUint16(ehdr[56:], 1)      // phnum
	phdr := make([]byte, 56)
	binary.LittleEndian.PutUint32(phdr[0:], 1)       // PT_LOAD
	binary.LittleEndian.PutUint32(phdr[4:], 5)       // R+X
	binary.LittleEndian.PutUint64(phdr[8:], 120)     // offset
	binary.LittleEndian.PutUint64(phdr[16:], 0x1000) // vaddr
	binary.LittleEndian.PutUint64(phdr[24:], 0x2000) // paddr
	binary.LittleEndian.PutUint64(phdr[32:], 4)      // filesz
	binary.LittleEndian.PutUint64(phdr[40:], 8)      // memsz
	binary.LittleEndian.PutUint64(phdr[48:], 0x1000) // align
	image := append(append(ehdr, phdr...), make([]byte, 120-64-56)...)
	image = append(image, []byte("CODE")...)

	mem := make([]byte, 0x4000)
	for i := 0x2000; i < 0x2008; i++ {
		mem[i] = 0xee
	}
	entry, err := LoadKernelBytes(image, mem)
	if err != nil {
		t.Fatalf("LoadKernelBytes: %v", err)
	}
	if entry != 0x1000 {
		t.Fatalf("entry = %#x", entry)
	}
	if string(mem[0x2000:0x2004]) != "CODE" {
		t.Fatalf("segment data = %q", mem[0x2000:0x2004])
	}
	for _, b := range mem[0x2004:0x2008] {
		if b != 0 {
			t.Fatalf("BSS not zeroed: %x", mem[0x2004:0x2008])
		}
	}
	if _, err := LoadKernelBytes([]byte("not an elf"), mem); err == nil {
		t.Fatalf("expected error for non-ELF kernel")
	}
}
