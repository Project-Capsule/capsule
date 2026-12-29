package boot

import (
	"encoding/binary"
	"fmt"
	"math/bits"
)

// ACPI identities. Generic neutral identifiers keep the tables vendor
// agnostic; Linux does not depend on any specific OEM string.
const (
	acpiOEMID       = "VMMVMM" // 6 bytes
	acpiCreatorID   = "VMM "   // 4 bytes
	acpiOEMRevision = 1
	acpiCreatorRev  = 1
	apicBaseAddr    = 0xfee00000
	ioapicAddr      = 0xfec00000
)

// acpiAllocator hands out byte-granular addresses in the reserved firmware
// region [SystemMemStart, RsdpAddr) where the E820 map marks memory reserved.
type acpiTableAllocator struct {
	next uint64
	end  uint64
}

func newTableAllocator() *acpiTableAllocator {
	return &acpiTableAllocator{next: SystemMemStart, end: RsdpAddr}
}

func (a *acpiTableAllocator) alloc(size int) (uint64, error) {
	addr := a.next
	if addr+uint64(size) > a.end {
		return 0, fmt.Errorf("ACPI tables exceed reserved firmware region")
	}
	a.next += uint64(size)
	return addr, nil
}

// acpiChecksum returns the two's-complement checksum byte that makes the sum
// of data + checksum equal zero.
func acpiChecksum(data []byte) byte {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return byte(0 - sum)
}

// sdtHeader builds a 36-byte System Description Table header. checksum is
// left zero; callers patch it after the full table body is assembled.
func sdtHeader(signature string, length int, revision uint8, oemTableID string) []byte {
	h := make([]byte, 36)
	copy(h[0:4], signature)
	binary.LittleEndian.PutUint32(h[4:], uint32(length))
	h[8] = revision
	copy(h[10:16], acpiOEMID)
	copy(h[16:24], padRight(oemTableID, 8))
	binary.LittleEndian.PutUint32(h[24:], acpiOEMRevision)
	copy(h[28:32], acpiCreatorID)
	binary.LittleEndian.PutUint32(h[32:], acpiCreatorRev)
	return h
}

func padRight(s string, n int) []byte {
	b := make([]byte, n)
	copy(b, s)
	for i := len(s); i < n; i++ {
		b[i] = ' '
	}
	return b
}

// fixChecksumAndSum sets the ACPI table checksum at offset 9 to make the
// total sum zero.
func fixChecksumAndSum(t []byte, checksumOffset int) {
	t[checksumOffset] = 0
	t[checksumOffset] = acpiChecksum(t)
}

func buildDSDT(devices []MMIODevice) []byte {
	var aml []byte
	for _, d := range devices {
		aml = append(aml, amlVirtioMMIODevice(d)...)
	}
	aml = append(aml, amlLegacyDevices()...)
	header := sdtHeader("DSDT", 36+len(aml), 2, "VMMDSDT")
	table := append(header, aml...)
	fixChecksumAndSum(table, 9)
	return table
}

func buildFADT(dsdtAddr uint64) []byte {
	const size = 276
	t := make([]byte, size)
	copy(t, sdtHeader("FACP", size, 6, "VMMFADT"))
	// FADT minor version 5 (ACPI 6.5), at offset 131.
	t[131] = 5
	// X_DSDT pointer at offset 140.
	binary.LittleEndian.PutUint64(t[140:], dsdtAddr)
	// IA-PC boot architecture flags at offset 109: VGA not present,
	// MSI not present, PCI ASPM not supported.
	binary.LittleEndian.PutUint16(t[109:], uint16(1<<2|1<<3|1<<4))
	// Fixed feature flags at offset 112: HW-reduced ACPI, no power button,
	// no sleep button.
	binary.LittleEndian.PutUint32(t[112:], uint32(1<<20|1<<4|1<<5))
	// Hypervisor vendor ID at offset 268 (informational).
	copy(t[268:276], "GENERIC ")
	fixChecksumAndSum(t, 9)
	return t
}

func buildMADT(vcpus int) []byte {
	entriesLen := 12 + vcpus*8
	size := 44 + entriesLen
	t := make([]byte, size)
	copy(t, sdtHeader("APIC", size, 6, "VMMMADT"))
	binary.LittleEndian.PutUint32(t[36:], apicBaseAddr)
	// flags at 40 = 0 (PCAT_COMPAT clear: 8259 PICs present but dual-8259
	// routing not used).
	off := 44
	// IOAPIC entry (type 1, length 12).
	t[off] = 1
	t[off+1] = 12
	t[off+2] = 0 // IOAPIC ID
	t[off+3] = 0
	binary.LittleEndian.PutUint32(t[off+4:], ioapicAddr)
	binary.LittleEndian.PutUint32(t[off+8:], 0) // GSI base
	off += 12
	// Local APIC entries (type 0, length 8).
	for i := 0; i < vcpus; i++ {
		t[off] = 0
		t[off+1] = 8
		t[off+2] = byte(i)                          // processor UID
		t[off+3] = byte(i)                          // APIC ID
		binary.LittleEndian.PutUint32(t[off+4:], 1) // enabled
		off += 8
	}
	fixChecksumAndSum(t, 9)
	return t
}

func buildXSDT(fadtAddr, madtAddr uint64) []byte {
	size := 36 + 16
	t := make([]byte, size)
	copy(t, sdtHeader("XSDT", size, 1, "VMMXSDT"))
	binary.LittleEndian.PutUint64(t[36:], fadtAddr)
	binary.LittleEndian.PutUint64(t[44:], madtAddr)
	fixChecksumAndSum(t, 9)
	return t
}

func buildRSDP(xsdtAddr uint64) []byte {
	t := make([]byte, 36)
	copy(t[0:8], "RSD PTR ")
	copy(t[9:15], acpiOEMID)
	t[15] = 2 // ACPI revision 2 (has XSDT + extended checksum)
	// rsdt_addr at 16 stays 0.
	binary.LittleEndian.PutUint32(t[20:], 36)
	binary.LittleEndian.PutUint64(t[24:], xsdtAddr)
	// checksum over first 20 bytes at offset 8.
	t[8] = 0
	t[8] = acpiChecksum(t[0:20])
	// extended checksum over all 36 bytes at offset 32.
	t[32] = 0
	t[32] = acpiChecksum(t)
	return t
}

// writeACPI lays out DSDT, FADT, MADT, XSDT in the reserved firmware region
// and writes the RSDP at RsdpAddr.
func writeACPI(mem []byte, cfg SetupConfig) error {
	if len(mem) < RsdpAddr+36 {
		return fmt.Errorf("guest low memory too small for RSDP")
	}
	alloc := newTableAllocator()

	dsdt := buildDSDT(cfg.MMIODevices)
	dsdtAddr, err := alloc.alloc(len(dsdt))
	if err != nil {
		return err
	}
	copy(mem[dsdtAddr:], dsdt)

	fadt := buildFADT(dsdtAddr)
	fadtAddr, err := alloc.alloc(len(fadt))
	if err != nil {
		return err
	}
	copy(mem[fadtAddr:], fadt)

	madt := buildMADT(cfg.VCPUs)
	madtAddr, err := alloc.alloc(len(madt))
	if err != nil {
		return err
	}
	copy(mem[madtAddr:], madt)

	xsdt := buildXSDT(fadtAddr, madtAddr)
	xsdtAddr, err := alloc.alloc(len(xsdt))
	if err != nil {
		return err
	}
	copy(mem[xsdtAddr:], xsdt)

	rsdp := buildRSDP(xsdtAddr)
	copy(mem[RsdpAddr:], rsdp)
	return nil
}

// --- tiny AML encoder ------------------------------------------------------
//
// The DSL below emits only the handful of AML opcodes needed for a static
// DSDT: Device/Name/ResourceTemplate/Memory32Fixed/Interrupt/IO and a single
// constant _STA method. PkgLength encoding and descriptor byte layouts follow
// the ACPI 6.x specification (and match the AML emitted by reference VMMs).

func amlPkgLength(dataLen int, includeSelf bool) []byte {
	lengthLen := 1
	switch {
	case dataLen < (1<<6)-1:
		lengthLen = 1
	case dataLen < (1<<12)-2:
		lengthLen = 2
	case dataLen < (1<<20)-3:
		lengthLen = 3
	default:
		lengthLen = 4
	}
	length := dataLen
	if includeSelf {
		length += lengthLen
	}
	switch lengthLen {
	case 1:
		return []byte{byte(length)}
	case 2:
		return []byte{byte(1<<6) | byte(length&0xf), byte(length >> 4)}
	case 3:
		return []byte{byte(2<<6) | byte(length&0xf), byte((length >> 4) & 0xff), byte((length >> 12) & 0xff)}
	default:
		return []byte{byte(3<<6) | byte(length&0xf), byte((length >> 4) & 0xff), byte((length >> 12) & 0xff), byte((length >> 20) & 0xff)}
	}
}

func amlNamePath(parts ...string) []byte {
	var out []byte
	switch len(parts) {
	case 0:
		return nil
	case 1:
	case 2:
		out = append(out, 0x2e) // DualNamePrefix
	default:
		out = append(out, 0x2f, byte(len(parts)))
	}
	for _, p := range parts {
		name := padRight(p, 4)
		out = append(out, name[:4]...)
	}
	return out
}

func amlString(s string) []byte {
	out := make([]byte, 0, len(s)+2)
	out = append(out, 0x0d)
	out = append(out, s...)
	out = append(out, 0)
	return out
}

func amlEISAID(id string) []byte {
	if len(id) != 7 {
		return []byte{0x0c, 0, 0, 0, 0}
	}
	// Encode the compressed EISA PNP ID into a DWord and write it little
	// endian, matching the ACPI alternate string encoding.
	v := uint32(id[0]-0x40)<<26 | uint32(id[1]-0x40)<<21 | uint32(id[2]-0x40)<<16
	nibble := func(c byte) uint32 {
		switch {
		case c >= '0' && c <= '9':
			return uint32(c - '0')
		case c >= 'A' && c <= 'F':
			return uint32(c-'A') + 10
		case c >= 'a' && c <= 'f':
			return uint32(c-'a') + 10
		}
		return 0
	}
	v |= nibble(id[3]) << 12
	v |= nibble(id[4]) << 8
	v |= nibble(id[5]) << 4
	v |= nibble(id[6])
	v = bits.ReverseBytes32(v)
	out := []byte{0x0c}
	buf := make([]byte, 4)
	binary.LittleEndian.PutUint32(buf, v)
	return append(out, buf...)
}

// amlInteger encodes an AML integer constant. Values <= 0xff use BytePrefix
// (matching reference output), then Word/DWord prefixes.
func amlInteger(v uint64) []byte {
	switch {
	case v <= 0xff:
		return []byte{0x0a, byte(v)}
	case v <= 0xffff:
		b := make([]byte, 3)
		b[0] = 0x0b
		binary.LittleEndian.PutUint16(b[1:], uint16(v))
		return b
	case v <= 0xffffffff:
		b := make([]byte, 5)
		b[0] = 0x0c
		binary.LittleEndian.PutUint32(b[1:], uint32(v))
		return b
	default:
		b := make([]byte, 9)
		b[0] = 0x0e
		binary.LittleEndian.PutUint64(b[1:], v)
		return b
	}
}

func amlName(name string, value []byte) []byte {
	out := []byte{0x08} // NameOp
	out = append(out, amlNamePath(name)...)
	out = append(out, value...)
	return out
}

func amlDevice(pathParts []string, children ...[]byte) []byte {
	tmp := amlNamePath(pathParts...)
	for _, c := range children {
		tmp = append(tmp, c...)
	}
	out := []byte{0x5b, 0x82} // ExtOpPrefix, DeviceOp
	out = append(out, amlPkgLength(len(tmp), true)...)
	return append(out, tmp...)
}

func amlMethod(name string, args uint8, serialized bool, body ...[]byte) []byte {
	tmp := amlNamePath(name)
	flags := (args & 0x7)
	if serialized {
		flags |= 1 << 3
	}
	tmp = append(tmp, flags)
	for _, b := range body {
		tmp = append(tmp, b...)
	}
	out := []byte{0x14} // MethodOp
	out = append(out, amlPkgLength(len(tmp), true)...)
	return append(out, tmp...)
}

// amlBuffer wraps raw resource template data in BufferOp (0x11).
func amlBuffer(data []byte) []byte {
	tmp := append([]byte{}, data...)
	// BufferSize is a TermArg integer; amlInteger already emits the proper
	// BytePrefix/WordPrefix encoding.
	sizeBytes := amlInteger(uint64(len(tmp)))
	tmp = append(sizeBytes, tmp...)
	out := []byte{0x11}
	out = append(out, amlPkgLength(len(tmp), true)...)
	return append(out, tmp...)
}

func amlResourceTemplate(resources ...[]byte) []byte {
	var data []byte
	for _, r := range resources {
		data = append(data, r...)
	}
	data = append(data, 0x79, 0x00) // EndTag + valid checksum byte
	return amlBuffer(data)
}

func amlMemory32Fixed(base, length uint32) []byte {
	out := []byte{0x86, 0x09, 0x00, 0x01} // Memory32Fixed, length 9, read/write
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b[0:], base)
	binary.LittleEndian.PutUint32(b[4:], length)
	return append(out, b...)
}

func amlInterrupt(irq uint32) []byte {
	out := []byte{0x89, 0x06, 0x00, 0x03, 0x01} // Extended IRQ, len 6, consumer+edge, count 1
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, irq)
	return append(out, b...)
}

func amlIO(base uint16, length uint8) []byte {
	out := []byte{0x47, 0x01} // IO descriptor, decode16
	b := make([]byte, 4)
	binary.LittleEndian.PutUint16(b[0:], base)
	binary.LittleEndian.PutUint16(b[2:], base)
	out = append(out, b...)
	out = append(out, 1, length) // alignment 1, length
	return out
}

// amlVirtioMMIODevice emits:
//
//	Device (V000) {
//	  Name (_HID, "LNRO0005")
//	  Name (_UID, 0)
//	  Name (_CCA, 1)
//	  Name (_CRS, ResourceTemplate () {
//	    Memory32Fixed (ReadWrite, base, len)
//	    Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive) { irq }
//	  })
//	}
//
// The device name and UID are derived from (irq - 5), matching reference
// ordering where the first MMIO device gets _UID 0 / IRQ 5.
func amlVirtioMMIODevice(d MMIODevice) []byte {
	devID := byte(0)
	if d.IRQ >= 5 {
		devID = byte(d.IRQ - 5)
	}
	name := fmt.Sprintf("V%03d", devID)
	return amlDevice([]string{name},
		amlName("_HID", amlString("LNRO0005")),
		amlName("_UID", amlInteger(uint64(devID))),
		amlName("_CCA", []byte{0x01}), // One
		amlName("_CRS", amlResourceTemplate(
			amlMemory32Fixed(uint32(d.Base), uint32(d.Size)),
			amlInterrupt(d.IRQ),
		)),
	)
}

// amlLegacyDevices emits COM1-4 (16550 UARTs sharing IRQs 4 and 3) and the
// PS/2 controller so Linux's 8250 and i8042 drivers bind through ACPI without
// probing unrelated legacy ports.
func amlLegacyDevices() []byte {
	comAddrs := [4]uint16{0x3f8, 0x2f8, 0x3e8, 0x2e8}
	comIRQs := [4]uint32{4, 3, 4, 3}
	var out []byte
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("COM%d", i+1)
		dn := fmt.Sprintf("COM%d", i+1)
		dev := amlDevice([]string{"_SB_", name},
			amlName("_HID", amlEISAID("PNP0501")),
			amlName("_UID", amlInteger(uint64(i))),
			amlName("_DDN", amlString(dn)),
			amlName("_CRS", amlResourceTemplate(
				amlInterrupt(comIRQs[i]),
				amlIO(comAddrs[i], 0x08),
			)),
		)
		out = append(out, dev...)
	}
	ps2 := amlDevice([]string{"_SB_", "PS2_"},
		amlName("_HID", amlEISAID("PNP0303")),
		amlMethod("_STA", 0, false, []byte{0xa4, 0x0a, 0x0f}), // Return (0x0f)
		amlName("_CRS", amlResourceTemplate(
			amlIO(0x60, 1),
			amlIO(0x64, 1),
			amlInterrupt(1),
		)),
	)
	return append(out, ps2...)
}
