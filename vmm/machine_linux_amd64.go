//go:build linux && amd64

package vmm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	engineboot "github.com/geekgonecrazy/capsule/vmm/boot"
	"github.com/geekgonecrazy/capsule/vmm/kvm"
	"github.com/geekgonecrazy/capsule/vmm/uart"
	"github.com/geekgonecrazy/capsule/vmm/virtio"
)

// Fixed x86 layout constants used by the machine.
const (
	tssAddress     uint64 = 0xfffbd000
	mmioBaseAddr   uint64 = 0xd0000000
	mmioDeviceSize uint64 = 0x1000
	irqBase        uint32 = 5
	blkGetSize64          = 0x80081272
)

// guestMemory implements virtio.Memory over a contiguous backing byte slice,
// translating guest physical addresses around the 768 MiB MMIO hole at the
// top of the 32-bit address space (RAM above 0xd0000000 resumes at 4 GiB).
type guestMemory struct {
	data    []byte
	lowSize uint64
	total   uint64
}

func (g *guestMemory) hostOffset(addr, length uint64) (uint64, error) {
	if length == 0 {
		if addr > g.total && addr < engineboot.FirstAddrPast32Bits {
			return 0, nil
		}
		return 0, nil
	}
	if addr < g.lowSize {
		if length > g.lowSize-addr {
			return 0, fmt.Errorf("guest access [%#x, %#x) crosses MMIO hole", addr, addr+length)
		}
		return addr, nil
	}
	if addr >= engineboot.FirstAddrPast32Bits {
		off := g.lowSize + (addr - engineboot.FirstAddrPast32Bits)
		if off > g.total || length > g.total-off {
			return 0, fmt.Errorf("guest access [%#x, %#x) beyond RAM %#x", addr, addr+length, g.total)
		}
		return off, nil
	}
	return 0, fmt.Errorf("guest access [%#x, %#x) inside MMIO hole", addr, addr+length)
}

func (g *guestMemory) Read(addr uint64, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	off, err := g.hostOffset(addr, uint64(len(p)))
	if err != nil {
		return err
	}
	copy(p, g.data[off:off+uint64(len(p))])
	return nil
}

func (g *guestMemory) Write(addr uint64, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	off, err := g.hostOffset(addr, uint64(len(p)))
	if err != nil {
		return err
	}
	copy(g.data[off:off+uint64(len(p))], p)
	return nil
}

// Validate reports whether [addr, addr+length) is accessible guest RAM,
// without copying anything. Devices use it as a pre-flight check before
// allocating buffers sized by guest-supplied descriptor lengths
// (virtio.Memory; finding 15).
func (g *guestMemory) Validate(addr uint64, length uint64) error {
	_, err := g.hostOffset(addr, length)
	return err
}

type vcpuHandle struct {
	k   *kvm.VCPU
	id  int
	tid atomic.Int32
	// idleRounds counts consecutive ExitHLT/ExitIntr exits with no
	// intervening work, driving the host-CPU backoff in vcpuIdleBackoff.
	idleRounds int
}

type mmioDevice struct {
	base uint64
	t    *virtio.Transport
}

// probeKVMMaxVCPUs asks KVM for its per-VM vCPU limit (KVM_CAP_NR_VCPUS) so
// admission control can reject a VM wider than the hypervisor allows
// (finding 13). Returns 0 when /dev/kvm is not openable or the capability is
// absent — admission then falls back to the host CPU count.
func probeKVMMaxVCPUs() int {
	k, err := kvm.Open("")
	if err != nil {
		return 0
	}
	defer k.Close()
	n, err := k.CheckExtension(kvm.CapNRVCPUs)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func init() { kvmMaxVCPUsProbe = probeKVMMaxVCPUs }

// Machine is a single in-process KVM microVM.
type Machine struct {
	cfg Config

	// lifecycle owns the idle→starting→running→stopping→stopped/failed
	// state machine (finding 30). Running/Wait/Shutdown/Start all consult
	// it; the vCPU run loops poll its lock-free stop mirror.
	*lifecycle

	mu sync.Mutex

	// vmPtr is the KVM VM fd holder read from IRQ-raising device
	// callbacks (pulseIRQ) without the state mutex. It is nilled before
	// the fd is closed so a racing device IRQ can never touch a closed or
	// reused descriptor (finding 31).
	vmPtr atomic.Pointer[kvm.VM]

	kvm      *kvm.KVM
	vm       *kvm.VM
	mem      []byte
	guestMem *guestMemory
	vcpus    []*vcpuHandle

	transports []*mmioDevice
	blockDevs  []*virtio.BlockDevice
	netDev     *virtio.NetDevice
	vsockDev   *virtio.VsockDevice
	ninePs     []*virtio.NinePDevice
	virtioFS   []*virtio.VirtioFSDevice
	uarts      [4]*uart.UART
	serialSink *uart.AsyncWriter

	pioMu     sync.Mutex
	cmosIndex byte

	vcpuWG    sync.WaitGroup
	closeOnce sync.Once

	// helperPtr holds the parent-side helper-process runtime in helper
	// exec mode (nil in in-process mode). Atomic because Shutdown (any
	// goroutine) and the spawning Start goroutine touch it concurrently.
	helperPtr atomic.Pointer[helperRuntime]
}

// New validates cfg and returns a Machine that is ready to Start.
func New(cfg Config) (*Machine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Machine{cfg: cfg, lifecycle: newLifecycle()}, nil
}

// Start allocates guest memory and devices, constructs the boot environment,
// configures every vCPU, and launches the vCPU run loops. It returns once the
// vCPUs are running (guest boot progress is observed through the serial log
// and the guest vsock agent).
//
// Lifecycle contract (finding 30): a concurrent Start is rejected, a
// Shutdown/Stop that arrives while setup is in flight aborts the setup and
// tears the machine down, and a failed setup is terminal — the Machine
// cannot be started again and the caller must create a new one.
//
// In ExecModeHelper the same lifecycle guards apply, but setup produces a
// handoff bundle and the VM runs in a per-VM unprivileged child process
// (see vmm/helper; the jailer replacement). sockDir is where the per-VM
// vsock-bridge unix socket is created.
func (m *Machine) Start(sockDir string) error {
	if err := m.beginStart(); err != nil {
		return err
	}

	if m.cfg.ExecMode == ExecModeHelper {
		// Helper mode: privileged setup + spawn + handoff. The lifecycle
		// state is driven by the control loop from here.
		if err := m.startHelper(sockDir); err != nil {
			// A failed spawn is terminal (same contract as a failed
			// in-process setup: the caller creates a new Machine).
			m.setupFailed(err)
			return err
		}
		return nil
	}

	err := m.setup()
	if m.setupAborted() {
		// A stop was requested while setup ran: abandon it and finish the
		// teardown the requester already asked for.
		m.closeResources()
		m.finishStopped(errStopDuringSetup)
		if err == nil {
			err = errStopDuringSetup
		}
		return err
	}
	if err != nil {
		m.closeResources()
		m.setupFailed(err)
		return err
	}
	if !m.setupSucceeded() {
		// A stop was requested between the last setup abort check and
		// here. Nothing has run yet; close what setup built.
		m.closeResources()
		m.finishStopped(errStopDuringSetup)
		return errStopDuringSetup
	}

	m.vcpuWG.Add(len(m.vcpus))
	for _, v := range m.vcpus {
		go m.runVCPU(v)
	}
	go m.finalize()
	return nil
}

// setupCheckAbort is called between the long steps of setup so a stop
// requested during boot aborts promptly instead of completing the VM.
func (m *Machine) setupCheckAbort() error {
	if m.stopRequested() {
		return errStopDuringSetup
	}
	return nil
}

func (m *Machine) setup() error {
	k, err := kvm.Open("")
	if err != nil {
		return fmt.Errorf("vmm: open kvm: %w", err)
	}
	m.kvm = k

	vm, err := k.CreateVM()
	if err != nil {
		return err
	}
	m.vm = vm
	m.vmPtr.Store(vm)
	if err := vm.SetTSSAddress(tssAddress); err != nil {
		return err
	}
	if err := vm.CreateIRQCHIP(); err != nil {
		return err
	}
	if err := vm.CreatePIT2(); err != nil {
		return err
	}
	if err := m.setupCheckAbort(); err != nil {
		return err
	}

	total := m.cfg.MemoryMiB << 20
	mem, err := unix.Mmap(-1, 0, int(total), unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_NORESERVE)
	if err != nil {
		return fmt.Errorf("vmm: allocate %d MiB guest memory: %w", m.cfg.MemoryMiB, err)
	}
	m.mem = mem	// Guest RAM contains every VM's secrets and TLS-key-adjacent memory in the
	// capsuled address space. MADV_DONTFORK keeps it out of forked children
	// (capsuled forks ip/iptables/containerd etc.), and MADV_DONTDUMP keeps it
	// out of any core dump. Best-effort: older kernels may return EINVAL for
	// DONTDUMP; log and continue rather than failing the VM.
	for _, adv := range []int{unix.MADV_DONTFORK, unix.MADV_DONTDUMP} {
		if merr := unix.Madvise(mem, adv); merr != nil {
			if errors.Is(merr, unix.EINVAL) {
				slog.Warn("vmm: guest memory madvise unsupported", "advice", adv, "err", merr)
			} else {
				slog.Warn("vmm: guest memory madvise failed", "advice", adv, "err", merr)
			}
		}
	}
	lowSize := total
	if lowSize > engineboot.MMIOGapStart {
		lowSize = engineboot.MMIOGapStart
	}
	highSize := total - lowSize
	m.guestMem = &guestMemory{data: mem, lowSize: lowSize, total: total}
	if err := m.setupCheckAbort(); err != nil {
		return err
	}

	baseAddr := uintptr(unsafe.Pointer(&mem[0]))
	if err := vm.SetUserMemoryRegion(0, 0, 0, lowSize, uint64(baseAddr)); err != nil {
		return err
	}
	if highSize > 0 {
		if err := vm.SetUserMemoryRegion(1, 0, engineboot.FirstAddrPast32Bits, highSize,
			uint64(baseAddr+uintptr(lowSize))); err != nil {
			return err
		}
	}

	// Build virtio-mmio devices in a deterministic order: block devices
	// first (so /dev/vda, /dev/vdb, ... follow config order), then net,
	// vsock, and finally any 9p directory shares.
	var mmioForACPI []engineboot.MMIODevice
	addDevice := func(dev virtio.Device) {
		idx := len(m.transports)
		gsi := irqBase + uint32(idx)
		base := mmioBaseAddr + uint64(idx)*mmioDeviceSize
		t := virtio.NewTransport(dev, func() { m.pulseIRQ(gsi) })
		m.transports = append(m.transports, &mmioDevice{base: base, t: t})
		mmioForACPI = append(mmioForACPI, engineboot.MMIODevice{Base: base, Size: mmioDeviceSize, IRQ: gsi})
	}

	for _, b := range m.cfg.BlockDevices {
		f, size, err := openBlockDevice(b)
		if err != nil {
			return fmt.Errorf("vmm: block device %s: %w", b.Path, err)
		}
		bd := virtio.NewBlockDevice(f, size, b.ReadOnly, m.guestMem)
		m.blockDevs = append(m.blockDevs, bd)
		addDevice(bd)
	}

	if m.cfg.TapName != "" {
		hw, err := net.ParseMAC(m.cfg.MAC)
		if err != nil || len(hw) != 6 {
			return fmt.Errorf("vmm: invalid MAC %q", m.cfg.MAC)
		}
		var mac [6]byte
		copy(mac[:], hw)
		tap, err := virtio.OpenTAP(m.cfg.TapName)
		if err != nil {
			return fmt.Errorf("vmm: open tap %s: %w", m.cfg.TapName, err)
		}
		m.netDev = virtio.NewNetDevice(m.guestMem, tap, mac)
		m.netDev.SetPanicHandler(func(err error) { m.requestStop(err) })
		addDevice(m.netDev)
	}

	cid := m.cfg.VsockGuestCID
	if cid == 0 {
		cid = virtio.VsockGuestCID
	}
	m.vsockDev = virtio.NewVsockDevice(m.guestMem, cid)
	m.vsockDev.SetPanicHandler(func(err error) { m.requestStop(err) })
	addDevice(m.vsockDev)

	for _, sh := range m.cfg.Shares {
		if err := m.setupCheckAbort(); err != nil {
			return err
		}
		if sh.Transport == ShareVirtioFS {
			vf := virtio.NewVirtioFSDevice(m.guestMem, sh.Tag, sh.Path, sh.MaxBytes, sh.MaxInodes)
			m.virtioFS = append(m.virtioFS, vf)
			addDevice(vf)
			continue
		}
		np := virtio.NewNinePDevice(m.guestMem, sh.Tag, sh.Path, sh.MaxBytes, sh.MaxInodes)
		np.SetPanicHandler(func(err error) { m.requestStop(err) })
		m.ninePs = append(m.ninePs, np)
		addDevice(np)
	}

	// Load the kernel and optional initramfs, then write boot structures/ACPI
	// tables into low RAM. The initramfs is placed just below the top of low
	// RAM (2 MiB aligned) so it never overlaps the kernel's PT_LOAD segments.
	lowMem := mem[:lowSize]
	if err := m.setupCheckAbort(); err != nil {
		return err
	}
	kinfo, err := engineboot.LoadKernelFileInfo(m.cfg.KernelPath, lowMem)
	if err != nil {
		return fmt.Errorf("vmm: load kernel %s: %w", m.cfg.KernelPath, err)
	}
	var initrdAddr, initrdSize uint64
	if m.cfg.InitrdPath != "" {
		data, rerr := os.ReadFile(m.cfg.InitrdPath)
		if rerr != nil {
			return fmt.Errorf("vmm: read initrd %s: %w", m.cfg.InitrdPath, rerr)
		}
		if len(data) > 0 {
			sz := uint64(len(data))
			if sz >= lowSize {
				return fmt.Errorf("vmm: initrd %d bytes does not fit in %d bytes low RAM", sz, lowSize)
			}
			addr := (lowSize - sz) &^ ((1 << 21) - 1)
			if addr < kinfo.MaxAddr || addr < engineboot.HimemStart {
				return fmt.Errorf("vmm: initrd at %#x overlaps kernel (ends %#x) or below 1 MiB", addr, kinfo.MaxAddr)
			}
			copy(mem[addr:addr+sz], data)
			initrdAddr, initrdSize = addr, sz
		}
	}
	if err := engineboot.Setup(lowMem, engineboot.SetupConfig{
		MemoryBytes: total,
		Cmdline:     m.cfg.Cmdline,
		VCPUs:       m.cfg.VCPUs,
		MMIODevices: mmioForACPI,
		InitrdAddr:  initrdAddr,
		InitrdSize:  initrdSize,
	}); err != nil {
		return fmt.Errorf("vmm: boot setup: %w", err)
	}

	// Serial ports: COM1 tees to the configured sink, COM2..4 are sinks so
	// the guest's 8250 driver can probe all four ACPI-described UARTs.
	serialOut := m.cfg.Serial
	if serialOut == nil {
		serialOut = io.Discard
	} else {
		// UART PIO writes run synchronously on the vCPU thread under pioMu.
		// Route the configured sink through a bounded async queue so a guest
		// console flood never blocks PIO on file I/O and costs bounded work;
		// chunks are dropped when the queue is full (diagnostics are
		// best-effort).
		//
		// When the sink is a real file (the normal case) it is additionally
		// wrapped with the rolling size cap (CappedWriter): without it a
		// guest `yes > /dev/ttyS0` would fill the /run tmpfs (audit finding
		// 12). The wrapping lives HERE — engine setup, not the driver — so
		// both execution modes get the identical guarantee, including the
		// helper child writing to its handed-off serial fd.
		capped := io.Writer(serialOut)
		if f, ok := serialOut.(*os.File); ok {
			capped = uart.NewCappedWriter(f, uart.SerialLogLimit)
		}
		sink := uart.NewAsyncWriter(capped)
		m.serialSink = sink
		serialOut = sink
	}
	m.uarts[0] = uart.New(serialOut, func() { m.pulseIRQ(4) })
	m.uarts[1] = uart.New(io.Discard, func() { m.pulseIRQ(3) })
	m.uarts[2] = uart.New(io.Discard, func() { m.pulseIRQ(4) })
	m.uarts[3] = uart.New(io.Discard, func() { m.pulseIRQ(3) })

	supported, err := k.GetSupportedCPUID()
	if err != nil {
		return err
	}
	cpuid := normalizeCPUID(supported)

	entry := kinfo.Entry
	gdt := engineboot.BootGDT()
	for i := 0; i < m.cfg.VCPUs; i++ {
		if err := m.setupCheckAbort(); err != nil {
			return err
		}
		vc, err := vm.CreateVCPU(uint32(i))
		if err != nil {
			return err
		}
		vh := &vcpuHandle{k: vc, id: i}
		m.vcpus = append(m.vcpus, vh)
		if err := configureVCPU(vc, entry, cpuid, gdt); err != nil {
			return fmt.Errorf("vmm: configure vcpu %d: %w", i, err)
		}
	}
	return nil
}

// normalizeCPUID applies the CPUID cleanups the boot path needs:
//   - disable the architectural PMU leaf and clear the virtualization
//     extension bits (VMX/SVM, AMD perf-counter extensions) so nested
//     virtualization and the PMU are never advertised even when the host
//     kernel enables them (audit finding 32; logic in cpuid_mask.go);
//   - clear FSRM (fast short rep movsb) for compatibility with older host
//     models.
//
// Everything else passes through truthfully: this is capability masking, not
// host-model hiding.
func normalizeCPUID(entries []kvm.CPUIDEntry) []kvm.CPUIDEntry {
	portable := make([]cpuidLeaf, len(entries))
	for i, e := range entries {
		portable[i] = cpuidLeaf{Function: e.Function, Index: e.Index, EAX: e.EAX, EBX: e.EBX, ECX: e.ECX, EDX: e.EDX}
	}
	// FSRM clear (leaf 7 subleaf 0 EDX.4) on top of the capability mask.
	masked := maskCPUIDEntries(portable)
	for i := range masked {
		if masked[i].Function == 0x7 && masked[i].Index == 0 {
			masked[i].EDX &^= 1 << 4
		}
	}
	out := make([]kvm.CPUIDEntry, len(masked))
	for i, e := range masked {
		out[i] = kvm.CPUIDEntry{Function: e.Function, Index: e.Index, EAX: e.EAX, EBX: e.EBX, ECX: e.ECX, EDX: e.EDX}
	}
	return out
}

func configureVCPU(vc *kvm.VCPU, entry uint64, cpuid []kvm.CPUIDEntry, gdt [4]uint64) error {
	if err := vc.SetCPUID2(cpuid); err != nil {
		return err
	}
	msrs := []kvm.MSREntry{
		{Index: 0x174},          // IA32_SYSENTER_CS
		{Index: 0x175},          // IA32_SYSENTER_ESP
		{Index: 0x176},          // IA32_SYSENTER_EIP
		{Index: 0xc0000081},     // STAR
		{Index: 0xc0000082},     // LSTAR
		{Index: 0xc0000083},     // CSTAR
		{Index: 0xc0000084},     // SYSCALL_MASK
		{Index: 0xc0000102},     // KERNEL_GS_BASE
		{Index: 0x10},           // IA32_TSC
		{Index: 0x1a0, Data: 1}, // IA32_MISC_ENABLE (fast strings)
	}
	if err := vc.SetMSRs(msrs); err != nil {
		return err
	}
	regs := &kvm.Regs{
		RFLAGS: 2,
		RIP:    entry,
		RSP:    engineboot.BootStackPointer,
		RBP:    engineboot.BootStackPointer,
		RSI:    engineboot.ZeroPageStart,
	}
	if err := vc.SetRegs(regs); err != nil {
		return err
	}
	sregs, err := vc.GetSregs()
	if err != nil {
		return err
	}
	seg := func(info engineboot.SegmentInfo) kvm.Segment {
		return kvm.Segment{
			Base:     info.Base,
			Limit:    info.Limit,
			Selector: info.Selector,
			Typ:      info.Type,
			Present:  info.Present,
			DPL:      info.DPL,
			DB:       info.DB,
			S:        info.S,
			L:        info.L,
			G:        info.G,
			AVL:      info.AVL,
			Unusable: info.Unusable,
		}
	}
	sregs.CS = seg(engineboot.ParseGDTEntry(gdt[1], 1))
	data := seg(engineboot.ParseGDTEntry(gdt[2], 2))
	sregs.DS, sregs.ES, sregs.FS, sregs.GS, sregs.SS = data, data, data, data, data
	sregs.TR = seg(engineboot.ParseGDTEntry(gdt[3], 3))
	sregs.GDT = kvm.Descriptor{Base: engineboot.BootGDTAddr, Limit: engineboot.BootGDTLimit}
	sregs.IDT = kvm.Descriptor{Base: engineboot.BootIDTAddr, Limit: engineboot.BootIDTLimit}

	// 64-bit long mode with identity page tables written by boot.Setup.
	sregs.CR0 |= 1              // PE
	sregs.EFER |= 0x100 | 0x400 // LME | LMA
	sregs.CR3 = engineboot.PML4Addr
	sregs.CR4 |= 0x20       // PAE
	sregs.CR0 |= 0x80000000 // PG
	if err := vc.SetSregs(sregs); err != nil {
		return err
	}

	// Configure LAPIC LINT0=ExtINT, LINT1=NMI (as expected by the boot CPU).
	lapic, err := vc.GetLAPIC()
	if err != nil {
		return err
	}
	setAPICReg(&lapic, 0x350, 7) // APIC_LVT0 = EXTINT
	setAPICReg(&lapic, 0x360, 4) // APIC_LVT1 = NMI
	return vc.SetLAPIC(lapic[:])
}

func setAPICReg(lapic *[1024]byte, offset int, mode uint32) {
	v := uint32(lapic[offset]) | uint32(lapic[offset+1])<<8 |
		uint32(lapic[offset+2])<<16 | uint32(lapic[offset+3])<<24
	v = (v &^ 0x700) | (mode << 8)
	lapic[offset] = byte(v)
	lapic[offset+1] = byte(v >> 8)
	lapic[offset+2] = byte(v >> 16)
	lapic[offset+3] = byte(v >> 24)
}

func openBlockDevice(b BlockDevice) (*os.File, uint64, error) {
	flags := os.O_RDWR
	if b.ReadOnly {
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(b.Path, flags, 0)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	var size uint64
	if st.Mode().IsRegular() && st.Size() > 0 {
		size = uint64(st.Size())
	} else {
		// Block devices report a 0-length stat; ask the kernel.
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(blkGetSize64), uintptr(unsafe.Pointer(&size)))
		if errno != 0 {
			f.Close()
			return nil, 0, fmt.Errorf("BLKGETSIZE64: %w", errno)
		}
	}
	if size == 0 {
		f.Close()
		return nil, 0, fmt.Errorf("device has zero size")
	}
	return f, size, nil
}

// pulseIRQ raises and lowers a GSI. It is called from device goroutines and
// vCPU exit handling, so it must never touch the VM fd after teardown starts
// (finding 31): the pointer is nil'd before the fd is closed, and a stop in
// progress short-circuits the call entirely.
func (m *Machine) pulseIRQ(gsi uint32) {
	if m.stopRequested() {
		return
	}
	vm := m.vmPtr.Load()
	if vm == nil {
		return
	}
	_ = vm.IRQLine(gsi, 1)
	_ = vm.IRQLine(gsi, 0)
}

func (m *Machine) runVCPU(v *vcpuHandle) {
	defer m.vcpuWG.Done()
	// A device handler runs synchronously on this vCPU goroutine for
	// MMIO/PIO exits. A panic there used to escape to the Go runtime and kill
	// capsuled (PID 1) — one VM taking down every workload on the box. Convert
	// it into a per-VM stop with the stack logged. Stopgap until the per-VM
	// helper process isolates the whole VMM.
	defer func() {
		if r := recover(); r != nil {
			slog.Error("vmm: recovered vcpu panic",
				"vcpu", v.id, "panic", r, "stack", string(debug.Stack()))
			m.requestStop(fmt.Errorf("vmm: vcpu %d panic: %v", v.id, r))
		}
	}()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	v.tid.Store(int32(unix.Gettid()))
	defer v.tid.Store(0)

	for {
		if m.stopRequested() {
			return
		}
		err := v.k.Run()
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
				if m.stopRequested() {
					return
				}
				continue
			}
			if m.stopRequested() {
				return
			}
			m.requestStop(fmt.Errorf("vmm: KVM_RUN: %w", err))
			return
		}
		if m.stopRequested() {
			return
		}
		switch reason := v.k.ExitReason(); reason {
		case kvm.ExitHLT, kvm.ExitIntr:
			// A guest that hlt/spins with interrupts masked surfaces these
			// exits in a tight loop; continue immediately for responsiveness,
			// but back off so one misbehaving guest cannot pin a host core
			// at 100% (audit low-sev ExitHLT/ExitIntr spin). The backoff is
			// deliberately conservative: the first rounds are pure continues
			// so interrupt-driven wakeups stay latency-free. Any non-idle
			// exit resets the consecutive counter below.
			v.idleRounds++
			vcpuIdleBackoff(v.idleRounds)
			continue
		case kvm.ExitIO:
			if err := m.handleIO(v.k); err != nil {
				m.requestStop(err)
				return
			}
		case kvm.ExitMMIO:
			m.handleMMIO(v.k)
		case kvm.ExitShutdown:
			m.requestStop(errors.New("vmm: guest shutdown"))
			return
		case kvm.ExitSystemEvent:
			typ := uint32(v.k.RunData.Data[0])
			m.requestStop(fmt.Errorf("vmm: guest system event %d", typ))
			return
		case kvm.ExitFailEntry:
			m.requestStop(fmt.Errorf("vmm: KVM fail entry reason=%#x", v.k.RunData.Data[0]))
			return
		case kvm.ExitInternalError:
			suberr := uint32(v.k.RunData.Data[0])
			m.requestStop(fmt.Errorf("vmm: KVM internal error (suberror=%d)", suberr))
			return
		default:
			m.requestStop(fmt.Errorf("vmm: unexpected KVM exit reason %d", reason))
			return
		}
		v.idleRounds = 0
	}
}

func (m *Machine) handleIO(vc *kvm.VCPU) error {
	dir, size, port, count, dataOffset := vc.IOPort()
	if size == 0 || size > 8 {
		return fmt.Errorf("vmm: invalid PIO size %d at port %#x", size, port)
	}
	raw := vc.RunBytes()
	totalLen := uint64(size) * uint64(count)
	if totalLen > uint64(len(raw)) || dataOffset > uint64(len(raw)) || totalLen > uint64(len(raw))-dataOffset {
		return fmt.Errorf("vmm: bad PIO data range offset=%#x len=%d", dataOffset, totalLen)
	}
	m.pioMu.Lock()
	defer m.pioMu.Unlock()
	for i := uint32(0); i < count; i++ {
		off := dataOffset + uint64(i)*uint64(size)
		buf := raw[off : off+uint64(size)]
		if dir == kvm.ExitIOIn {
			for j := range buf {
				buf[j] = m.pioRead(port)
			}
		} else {
			for _, b := range buf {
				if err := m.pioWrite(port, b); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (m *Machine) handleMMIO(vc *kvm.VCPU) {
	phys, data, length, isWrite := vc.MMIO()
	if length == 0 || length > uint32(len(data)) {
		return
	}
	if phys >= mmioBaseAddr {
		off := phys - mmioBaseAddr
		idx := off / mmioDeviceSize
		devOff := off % mmioDeviceSize
		if int(idx) < len(m.transports) && devOff+uint64(length) <= mmioDeviceSize {
			t := m.transports[idx].t
			buf := make([]byte, length)
			if isWrite {
				copy(buf, data[:length])
				t.Write(devOff, buf)
			} else {
				t.Read(devOff, buf)
				copy(data[:length], buf)
			}
			return
		}
	}
	if !isWrite {
		clear(data[:length])
	}
}

func (m *Machine) uartForPort(port uint16) (idx int, off int, ok bool) {
	bases := [4]uint16{0x3f8, 0x2f8, 0x3e8, 0x2e8}
	for i, base := range bases {
		if port >= base && port < base+8 {
			return i, int(port - base), true
		}
	}
	return 0, 0, false
}

func (m *Machine) pioRead(port uint16) byte {
	if idx, off, ok := m.uartForPort(port); ok {
		return m.uarts[idx].In(off)
	}
	switch port {
	case 0x60:
		return 0
	case 0x64:
		return 0x20 // i8042 status: input buffer empty / no pending output
	case 0x71:
		return m.cmosRead()
	case 0x92:
		return 0x02 // fast A20 gate enabled
	default:
		return 0xff
	}
}

func (m *Machine) pioWrite(port uint16, val byte) error {
	if idx, off, ok := m.uartForPort(port); ok {
		m.uarts[idx].Out(off, val)
		return nil
	}
	switch port {
	case 0x70:
		m.cmosIndex = val & 0x7f
	case 0x71:
		// RTC writes are ignored; the clock is read-only to the guest.
	case 0x64:
		// Keyboard controller reset command (reboot=k writes 0xfe).
		if val == 0xfe || val == 0x04 {
			return errors.New("vmm: guest requested reboot")
		}
	case 0xcf9:
		// Standard x86 reset control port: bit 2 requests a reset.
		if val&0x04 != 0 {
			return errors.New("vmm: guest requested reset via 0xcf9")
		}
	case 0x604, 0x300:
		// ACPI PM1a_CNT-style clean poweroff: SLP_EN (bit 13) in the high
		// byte requests poweroff. capsule-guest writes this via IOPL/outb
		// (0x604) or ioperm+outb (0x300) after its payload exits.
		if val&0x20 != 0 {
			m.requestStop(nil)
		}
	}
	return nil
}

func (m *Machine) cmosRead() byte {
	now := time.Now().UTC()
	switch m.cmosIndex {
	case 0x00:
		return byte(now.Second())
	case 0x02:
		return byte(now.Minute())
	case 0x04:
		return byte(now.Hour())
	case 0x06:
		return byte(now.Weekday())
	case 0x07:
		return byte(now.Day())
	case 0x08:
		return byte(now.Month())
	case 0x09:
		return byte(now.Year() % 100)
	case 0x0a:
		return 0x26 // divider + rate select, UIP clear
	case 0x0b:
		return 0x06 // 24-hour mode, binary (not BCD)
	case 0x0c:
		return 0
	case 0x0d:
		return 0x80 // RTC RAM/time valid
	case 0x32:
		return byte(now.Year() / 100)
	default:
		return 0
	}
}

// requestStop records the first stop reason, asks every vCPU to leave
// KVM_RUN (immediate_exit + SIGURG wakeup), and makes Running report false.
func (m *Machine) requestStop(err error) {
	first := m.beginStop(err)
	if !first {
		return
	}
	self := unix.Gettid()
	for _, v := range m.vcpus {
		if v.k == nil {
			continue
		}
		v.k.RequestExit()
		if tid := int(v.tid.Load()); tid != 0 && tid != self {
			_ = unix.Tgkill(os.Getpid(), tid, syscall.SIGURG)
		}
	}
}

func (m *Machine) finalize() {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("vmm: recovered finalize panic",
				"panic", r, "stack", string(debug.Stack()))
			m.recordStopErr(fmt.Errorf("vmm: finalize panic: %v", r))
		}
		m.lifecycle.finished(nil)
	}()
	m.vcpuWG.Wait()
	m.closeResources()
}

// closeResources releases everything the machine built, in a strict order
// chosen to quiesce every guest-memory writer before the guest RAM mapping
// is unmapped (finding 31):
//
//  1. The vCPU run loops are already gone (the caller waited on vcpuWG, or
//     never started them on a failed setup). Guest-memory writes driven by
//     exits cannot occur after this point.
//  2. The vsock device is closed FIRST: its host-side connections are the
//     writers most likely to still be alive (a gRPC stream draining while
//     the guest dies). Close takes the device mutex — the same one every
//     guest-memory write through the device serializes on — sets closed,
//     wakes every blocked reader/writer, and drops queued packets. After
//     Close returns, no path through the device can write guest memory:
//     Dial/Activate are gated on the closed flag and every packet-producing
//     path is under the device mutex.
//  3. The net device is closed next, which stops its RX goroutine and waits
//     for it (rxDone) before returning; that goroutine is the other
//     asynchronous guest-memory writer.
//  4. The remaining devices (9p, virtio-fs, block) close their worker
//     goroutines; their guest-memory writes are guest-driven and
//     vCPU-driven only, already quiesced.
//  5. Only then are the vCPU/vm/kvm descriptors closed and the guest RAM
//     mapping unmapped — the mem slice is never touched again after
//     unmap, so a stale writer would be a use-after-unmap SIGSEGV rather
//     than a recoverable error, which is why the writers above are
//     explicitly waited on.
func (m *Machine) closeResources() {
	m.closeOnce.Do(func() {
		// Detach the IRQ pulse target before anything is closed: device
		// goroutines that outlive this call must not see a closed VM fd
		// (finding 31).
		m.vmPtr.Store(nil)
		if m.vsockDev != nil {
			_ = m.vsockDev.Close()
		}
		if m.netDev != nil {
			_ = m.netDev.Close()
		}
		for _, b := range m.blockDevs {
			_ = b.Close()
		}
		for _, p := range m.ninePs {
			_ = p.Close()
		}
		for _, v := range m.virtioFS {
			_ = v.Close()
		}
		for _, u := range m.uarts {
			if u != nil {
				u.Flush()
			}
		}
		if m.serialSink != nil {
			_ = m.serialSink.Close()
		}
		for _, v := range m.vcpus {
			if v.k != nil {
				_ = v.k.Close()
			}
		}
		if m.vm != nil {
			_ = m.vm.Close()
		}
		if m.kvm != nil {
			_ = m.kvm.Close()
		}
		if m.mem != nil {
			_ = unix.Munmap(m.mem)
			m.mem = nil
		}
	})
}

// Wait blocks until the machine reaches a terminal state (host Stop/Shutdown,
// guest failure, or a failed setup) and returns the failure reason, or nil
// after a clean Stop. Calling Wait while Start is still setting up blocks
// until that Start resolves (finding 30: a stop during setup is honored, not
// dropped). Wait on a machine that was never started returns an error.
func (m *Machine) Wait() error {
	if m.phase() == phaseIdle {
		return errors.New("vmm: machine was not started")
	}
	return m.lifecycle.wait()
}

// Running reports whether the machine is in the running phase: started, and
// not shutting down.
func (m *Machine) Running() bool {
	return m.phase() == phaseRunning
}

// Phase returns the machine's lifecycle phase name
// (idle/starting/running/stopping/stopped/failed).
func (m *Machine) Phase() string {
	return m.phase().String()
}

// Err returns the recorded stop/exit error, if any.
func (m *Machine) Err() error {
	return m.lifecycle.err()
}

// Shutdown stops the vCPUs, releases all resources, and waits until teardown
// completes or ctx is cancelled. Idempotent. If the machine is still in
// setup, the stop request aborts the setup promptly and Shutdown waits for
// the resulting teardown (finding 30). It does not perform a guest-side
// graceful shutdown; callers that have a guest agent should ask it to stop
// the payload first.
//
// On ctx cancellation the teardown keeps running in the background; callers
// that must know whether the machine died use Wait or retry (the driver's
// Remove escalates on this, finding 29).
func (m *Machine) Shutdown(ctx context.Context) error {
	switch m.phase() {
	case phaseIdle:
		return nil
	case phaseStopped, phaseFailed:
		return nil
	}
	m.requestStop(nil)
	if hp := m.helperPtr.Load(); hp != nil {
		// Helper mode: also ask the child to stop; the control loop
		// finishes the lifecycle when the child exits.
		m.sendHelperStop(hp)
	}
	if ctx == nil {
		return m.lifecycle.wait()
	}
	return m.lifecycle.waitContext(ctx)
}

// Stop calls Shutdown with a bounded internal timeout.
func (m *Machine) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return m.Shutdown(ctx)
}

// DialVsock opens a host-side stream connection to the guest vsock port.
// In helper mode the stream goes over the per-VM unix bridge (the child
// owns the virtio-vsock device); in-process it dials the device directly.
func (m *Machine) DialVsock(ctx context.Context, port uint32) (net.Conn, error) {
	if m.helperPtr.Load() != nil {
		return m.dialHelperVsock(ctx, port)
	}
	if !m.Running() {
		return nil, errors.New("vmm: machine is not running")
	}
	if m.vsockDev == nil {
		return nil, errors.New("vmm: vsock device is not configured")
	}
	return m.vsockDev.Dial(ctx, port)
}
