//go:build linux && amd64

package vmm

// Helper-process parent side (the privileged orchestrator).
//
// In helper mode the parent does ONLY capability-requiring work — the
// child cannot open /dev/kvm, create KVM VMs, or open block devices as an
// unprivileged user. It then re-executes its own binary with
// CAPSULE_VMM_HELPER=1 (a fresh address space: the child never inherits
// capsuled's memory — that is the point of the split), hands the prepared
// descriptors over SCM_RIGHTS, and drives the VM through the control
// protocol. The in-process path (ExecModeInproc) is untouched and remains
// the default.
//
// Handoff fd order (the child's documented contract, see
// vmm/helper.ReceiveFDs): vm fd, vCPU fds, memfd, TAP fd (only when a net
// device is configured), block fds in config order, serial fd, vsock
// listener fd. The single SCM_RIGHTS message's one data byte carries the
// count so a truncation is detectable.
//
// Shutdown order (matches the in-process quiesce discipline, finding 31):
// a stop request goes to the child first; the child stops its vCPU loops,
// closes its device resources and exits; the parent then observes the
// exit frame or socket EOF and releases its own artifacts (KVM fds, the
// memfd mapping). The parent never unmaps its memfd mapping while the
// child might still write through its own mapping of the same memfd —
// the ordering above keeps a write-into-unmapped-memory impossible.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"

	engineboot "github.com/geekgonecrazy/capsule/vmm/boot"
	"github.com/geekgonecrazy/capsule/vmm/helper"
	"github.com/geekgonecrazy/capsule/vmm/kvm"
	"github.com/geekgonecrazy/capsule/vmm/virtio"

	"golang.org/x/sys/unix"
)

// helperReadyTimeout bounds the wait for the child's ready frame. Device
// and vCPU construction is milliseconds of work; the budget covers slow
// cold starts (cold page cache on the binary).
const helperReadyTimeout = 20 * time.Second

// helperStopGrace bounds the wait for a child that was asked to stop right
// after spawn (stop-requested-during-start race).
const helperStopGrace = 15 * time.Second

// helperRuntime is the parent-side state of a helper-mode machine.
type helperRuntime struct {
	bootstrap helper.Bootstrap
	cmd       *exec.Cmd
	ctrl      net.Conn // the parent's socketpair end, with deadlines

	// childEnd is the socketpair end os/exec remaps to fd 3 in the child.
	childEnd *os.File

	// Parent-held artifacts, all CLOEXEC'd so the exec'd child receives
	// only the control fd — everything else travels over SCM_RIGHTS. The
	// parent keeps them open until the machine finishes so a failed
	// handoff unwinds cleanly and no fd number is reused underneath the
	// child.
	kvm      *kvm.KVM
	vm       *kvm.VM
	vcpus    []*kvm.VCPU
	mem      []byte // parent's memfd mapping (kernel loaded into it)
	memFD    int
	tap      *virtio.TAP
	blockFDs []*os.File
	serialF  *os.File
	listenF  *os.File // dup'd listening fd for SCM_RIGHTS
	listener net.Listener
	sockPath string

	cgroupApplied bool
	cgroup        helper.CgroupSpec

	closed atomic.Bool
}

// mmioLayout computes the virtio-mmio device layout the boot tables
// advertise, deterministically from the config (block devices, then net,
// then vsock, then shares) — the same ordering as the in-process setup's
// addDevice loop. The helper parent must describe the same layout to
// boot.Setup because it writes the ACPI tables; the child constructs the
// devices in the same order so every IRQ/MMIO slot matches.
func mmioLayout(cfg Config) []engineboot.MMIODevice {
	var out []engineboot.MMIODevice
	idx := 0
	add := func() {
		out = append(out, engineboot.MMIODevice{
			Base: mmioBaseAddr + uint64(idx)*mmioDeviceSize,
			Size: mmioDeviceSize,
			IRQ:  irqBase + uint32(idx),
		})
		idx++
	}
	for range cfg.BlockDevices {
		add()
	}
	if cfg.TapName != "" {
		add()
	}
	add() // vsock
	for range cfg.Shares {
		add()
	}
	return out
}

// helperSetup performs the privileged half: KVM VM + vCPU creation, guest
// RAM as a memfd (kernel/initrd/boot tables loaded into it), the TAP and
// block-device fds, the serial fd, the vsock-bridge unix listener, and
// the control socketpair.
func (m *Machine) helperSetup(sockDir string) (*helperRuntime, error) {
	hp := &helperRuntime{}
	cfg := m.cfg
	fail := func(err error) (*helperRuntime, error) { return hp, err }

	k, err := kvm.Open("")
	if err != nil {
		return fail(fmt.Errorf("vmm: helper: open kvm: %w", err))
	}
	hp.kvm = k
	vm, err := k.CreateVM()
	if err != nil {
		return fail(err)
	}
	hp.vm = vm
	if err := vm.SetTSSAddress(tssAddress); err != nil {
		return fail(err)
	}
	if err := vm.CreateIRQCHIP(); err != nil {
		return fail(err)
	}
	if err := vm.CreatePIT2(); err != nil {
		return fail(err)
	}

	// Guest RAM as a memfd (MAP_SHARED; both processes map it): the
	// parent loads the kernel/initrd/boot tables, the child maps the same
	// object and points the KVM memory regions at its own mapping. This
	// replaces the in-process MAP_PRIVATE anonymous allocation.
	total := cfg.MemoryMiB << 20
	memFD, err := unix.MemfdCreate("capsule-vm-guest-ram", unix.MFD_CLOEXEC)
	if err != nil {
		return fail(fmt.Errorf("vmm: helper: memfd_create: %w", err))
	}
	hp.memFD = memFD
	if err := unix.Ftruncate(memFD, int64(total)); err != nil {
		return fail(fmt.Errorf("vmm: helper: ftruncate memfd: %w", err))
	}
	mem, err := unix.Mmap(memFD, 0, int(total), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fail(fmt.Errorf("vmm: helper: mmap memfd: %w", err))
	}
	hp.mem = mem
	lowSize := total
	if lowSize > engineboot.MMIOGapStart {
		lowSize = engineboot.MMIOGapStart
	}
	lowMem := mem[:lowSize]

	kinfo, err := engineboot.LoadKernelFileInfo(cfg.KernelPath, lowMem)
	if err != nil {
		return fail(fmt.Errorf("vmm: helper: load kernel: %w", err))
	}
	var initrdAddr, initrdSize uint64
	if cfg.InitrdPath != "" {
		data, rerr := os.ReadFile(cfg.InitrdPath)
		if rerr != nil {
			return fail(fmt.Errorf("vmm: helper: read initrd: %w", rerr))
		}
		if len(data) > 0 {
			sz := uint64(len(data))
			if sz >= lowSize {
				return fail(fmt.Errorf("vmm: helper: initrd does not fit in low RAM"))
			}
			addr := (lowSize - sz) &^ ((1 << 21) - 1)
			if addr < kinfo.MaxAddr || addr < engineboot.HimemStart {
				return fail(fmt.Errorf("vmm: helper: initrd placement overlaps kernel"))
			}
			copy(mem[addr:addr+sz], data)
			initrdAddr, initrdSize = addr, sz
		}
	}
	if err := engineboot.Setup(lowMem, engineboot.SetupConfig{
		MemoryBytes: total,
		Cmdline:     cfg.Cmdline,
		VCPUs:       cfg.VCPUs,
		MMIODevices: mmioLayout(cfg),
		InitrdAddr:  initrdAddr,
		InitrdSize:  initrdSize,
	}); err != nil {
		return fail(fmt.Errorf("vmm: helper: boot setup: %w", err))
	}

	supported, err := k.GetSupportedCPUID()
	if err != nil {
		return fail(err)
	}
	cpuid := normalizeCPUID(supported)
	var cpuidJSON []helper.CPUIDEntryJSON
	for _, e := range cpuid {
		cpuidJSON = append(cpuidJSON, helper.CPUIDEntryJSON{
			Function: e.Function, Index: e.Index, EAX: e.EAX, EBX: e.EBX, ECX: e.ECX, EDX: e.EDX,
		})
	}

	// vCPU descriptors. The parent's kvm_run mappings stay open and are
	// released with the rest of the artifacts; the child maps its own
	// pages from the dup'd fds.
	for i := 0; i < cfg.VCPUs; i++ {
		vc, err := vm.CreateVCPU(uint32(i))
		if err != nil {
			return fail(fmt.Errorf("vmm: helper: create vcpu %d: %w", i, err))
		}
		hp.vcpus = append(hp.vcpus, vc)
	}

	if cfg.TapName != "" {
		tap, err := virtio.OpenTAP(cfg.TapName)
		if err != nil {
			return fail(fmt.Errorf("vmm: helper: open tap: %w", err))
		}
		hp.tap = tap
	}

	for _, b := range cfg.BlockDevices {
		f, _, err := openBlockDevice(b)
		if err != nil {
			return fail(fmt.Errorf("vmm: helper: block device %s: %w", b.Path, err))
		}
		hp.blockFDs = append(hp.blockFDs, f)
	}

	serialF, ok := cfg.Serial.(*os.File)
	if !ok {
		return fail(fmt.Errorf("vmm: helper: serial writer must be an *os.File in helper mode"))
	}
	hp.serialF = serialF

	// vsock-bridge listener: the child owns the virtio-vsock device and
	// accepts on this per-VM unix socket; the parent's DialVsock connects
	// and speaks the CONNECT framing.
	sockPath := filepath.Join(sockDir, "vsock.sock")
	_ = os.Remove(sockPath)
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		return fail(fmt.Errorf("vmm: helper: listen %s: %w", sockPath, err))
	}
	hp.listener = listener
	hp.sockPath = sockPath
	ul, ok := listener.(*net.UnixListener)
	if !ok {
		return fail(fmt.Errorf("vmm: helper: listener is not a unix listener"))
	}
	ul.SetUnlinkOnClose(true)
	listenF, err := ul.File()
	if err != nil {
		return fail(fmt.Errorf("vmm: helper: listener fd: %w", err))
	}
	hp.listenF = listenF

	// Control socketpair. The parent's end gets deadlines via net.FileConn.
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return fail(fmt.Errorf("vmm: helper: socketpair: %w", err))
	}
	parentEnd := os.NewFile(uintptr(pair[0]), "capsule-vmm-ctrl-parent")
	childEnd := os.NewFile(uintptr(pair[1]), "capsule-vmm-ctrl-child")
	ctrl, err := net.FileConn(parentEnd)
	_ = parentEnd.Close()
	if err != nil {
		_ = childEnd.Close()
		return fail(fmt.Errorf("vmm: helper: fileconn: %w", err))
	}
	hp.ctrl = ctrl
	hp.childEnd = childEnd

	// Bootstrap: everything the child needs that is not an fd.
	uid, gid, hasUser := helper.ResolveRuntimeUser()
	var readOnly []bool
	var landlockPaths []string
	for _, b := range cfg.BlockDevices {
		readOnly = append(readOnly, b.ReadOnly)
	}
	for _, sh := range cfg.Shares {
		landlockPaths = append(landlockPaths, sh.Path)
	}
	hp.bootstrap = helper.Bootstrap{
		Name:               filepath.Base(sockDir),
		VCPUs:              cfg.VCPUs,
		MemoryMiB:          cfg.MemoryMiB,
		Entry:              kinfo.Entry,
		CPUID:              cpuidJSON,
		VsockGuestCID:      cfg.VsockGuestCID,
		MAC:                cfg.MAC,
		BlockReadOnly:      readOnly,
		Shares:             shareSpecs(cfg.Shares),
		SerialPath:         serialF.Name(),
		LandlockPaths:      landlockPaths,
		LandlockWritePaths: []string{serialF.Name()},
		RuntimeUID:         uid,
		RuntimeGID:         gid,
		SeccompDebug:       os.Getenv("CAPSULE_VMM_SECCOMP_DEBUG") == "1",
		KVMVCPUMmapSize:    k.VCPUMmapSize(),
	}
	if hasUser && serialF.Name() != "" {
		// The serial log is root-owned 0600; the child writes it after the
		// drop, so hand it to the runtime identity.
		_ = serialF.Chown(int(uid), int(gid))
	}
	return hp, nil
}

func shareSpecs(shares []Share) []helper.ShareSpec {
	out := make([]helper.ShareSpec, 0, len(shares))
	for _, sh := range shares {
		out = append(out, helper.ShareSpec{
			Tag: sh.Tag, Path: sh.Path, VirtioFS: sh.Transport == ShareVirtioFS,
			MaxBytes: sh.MaxBytes, MaxInodes: sh.MaxInodes,
		})
	}
	return out
}

// startHelper is the helper-mode Machine.Start: privileged setup, child
// spawn, fd handoff, and the control loop.
func (m *Machine) startHelper(sockDir string) error {
	hp, err := m.helperSetup(sockDir)
	if err != nil {
		closeHelperArtifacts(hp)
		return err
	}
	if err := m.helperSpawn(hp); err != nil {
		closeHelperArtifacts(hp)
		return err
	}
	if !m.setupSucceeded() {
		// A stop was requested while the spawn ran: the stop request is
		// honored, not dropped (same contract as the in-process setup
		// path). The control loop is not running yet, so kill the child,
		// release the artifacts and declare the terminal state here.
		_ = hp.cmd.Process.Kill()
		_ = hp.cmd.Wait()
		m.helperPtr.Store(hp)
		closeHelperArtifacts(hp)
		m.lifecycle.finishStopped(errStopDuringSetup)
		return errStopDuringSetup
	}
	m.helperPtr.Store(hp)
	go m.helperControlLoop(hp)
	return nil
}

// helperSpawn execs the child, sends the fd handoff, applies the per-VM
// cgroup, and performs the ready/run handshake.
func (m *Machine) helperSpawn(hp *helperRuntime) error {
	bootstrap, err := json.Marshal(hp.bootstrap)
	if err != nil {
		return fmt.Errorf("vmm: helper: encode bootstrap: %w", err)
	}

	// /proc/self/exe: re-exec of the SAME binary. The child is a fresh
	// exec — it never holds capsuled's address space; the isolation comes
	// from the exec boundary plus the SCM_RIGHTS-only fd inheritance.
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return fmt.Errorf("vmm: helper: readlink /proc/self/exe: %w", err)
	}

	env := append(os.Environ(),
		"CAPSULE_VMM_HELPER=1",
		"CAPSULE_VMM_CTRL_FD=3",
		"CAPSULE_VMM_BOOTSTRAP="+string(bootstrap))
	if hp.bootstrap.SeccompDebug {
		env = append(env, "CAPSULE_VMM_SECCOMP_DEBUG=1")
	}
	cmd := &exec.Cmd{
		Path: exe,
		Env:  env,
		// os/exec remaps ExtraFiles to fds 3+: the control socketpair's
		// child end becomes fd 3. It is the only fd the child keeps
		// across the exec; the SCM_RIGHTS handoff delivers the rest.
		ExtraFiles: []*os.File{hp.childEnd},
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("vmm: helper: spawn child: %w", err)
	}
	hp.cmd = cmd
	// The parent's copy of the child's socketpair end is now redundant
	// (the child holds it at fd 3 and os/exec dup'd it into the child);
	// close it here so the parent does not leak one fd per VM.
	_ = hp.childEnd.Close()
	hp.childEnd = nil

	// Per-VM cgroup (finding 13's enforcement half). Best-effort + logged:
	// admission control already bounded the RAM, so an unwritable cgroup
	// tree degrades to that bound rather than failing the boot.
	spec := helper.NewCgroupSpec(hp.bootstrap.Name, int64(m.cfg.MemoryMiB)<<20, m.cfg.VCPUs)
	if err := helper.WriteCgroup(spec); err != nil {
		slog.Warn("vmm: helper: cgroup setup failed", "workload", hp.bootstrap.Name, "err", err)
	} else if err := helper.AttachPidToCgroup(spec, cmd.Process.Pid); err != nil {
		slog.Warn("vmm: helper: cgroup attach failed", "workload", hp.bootstrap.Name, "err", err)
	} else {
		hp.cgroup, hp.cgroupApplied = spec, true
	}

	// SCM_RIGHTS the whole handoff in one message.
	if err := sendHandoffFds(hp); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("vmm: helper: fd handoff: %w", err)
	}

	// Ready handshake.
	_ = hp.ctrl.SetReadDeadline(time.Now().Add(helperReadyTimeout))
	f, err := readFrameConn(hp.ctrl)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("vmm: helper: child ready: %w", err)
	}
	if f.Type != helper.TypeReady || f.Code != 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("vmm: helper: child not ready (%s code=%d %s)", f.Type, f.Code, f.Reason)
	}
	_ = hp.ctrl.SetReadDeadline(time.Time{})

	if err := helper.WriteFrame(hp.ctrl, helper.Frame{Type: helper.TypeRun}); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("vmm: helper: send run: %w", err)
	}
	slog.Info("vmm: helper child running",
		"workload", hp.bootstrap.Name, "pid", cmd.Process.Pid,
		"runtime_uid", hp.bootstrap.RuntimeUID,
		"seccomp_debug", hp.bootstrap.SeccompDebug,
		"cgroup", hp.cgroupApplied)
	return nil
}

// readFrameConn reads one control frame from the deadline-capable conn.
func readFrameConn(c net.Conn) (helper.Frame, error) {
	var f helper.Frame
	err := helper.ReadFrameConn(c, &f)
	return f, err
}

// sendHandoffFds sends one SCM_RIGHTS message carrying every handoff fd
// in the documented order; the one-byte data payload carries the count.
func sendHandoffFds(hp *helperRuntime) error {
	fds := []int{hp.vm.RawFD()}
	for _, vc := range hp.vcpus {
		fds = append(fds, vc.RawFD())
	}
	fds = append(fds, hp.memFD)
	if hp.tap != nil {
		fds = append(fds, hp.tap.RawFD())
	}
	for _, f := range hp.blockFDs {
		fds = append(fds, int(f.Fd()))
	}
	fds = append(fds, int(hp.serialF.Fd()))
	fds = append(fds, int(hp.listenF.Fd()))
	uc, ok := hp.ctrl.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("control conn is not a unix conn")
	}
	return helper.SendFDs(uc, fds)
}

// helperControlLoop drives the parent side of the control protocol until
// the child exits, then finishes the machine's lifecycle and releases the
// parent artifacts.
func (m *Machine) helperControlLoop(hp *helperRuntime) {
	var exitReason error
	done := false
	for !done {
		f, err := readFrameConn(hp.ctrl)
		if err != nil {
			// EOF: the child is gone (clean exit after the exit frame,
			// or a crash). Either way the machine is over.
			break
		}
		switch f.Type {
		case helper.TypeExit:
			if f.Code != 0 {
				exitReason = fmt.Errorf("vmm: helper child: %s", f.Reason)
			}
			done = true
		default:
			// Unexpected frame; ignore and keep waiting.
		}
	}
	m.requestStop(exitReason)
	closeHelperArtifacts(hp)
	m.lifecycle.finished(exitReason)
}

// closeHelperArtifacts releases every parent-held resource after the
// child is gone. KVM fds first, then the memfd mapping last.
func closeHelperArtifacts(hp *helperRuntime) {
	if hp == nil || !hp.closed.CompareAndSwap(false, true) {
		return
	}
	for _, vc := range hp.vcpus {
		_ = vc.Close()
	}
	if hp.vm != nil {
		_ = hp.vm.Close()
	}
	if hp.kvm != nil {
		_ = hp.kvm.Close()
	}
	if hp.tap != nil {
		_ = hp.tap.Close()
	}
	for _, f := range hp.blockFDs {
		_ = f.Close()
	}
	if hp.listenF != nil {
		_ = hp.listenF.Close()
	}
	if hp.listener != nil {
		_ = hp.listener.Close()
	}
	if hp.ctrl != nil {
		_ = hp.ctrl.Close()
	}
	_ = hp.childEnd
	if hp.mem != nil {
		_ = unix.Munmap(hp.mem)
		hp.mem = nil
	}
}

// HelperPID exposes the child's pid so the driver can SIGKILL a stuck VM
// (finding 29's completion: with a child process, orphans are impossible
// — kill it, then clean up).
func (m *Machine) HelperPID() int {
	hp := m.helperPtr.Load()
	if hp == nil || hp.cmd == nil || hp.cmd.Process == nil {
		return 0
	}
	return hp.cmd.Process.Pid
}

// sendHelperStop routes a host-requested stop to the child. The control
// loop finishes the lifecycle when the child's exit frame (or EOF)
// arrives.
func (m *Machine) sendHelperStop(hp *helperRuntime) {
	if hp == nil || hp.ctrl == nil {
		return
	}
	_ = hp.ctrl.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := helper.WriteFrame(hp.ctrl, helper.Frame{Type: helper.TypeStop}); err == nil {
		_ = hp.ctrl.SetWriteDeadline(time.Time{})
	}
}

// dialHelperVsock connects to the per-VM unix socket and speaks the
// CONNECT framing; the child bridges the stream to its virtio-vsock
// device.
func (m *Machine) dialHelperVsock(ctx context.Context, port uint32) (net.Conn, error) {
	hp := m.helperPtr.Load()
	if hp == nil || hp.sockPath == "" {
		return nil, os.ErrInvalid
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", hp.sockPath)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}
