//go:build linux && amd64

// Package vmm is the Capsule VMDriver adapter backed by the in-process pure
// Go KVM engine in github.com/geekgonecrazy/capsule/vmm. One virtual machine
// runs as goroutines inside capsuled — no hypervisor subprocess and no API
// socket. A consequence of the in-process design is that running VMs do not
// outlive capsuled: on capsuled restart the in-memory map is empty and the
// reconciler recreates workloads from their desired specs (there is no
// zombie-VM reconnection problem).
package vmm

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/containerd"
	"google.golang.org/grpc"

	"github.com/geekgonecrazy/capsule/boot"
	capsulev1 "github.com/geekgonecrazy/capsule/models/capsule/v1"
	"github.com/geekgonecrazy/capsule/runtime"
	engine "github.com/geekgonecrazy/capsule/vmm"
)

// Default per-VM knobs.
const (
	defaultVCPUs  = 1
	defaultMemMiB = 256
	stateDir      = "/run/capsule/vms"
	// Payload staging lives on /perm, NOT on the /run tmpfs that holds
	// stateDir. Flattening an image needs the unpacked payload dir and (for
	// kernels without 9p) the packed payload.ext4 present at the same time —
	// roughly 2.2x the image size — and /run is a tmpfs sized at half of
	// RAM. A 1.8 GiB dev image peaks near 4 GiB and dies with ENOSPC on a
	// 3.8 GiB tmpfs; anything that did fit would then pin its whole ext4 in
	// RAM for the VM's lifetime. On /perm the artifacts are file-backed and
	// merely page cached, so VM image size is bounded by disk rather than
	// RAM. Logs and the spec hash stay under stateDir — they are small and
	// genuinely want tmpfs semantics (cleared on reboot).
	payloadStateDir = "/perm/capsule/vms"
)

// Default kernel cmdline. The VM's kernel must have virtio_blk + virtio_net
// compiled in. `ip=` is appended per-VM so the guest configures eth0
// statically without needing DHCP. root=/dev/vda is the shared capsule VM
// rootfs (image-mode); BYO-kernel callers can override by supplying
// kernel_cmdline_extra.
const defaultKernelCmdline = "ro root=/dev/vda console=ttyS0 reboot=k panic=1 pci=off nomodule"

// rootfsKernelCmdline is used for image-rootfs mode (boot from initramfs;
// capsule-guest mounts the shared OCI image directory as the rootfs).
const rootfsKernelCmdline = "console=ttyS0 reboot=k panic=1 pci=off nomodule"

// guestReadyTimeout is how long we wait after VM start for capsule-guest's
// vsock listener to come up. The 6.1 kernel + capsule-guest boot takes ~10s
// on a quiet KVM host and longer on contended cloud VMs; 60s is generous but
// still bounded.
const guestReadyTimeout = 60 * time.Second

// Driver implements runtime.VMDriver using the in-process KVM engine.
type Driver struct {
	mu   sync.Mutex
	vms  map[string]*vmState
	ctrd *containerd.Client // lazy-dialled containerd client for image pulls
}

type vmState struct {
	machine    *engine.Machine
	tap        string
	ip         string
	guestConn  *grpc.ClientConn // host→guest gRPC over in-process virtio-vsock
	serialFile *os.File
	// reservedMiB is the aggregate admission reservation held since
	// EnsureRunning (finding 13); released exactly once on Remove or on a
	// failed start.
	reservedMiB uint64
	// stuck records why a prior Remove could not finish: the machine
	// refused to die within its shutdown budget. While set, destructive
	// cleanup (state dir, payload dir, snapshot) is skipped and Status
	// surfaces the condition; a later Remove retries.
	stuck string
}

// New returns a fresh Driver with no VMs tracked.
func New() *Driver {
	return &Driver{vms: map[string]*vmState{}}
}

// EnsureRunning is the idempotent "desired state == running" op.
func (d *Driver) EnsureRunning(parentCtx context.Context, w *capsulev1.Workload) error {
	spec := w.GetMicroVm()
	if spec == nil {
		return fmt.Errorf("workload %q has no micro_vm spec", w.GetName())
	}
	if err := validateSpec(spec); err != nil {
		return err
	}
	name := w.GetName()

	desiredHash, err := runtime.SpecHash(w)
	if err != nil {
		return err
	}

	d.mu.Lock()
	existing, alreadyTracked := d.vms[name]
	d.mu.Unlock()
	if alreadyTracked {
		// Compare the on-disk spec hash to the desired one. If the operator
		// re-applied with changes (image, env, mounts, ...), tear down so
		// the recreate path picks up the new spec. Same Remove the operator
		// would call — handles tap, port rules, vsock, payload disk, etc.
		// Empty runningHash means "started by a pre-spec-hash build" —
		// don't churn it; operator can `workload restart` to force.
		runningHash := readSpecHash(filepath.Join(stateDir, name))
		alive := existing.machine != nil && existing.machine.Running()
		if alive && (runningHash == "" || runningHash == desiredHash) {
			return nil
		}
		if alive {
			slog.Info("microvm spec changed — recreating", "workload", name, "old_hash", runningHash, "new_hash", desiredHash)
		} else {
			errMsg := ""
			if existing.machine != nil && existing.machine.Err() != nil {
				errMsg = existing.machine.Err().Error()
			}
			slog.Warn("microvm exited — recreating", "workload", name, "reason", errMsg)
		}
		if err := d.Remove(parentCtx, name); err != nil {
			return fmt.Errorf("remove stale vm %q: %w", name, err)
		}
	}

	// Prepare per-VM state directory (tmpfs; recreated every run).
	vmDir := filepath.Join(stateDir, name)
	if err := os.MkdirAll(vmDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", vmDir, err)
	}

	// Per-VM sizing defaults, then host-aware admission control
	// (finding 13): the workload is rejected — before any payload work —
	// when it asks for more vCPUs than the host has, more RAM than is
	// available, or more RAM than the aggregate VM budget (default 75% of
	// host RAM) allows. The reservation is held for the machine's
	// lifetime (released on Remove) and on every failure path below.
	vcpus := int(spec.GetVcpus())
	if vcpus <= 0 {
		vcpus = defaultVCPUs
	}
	mem := int64(spec.GetMemoryMib())
	if mem <= 0 {
		mem = defaultMemMiB
	}
	kernelPathAdmit := spec.GetKernelPath()
	if kernelPathAdmit == "" {
		// Image mode resolves the shared kernel below; admission only
		// needs a non-empty path for structural validation.
		kernelPathAdmit = SharedKernel
	}
	reserved, admitErr := engine.Admit(engine.Config{VCPUs: vcpus, MemoryMiB: uint64(mem), KernelPath: kernelPathAdmit})
	if admitErr != nil {
		return fmt.Errorf("workload %q rejected by admission control: %w", name, admitErr)
	}
	admitted := false
	defer func() {
		if !admitted {
			engine.ReleaseVMMemory(reserved)
		}
	}()

	// Resolve which kernel + rootfs to boot from.
	//
	// Image mode (default): boot the shared capsule VM rootfs (contains
	// capsule-guest as PID 1) and expose the user's OCI image to the guest.
	// capsule-guest tries to mount the flattened image directory over
	// virtio-9p (tag capsule-payload) at /oci first; if the kernel lacks 9p
	// (or the tag is absent) it falls back to the ext4 payload disk attached
	// as /dev/vdb. After the host calls StartPayload over vsock the payload
	// is exec'd under runc.
	//
	// BYO-kernel mode: operator supplies kernel + a single root ext4;
	// this is escape-hatch territory, the guest won't have capsule-guest and
	// we don't talk to it over vsock.
	kernelPath := spec.GetKernelPath()
	rootfsPath := spec.GetRootfsPath()
	var payloadDisk, payloadDir string
	var payload *OCIPayload
	imageMode := spec.GetImage() != ""
	rootfsTransport := ""
	newRootfs := false
	if imageMode {
		var terr error
		rootfsTransport, terr = resolveRootfsTransport(spec)
		if terr != nil {
			return terr
		}
		newRootfs = rootfsTransport != "legacy"
		if kernelPath == "" {
			kernelPath = SharedKernel
		}
		if !newRootfs {
			rootfsPath = SharedRootfs
		}
		// Payload goes to /perm, not vmDir — see payloadStateDir.
		payloadHome := filepath.Join(payloadStateDir, name)
		if err := os.MkdirAll(payloadHome, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", payloadHome, err)
		}
		pd, pdir, pl, err := d.preparePayload(parentCtx, w, payloadHome, kernelPath, newRootfs)
		if err != nil {
			return fmt.Errorf("prepare payload: %w", err)
		}
		payloadDisk = pd
		payloadDir = pdir
		payload = pl
	}

	tap := tapName(name)
	guestIP := guestIPFor(name)

	if err := setupTAP(tap); err != nil {
		return fmt.Errorf("tap setup %s: %w", tap, err)
	}
	// Egress L2 filtering on the bridge (finding 18): pin the guest's MAC
	// and IP, drop STP/LLDP/pause/VLAN/rogue-DHCP. Defense-in-depth: the
	// applier degrades to a logged warning when no tool is available and
	// never fails the boot.
	applyL2Filter(name, tap, macForName(name), guestIP)

	cmdline := defaultKernelCmdline
	if newRootfs {
		cmdline = rootfsKernelCmdline + " capsule.rootfs=" + rootfsTransport
	}
	cmdline += " " + kernelIPArg(guestIP)
	if extra := strings.TrimSpace(spec.GetKernelCmdlineExtra()); extra != "" {
		cmdline += " " + extra
	}

	// Drives in virtio-mmio attach order. Legacy/BYO mode: vda is the shared
	// rootfs, vdb the ext4 payload when used, user volumes follow. Image-rootfs
	// mode has no rootfs/payload block devices, so user volumes begin at vda.
	var drives []engine.BlockDevice
	if !newRootfs {
		drives = append(drives, engine.BlockDevice{
			Path: rootfsPath,
			// Shared rootfs is attached read-only so the same image backs
			// every running VM. capsule-guest's writable state lives on tmpfs.
			ReadOnly: imageMode,
		})
	}
	if payloadDisk != "" {
		drives = append(drives, engine.BlockDevice{
			Path:     payloadDisk,
			ReadOnly: false,
		})
	}

	// Attach declared volumes as additional block devices. The engine orders
	// virtio-blk devices by attach order, so we track the device letter
	// handed to capsule-guest for each one.
	firstVolumeLetter := byte('a') + byte(len(drives))
	guestMounts, err := d.prepareVolumeDrives(spec.GetMounts(), &drives, firstVolumeLetter)
	if err != nil {
		_ = teardownTAP(tap)
		return fmt.Errorf("prepare volumes: %w", err)
	}

	var shares []engine.Share
	if newRootfs {
		sh := engine.Share{Tag: RootfsShareTag, Path: payloadDir}
		if rootfsTransport == "virtiofs" {
			sh.Transport = engine.ShareVirtioFS
		}
		shares = append(shares, sh)
	} else if imageMode && payloadDir != "" {
		shares = append(shares, engine.Share{Tag: PayloadShareTag, Path: payloadDir})
	}

	// Capture the VM's serial console to a file in the VM state dir. Do not
	// mirror it to capsuled's stderr: capsuled's stderr is the capsule's
	// serial console, where each guest console write blocks in the kernel's
	// 8250 driver (roughly 1 ms/char for 100-char lines under nested KVM).
	// With a 250-line kernel boot that stretches a ~2s VM boot past 20s and
	// risks the 60s guest-ready timeout. `workload logs --serial` reads this
	// file on demand.
	serialFile := filepath.Join(vmDir, "vm-serial.log")
	// Guest-controlled bytes land in this file; keep it owner-only (0600),
	// and open read-write so the rolling cap can compact it in place. The
	// CappedWriter bounds the file to the latest 8 MiB so a guest console
	// flood cannot fill the /run tmpfs.
	serialW, err := os.OpenFile(serialFile, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		_ = teardownTAP(tap)
		return fmt.Errorf("open serial log %s: %w", serialFile, err)
	}
	if err := serialW.Chmod(0o600); err != nil {
		_ = serialW.Close()
		_ = teardownTAP(tap)
		return fmt.Errorf("chmod serial log %s: %w", serialFile, err)
	}
	// The engine now applies the serial cap itself (CappedWriter in
	// Machine.setup, both exec modes), so the raw file is handed over
	// unmodified.

	initrdPath := ""
	if newRootfs {
		initrdPath = filepath.Join(vmDir, "initramfs.cpio.gz")
		if err := writeInitramfsFile(GuestInitBinary, initrdPath); err != nil {
			_ = serialW.Close()
			_ = teardownTAP(tap)
			return fmt.Errorf("build initramfs: %w", err)
		}
	}
	cfg := engine.Config{
		VCPUs:         vcpus,
		MemoryMiB:     uint64(mem),
		KernelPath:    kernelPath,
		Cmdline:       cmdline,
		InitrdPath:    initrdPath,
		BlockDevices:  drives,
		TapName:       tap,
		MAC:           macForName(name),
		VsockGuestCID: 3, // guest CID; 0/1/2 are reserved.
		Shares:        shares,
		Serial:        serialW,
		ExecMode:      ExecMode(),
	}

	machine, err := engine.New(cfg)
	if err != nil {
		_ = serialW.Close()
		_ = teardownTAP(tap)
		return fmt.Errorf("new machine %q: %w", name, err)
	}
	if err := machine.Start(vmDir); err != nil {
		_ = serialW.Close()
		_ = teardownTAP(tap)
		return fmt.Errorf("start machine %q: %w", name, err)
	}

	cleanupStartFailure := func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = machine.Shutdown(shutCtx)
		shutCancel()
		_ = serialW.Close()
		_ = teardownTAP(tap)
	}

	var guestConn *grpc.ClientConn
	if imageMode {
		// Dial capsule-guest over the in-process virtio-vsock transport.
		// Retry until ready.
		readyCtx, readyCancel := context.WithTimeout(parentCtx, guestReadyTimeout)
		conn, err := waitForGuestReady(readyCtx, machine, guestReadyTimeout)
		readyCancel()
		if err != nil {
			cleanupStartFailure()
			return fmt.Errorf("guest agent on vsock: %w", err)
		}
		guestConn = conn

		// When no payload block device is attached (9p-only payload path),
		// pass a non-block-device path so a failed 9p mount cannot
		// accidentally mount a user volume that shifted into /dev/vdb.
		payloadDev := "/dev/vdb"
		if payloadDisk == "" {
			payloadDev = "/dev/null"
		}
		agent := capsulev1.NewGuestAgentClient(guestConn)
		startCtx, startCancel := context.WithTimeout(parentCtx, 10*time.Second)
		req := &capsulev1.StartPayloadRequest{
			PayloadBlockDevice: payloadDev,
			Command:            payload.Command,
			Env:                payload.Env,
			WorkingDir:         payload.Cwd,
			User:               payload.User,
			Chroot:             true,
			Mounts:             guestMounts,
		}
		if newRootfs {
			req.PayloadBlockDevice = ""
		}
		_, err = agent.StartPayload(startCtx, req)
		startCancel()
		if err != nil {
			_ = guestConn.Close()
			cleanupStartFailure()
			return fmt.Errorf("guest StartPayload: %w", err)
		}
	}

	// Install DNAT rules for declared port mappings now that we know the
	// guest IP is up and the VM is accepting traffic. Rule tear-down on
	// Remove uses the same "capsule-vm:<name>" comment to find them.
	if err := applyPortMappings(name, guestIP, spec.GetPorts()); err != nil {
		slog.Warn("port mapping install failed", "workload", name, "err", err)
	}

	// Stash the spec hash so a later EnsureRunning can detect drift and
	// recreate. Best-effort: if write fails we still mark the VM as
	// tracked, just future drift detection won't fire (operator can
	// `workload restart` to force).
	if err := writeSpecHash(vmDir, desiredHash); err != nil {
		slog.Warn("write spec hash", "workload", name, "err", err)
	}

	d.mu.Lock()
	d.vms[name] = &vmState{
		machine:     machine,
		tap:         tap,
		ip:          guestIP,
		guestConn:   guestConn,
		serialFile:  serialW,
		reservedMiB: reserved,
	}
	d.mu.Unlock()
	admitted = true

	slog.Info("microvm started",
		"workload", name,
		"tap", tap,
		"ip", guestIP,
		"vcpus", vcpus,
		"memory_mib", mem,
		"image_mode", imageMode,
		"rootfs_transport", rootfsTransport,
		"payload_share", len(shares) > 0,
		"payload_disk", payloadDisk != "",
		"initrd", initrdPath != "",
		"ports", len(spec.GetPorts()),
	)
	return nil
}

// Remove stops and deletes a VM. Idempotent.
//
// Orphan prevention (finding 29): the tracking entry is kept until the
// machine is confirmed dead. If a Shutdown times out the VM may still be
// running with open fds, so destructive cleanup (state dir, payload dir,
// snapshot) is skipped and the "stuck" condition is surfaced through
// Status; a later Remove retries the shutdown. Phase B (per-VM helper
// process) adds real escalation — SIGKILL of the child — after which
// orphans are impossible.
func (d *Driver) Remove(_ context.Context, name string) error {
	d.mu.Lock()
	s, ok := d.vms[name]
	if ok && s != nil && s.machine != nil && s.machine.Running() {
		d.mu.Unlock()
		if err := d.shutdownUntilDead(s, name); err != nil {
			d.mu.Lock()
			s.stuck = err.Error()
			d.mu.Unlock()
			slog.Warn("vm shutdown stuck; keeping it tracked and skipping destructive cleanup until it dies",
				"workload", name, "err", err)
			return err
		}
		d.mu.Lock()
		s.stuck = ""
		d.mu.Unlock()
	} else if ok && s != nil {
		// Not running (or already torn down): clear any stale stuck mark.
		s.stuck = ""
		d.mu.Unlock()
	} else {
		d.mu.Unlock()
	}

	// TAP name is deterministic from the workload name, so we can clean
	// it up even if we have no in-memory record (e.g. after capsuled restart).
	tap := tapName(name)

	// Always attempt to tear down port mapping rules (identified by
	// iptables comment), even if the in-memory state is gone.
	teardownPortMappings(name)

	if ok && s != nil {
		// Ask the guest agent (if any) to stop the payload gracefully before
		// we tear the VM down. Best effort; ignore errors.
		if s.guestConn != nil {
			stopCtx, stopCancel := context.WithTimeout(context.Background(), 8*time.Second)
			_, _ = capsulev1.NewGuestAgentClient(s.guestConn).Stop(stopCtx, &capsulev1.StopRequest{GraceSeconds: 5})
			stopCancel()
			_ = s.guestConn.Close()
		}
		if s.machine != nil {
			// The machine already went through shutdownUntilDead above if
			// it was running; this final bounded Shutdown is a no-op when
			// it is terminal and catches the not-running-but-unfinalized
			// case.
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			if err := s.machine.Shutdown(shutdownCtx); err != nil {
				slog.Warn("shutdown vmm", "workload", name, "err", err)
			}
			cancel()
		}
		if s.serialFile != nil {
			_ = s.serialFile.Close()
		}
		// Release the admission reservation now that the machine is
		// confirmed dead (finding 13).
		engine.ReleaseVMMemory(s.reservedMiB)
	}

	if err := teardownTAP(tap); err != nil {
		slog.Warn("tap teardown", "tap", tap, "err", err)
	}
	// Remove the bridge L2 egress filter rules tagged for this VM
	// (finding 18). Idempotent; safe when nothing was installed.
	removeL2Filter(name, tap)

	// Tear down the devmapper snapshot so its thin LV is returned to the
	// pool. Safe to call unconditionally — idempotent when no snapshot.
	d.releasePayloadSnapshot(context.Background(), name)

	// Remove state dir.
	_ = os.RemoveAll(filepath.Join(stateDir, name))
	// And the payload staging dir. Unlike stateDir this is on /perm, so it
	// outlives a reboot — without this every deleted VM would leak its
	// payload.ext4 / flattened payload directory (image-sized) onto the
	// disk permanently.
	_ = os.RemoveAll(filepath.Join(payloadStateDir, name))

	// Only now that everything is released can the tracking entry go.
	d.mu.Lock()
	delete(d.vms, name)
	d.mu.Unlock()
	return nil
}

// shutdownUntilDead shuts the machine down with bounded retries and only
// returns success when the engine reports the teardown completed (not
// running anymore). With the helper process the escalation is REAL:
// SIGKILL of the child — after which the VM is dead by construction and
// orphans are impossible (finding 29's completion). In in-process mode
// the only escalation available is another bounded Stop attempt; a
// machine wedged outside KVM_RUN still surfaces "stuck" (tracked, no
// destructive cleanup) until it dies.
func (d *Driver) shutdownUntilDead(s *vmState, name string) error {
	const attempts = 3
	var lastErr error
	for i := 0; i < attempts; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := s.machine.Shutdown(ctx)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		// Escalate: SIGKILL the helper child when there is one. The child
		// is designed to die safely (its teardown paths are all
		// idempotent and the parent reaps via socket EOF).
		if pid := s.machine.HelperPID(); pid != 0 {
			slog.Warn("escalating stuck vm shutdown to SIGKILL of helper child", "workload", name, "pid", pid)
			_ = syscall.Kill(pid, syscall.SIGKILL)
			// The control loop finishes the lifecycle on EOF; give it a
			// moment before the next attempt re-checks Running.
			time.Sleep(2 * time.Second)
			if !s.machine.Running() {
				return nil
			}
			continue
		}
		_ = s.machine.Stop()
		if !s.machine.Running() {
			return nil
		}
	}
	return fmt.Errorf("workload %q: vm still running after %d shutdown attempts: %v (stuck; retried on the next Remove)", name, attempts, lastErr)
}

// Status returns the observed lifecycle state.
func (d *Driver) Status(_ context.Context, name string) (runtime.Status, error) {
	d.mu.Lock()
	s, ok := d.vms[name]
	d.mu.Unlock()
	if !ok {
		return runtime.Status{Phase: runtime.PhaseUnknown}, nil
	}
	if s.machine != nil && s.machine.Running() {
		msg := ""
		// Surface a pending stuck removal (finding 29) while the VM
		// itself is still running: the operator must see why Remove did
		// not complete.
		if s.stuck != "" {
			msg = "removal stuck: " + s.stuck
		}
		return runtime.Status{Phase: runtime.PhaseRunning, Message: msg}, nil
	}
	msg := "microvm exited"
	if s.stuck != "" {
		msg = s.stuck
	} else if s.machine != nil && s.machine.Err() != nil {
		msg = s.machine.Err().Error()
	}
	return runtime.Status{Phase: runtime.PhaseFailed, Message: msg}, nil
}

// --- helpers ---------------------------------------------------------------

func validateSpec(s *capsulev1.MicroVMSpec) error {
	// Image mode: no paths required; we'll pull + build the rootfs.
	if s.GetImage() != "" {
		if s.GetKernelPath() != "" && !strings.HasPrefix(s.GetKernelPath(), "/") {
			return fmt.Errorf("kernel_path must be absolute, got %q", s.GetKernelPath())
		}
		return nil
	}
	// BYO mode: operator must supply kernel + rootfs files.
	if s.GetKernelPath() == "" {
		return fmt.Errorf("either image or kernel_path is required")
	}
	if !strings.HasPrefix(s.GetKernelPath(), "/") {
		return fmt.Errorf("kernel_path must be absolute, got %q", s.GetKernelPath())
	}
	if s.GetRootfsPath() == "" {
		return fmt.Errorf("rootfs_path is required when image is not set")
	}
	if !strings.HasPrefix(s.GetRootfsPath(), "/") {
		return fmt.Errorf("rootfs_path must be absolute, got %q", s.GetRootfsPath())
	}
	if _, err := os.Stat(s.GetKernelPath()); err != nil {
		return fmt.Errorf("kernel_path: %w", err)
	}
	if _, err := os.Stat(s.GetRootfsPath()); err != nil {
		return fmt.Errorf("rootfs_path: %w", err)
	}
	return nil
}

// setupTAP creates a TAP device and attaches it to br0. Idempotent:
// an existing TAP or bridge is fine. Ensures br0 itself exists.
func setupTAP(name string) error {
	if err := ensureBridge(bridgeName); err != nil {
		return fmt.Errorf("ensure bridge %s: %w", bridgeName, err)
	}
	// Try tuntap add; if the name is taken we fall through (could be a
	// stale device from a crashed VM). "File exists"/"Resource busy"
	// are both success-ish — we'll still re-set master/up below so a
	// dangling TAP attached to some other bridge gets corrected.
	addErr := runIP("tuntap", "add", "mode", "tap", "name", name)
	if addErr != nil {
		es := addErr.Error()
		if !strings.Contains(es, "File exists") && !strings.Contains(es, "Resource busy") && !strings.Contains(es, "exists") {
			return addErr
		}
	}
	if err := runIP("link", "set", name, "master", bridgeName); err != nil {
		// If the master-set fails because the TAP is still busy, nuke +
		// recreate once and try again.
		if strings.Contains(err.Error(), "Resource busy") || strings.Contains(err.Error(), "does not exist") {
			_ = runIP("link", "del", name)
			if err2 := runIP("tuntap", "add", "mode", "tap", "name", name); err2 != nil {
				return fmt.Errorf("tap recreate %s: %w", name, err2)
			}
			if err2 := runIP("link", "set", name, "master", bridgeName); err2 != nil {
				return err2
			}
		} else {
			return err
		}
	}
	if err := runIP("link", "set", name, "up"); err != nil {
		return err
	}
	return nil
}

// ensureBridge creates the capsule bridge with the CNI gateway IP if it
// doesn't already exist. CNI's bridge plugin creates it on first use for
// containers, but VM workloads may run before any bridge container has.
// Also installs the MASQUERADE rule so VM traffic reaches the outside.
func ensureBridge(name string) error {
	if _, err := os.Stat("/sys/class/net/" + name); err != nil {
		if err := runIP("link", "add", "name", name, "type", "bridge"); err != nil {
			if !strings.Contains(err.Error(), "File exists") {
				return err
			}
		}
		_ = runIP("addr", "add", vmSubnetGateway+"/16", "dev", name)
		if err := runIP("link", "set", name, "up"); err != nil {
			return err
		}
	}
	// MASQUERADE VM traffic going out any non-bridge interface. Idempotent
	// via iptables -C: only add if not present. CNI's bridge plugin adds a
	// similar rule for containers but it's scoped to container IPs; VMs
	// have their own .254.x range that CNI doesn't know about.
	return ensureMasquerade(name)
}

// ensureMasquerade adds `iptables -t nat -A POSTROUTING -s 172.20.0.0/16
// ! -o br0 -j MASQUERADE` if not already present. Without this, ping
// from inside a VM times out at the bridge.
func ensureMasquerade(bridge string) error {
	src := "172.20.0.0/16"
	args := []string{"-t", "nat", "-s", src, "!", "-o", bridge, "-j", "MASQUERADE"}
	// -C (check) exits 0 if present, non-zero otherwise.
	checkArgs := append([]string{"-t", "nat", "-C", "POSTROUTING"}, args[2:]...)
	if err := exec.Command("/usr/sbin/iptables", checkArgs...).Run(); err == nil {
		return nil
	}
	appendArgs := append([]string{"-t", "nat", "-A", "POSTROUTING"}, args[2:]...)
	out, err := exec.Command("/usr/sbin/iptables", appendArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables masquerade: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func teardownTAP(name string) error {
	// `ip link del` returns non-zero if the link isn't there; treat as
	// success so Remove is idempotent.
	_ = runIP("link", "del", name)
	return nil
}

func runIP(args ...string) error {
	boot.ExecMu.Lock()
	defer boot.ExecMu.Unlock()
	cmd := exec.Command("/sbin/ip", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// specHashFile is where each VM's runtime.SpecHash gets stashed so a
// later EnsureRunning tick can detect spec drift after an operator
// re-apply. Lives in vmDir alongside vm-serial.log and disappears with the
// rest of that dir on Remove.
const specHashFile = "spec.hash"

func readSpecHash(vmDir string) string {
	b, err := os.ReadFile(filepath.Join(vmDir, specHashFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func writeSpecHash(vmDir, hash string) error {
	return os.WriteFile(filepath.Join(vmDir, specHashFile), []byte(hash), 0o644)
}
