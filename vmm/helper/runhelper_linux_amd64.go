//go:build linux && amd64

package helper

// RunHelper is the child entry point: capsuled re-executes its own binary
// with CAPSULE_VMM_HELPER=1 and this function takes over the process.
//
// Threat-model rationale (this is the jailer replacement): a malicious
// guest can trigger bugs in the device models. In helper mode those bugs
// land in THIS process — not in capsuled (PID 1 with every other
// workload, all capabilities, the API, the database). The child's
// isolation ladder, applied before the engine touches any guest state:
//
//   - fd handoff only: the child never held capsuled's address space —
//     it is a fresh exec of the same binary, receiving exactly the
//     descriptors it needs (verified by kind-specific probes);
//   - no_new_privs + zero capability bounding set + empty capsets;
//   - setuid to the unprivileged capsule-vm identity when resolvable
//     (root-with-zero-caps fallback otherwise, logged);
//   - Landlock allowlist covering ONLY the serial log (write) and the
//     payload share directories (rw);
//   - hand-built seccomp BPF allowlist with ioctl restricted to the
//     handed-off fds, default action KILL (or LOG+allow under
//     CAPSULE_VMM_SECCOMP_DEBUG=1 for the live tuning capture);
//   - per-VM cgroup (memory.max/cpu.max/pids.max) placed by the parent.
//
// If any isolation step cannot be established the child exits non-zero
// rather than running unconfined (except Landlock-on-old-kernel and the
// documented no-user fallback, both logged and non-fatal by design).

import (
	"fmt"
	"log/slog"
	"os"

	"golang.org/x/sys/unix"
)

// ChildRunner runs the VM engine inside the already-confined child. The
// vmm package registers its implementation here via init() (dependency
// direction: engine→helper; the helper package never imports the engine).
// The runner owns the control channel from Ready onward: it waits for the
// run frame, drives the vCPU loops, and answers stop with an exit frame.
var ChildRunner func(b Bootstrap, fds *HandoffFDs, ctrl *os.File) error

// RunHelper performs the child bootstrap and then runs the engine. It
// never returns normally: on any failure it logs and exits the process
// with a non-zero code (the parent observes EOF/exit and reports the VM
// failure); on success it runs until the VM stops, then exits 0/1
// depending on the engine's exit reason.
func RunHelper() error {
	ctrl, b, isHelper, err := ParseBootstrapEnv()
	if !isHelper {
		return fmt.Errorf("helper: RunHelper called without %s=1", EnvMarker)
	}
	if err != nil {
		slog.Error("helper: bootstrap parse failed", "err", err)
		os.Exit(2)
	}
	defer ctrl.Close()

	debug := os.Getenv(EnvSeccompDebug) == "1" || b.SeccompDebug

	// 1. Receive + verify the handoff fds. The parent sends one
	// SCM_RIGHTS message right after exec; this must complete before
	// anything else so the parent cannot observe a half-bootstrapped
	// child.
	ctrlRaw := int(ctrl.Fd())
	if err := unix.SetNonblock(ctrlRaw, false); err != nil {
		slog.Error("helper: control fd setup failed", "err", err)
		os.Exit(2)
	}
	fds, err := ReceiveFDs(ctrlRaw, b)
	if err != nil {
		slog.Error("helper: fd handoff failed", "err", err)
		os.Exit(3)
	}
	if err := VerifyFDs(fds, b); err != nil {
		slog.Error("helper: fd verification failed", "err", err)
		os.Exit(4)
	}

	// 2. Drop privileges.
	if err := DropPrivileges(b.RuntimeUID, b.RuntimeGID); err != nil {
		slog.Error("helper: privilege drop failed", "err", err)
		os.Exit(5)
	}

	// 3. Landlock the filesystem (non-fatal on unsupported kernels).
	paths := append([]string(nil), b.LandlockPaths...)
	writePaths := append([]string(nil), b.LandlockWritePaths...)
	if b.SerialPath != "" {
		writePaths = append(writePaths, b.SerialPath)
	}
	if err := applyLandlock(paths, writePaths); err != nil {
		// Failure here is a construction error (bad path, E2BIG) — log
		// loudly but continue: seccomp still bounds the syscall surface
		// and the share backends confine themselves.
		slog.Warn("helper: landlock application incomplete", "err", err)
	}

	// 4. Seccomp. This is the last gate: after it, the only syscalls the
	// child can make are the engine's.
	allFDs := append(fds.AllFDs(), ctrlRaw)
	if err := applySeccomp(allFDs, debug); err != nil {
		slog.Error("helper: seccomp apply failed; refusing to run unconfined", "err", err)
		os.Exit(6)
	}

	// 5. Tell the parent the bootstrap is complete, then enter the
	// engine, which owns the run/stop/exit control loop from here on.
	if err := WriteFrame(ctrl, Frame{Type: TypeReady}); err != nil {
		slog.Error("helper: ready frame failed", "err", err)
		os.Exit(7)
	}

	if ChildRunner == nil {
		slog.Error("helper: engine child runner not linked into this binary")
		os.Exit(8)
	}
	if err := ChildRunner(b, fds, ctrl); err != nil {
		// The engine's runner reports its own exit frames; a non-nil
		// error here is an engine-bootstrap failure (device construction
		// etc). Report it and die — the parent sees EOF/exit and fails
		// the VM.
		slog.Error("helper: engine child failed", "err", err)
		_ = WriteFrame(ctrl, Frame{Type: TypeExit, Code: 1, Reason: err.Error()})
		os.Exit(9)
	}
	return nil
}
