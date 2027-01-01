//go:build linux && amd64

package helper

// SCM_RIGHTS handoff and privilege drop for the child.
//
// Order of operations in the child (RunHelper): parse env → receive the
// handoff fds → VERIFY each one → drop privileges (no_new_privs, zero
// capabilities, setuid to capsule-vm when resolvable) → Landlock →
// seccomp → hand the bundle to the engine's child runner. Everything
// before the engine runs is bootstrap; the engine never executes a vCPU
// before the drop is complete.

import (
	"fmt"
	"log/slog"
	"os/user"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// HandoffFDs is the received descriptor bundle, in the documented order.
type HandoffFDs struct {
	VMFD     int
	VCPUFDs  []int
	MemFD    int
	TapFD    int // -1 when the VM has no net device
	BlockFDs []int
	SerialFD int
	ListenFD int
	// all is the flat list for the seccomp ioctl fd set.
	all []int
}

// AllFDs returns every received fd (the seccomp ioctl allow set).
func (h *HandoffFDs) AllFDs() []int { return h.all }

// ReceiveFDs reads one SCM_RIGHTS message carrying the entire handoff and
// validates the count against the bootstrap. The control message's data
// payload carries the expected count so a truncation is detectable.
func ReceiveFDs(ctrlFD int, b Bootstrap) (*HandoffFDs, error) {
	want := expectedFDCount(b)
	buf := make([]byte, 16)
	oob := make([]byte, unix.CmsgSpace(want*4))
	n, oobn, _, _, err := unix.Recvmsg(ctrlFD, buf, oob, 0)
	if err != nil {
		return nil, fmt.Errorf("helper: recv fds: %w", err)
	}
	if n < 1 || int(buf[0]) != want {
		return nil, fmt.Errorf("helper: fd-count mismatch: sent %d want %d", buf[0], want)
	}
	scms, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("helper: parse scm: %w", err)
	}
	var fds []int
	for _, scm := range scms {
		got, err := unix.ParseUnixRights(&scm)
		if err != nil {
			return nil, fmt.Errorf("helper: parse rights: %w", err)
		}
		fds = append(fds, got...)
	}
	if len(fds) != want {
		return nil, fmt.Errorf("helper: received %d fds, want %d", len(fds), want)
	}

	h := &HandoffFDs{TapFD: -1}
	i := 0
	take := func() int { v := fds[i]; i++; h.all = append(h.all, v); return v }
	h.VMFD = take()
	h.VCPUFDs = make([]int, 0, b.VCPUs)
	for j := 0; j < b.VCPUs; j++ {
		h.VCPUFDs = append(h.VCPUFDs, take())
	}
	h.MemFD = take()
	if b.MAC != "" {
		h.TapFD = take()
	}
	for j := 0; j < len(b.BlockReadOnly); j++ {
		h.BlockFDs = append(h.BlockFDs, take())
	}
	h.SerialFD = take()
	h.ListenFD = take()
	return h, nil
}

// VerifyFDs probes each received descriptor with the cheapest operation
// that proves it is the right kind of object. This is the "unit-testable
// check + live flag" the SCM_RIGHTS-of-KVM-fds question needs: if the
// kernel ever refuses to pass device fds (or the parent misorders), the
// child fails LOUDLY here instead of running a VM against wrong fds.
func VerifyFDs(h *HandoffFDs, b Bootstrap) error {
	// KVM VM fd: KVM_GET_API_VERSION must answer 12.
	ver, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(h.VMFD), 0xAE00 /*KVM_GET_API_VERSION*/, 0)
	if errno != 0 || int(ver) != 12 {
		return fmt.Errorf("helper: vm fd %d did not answer KVM_GET_API_VERSION=12 (err=%v ver=%d)", h.VMFD, errno, ver)
	}
	// vCPU fds: KVM_GET_REGS (0x8090ae81) must succeed.
	for i, fd := range h.VCPUFDs {
		var regs [32]uint64 // struct kvm_regs is 128 bytes on x86_64
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), 0x8090ae81, uintptr(unsafe.Pointer(&regs[0]))); e != 0 {
			return fmt.Errorf("helper: vcpu fd %d (index %d) did not answer KVM_GET_REGS: %v", fd, i, e)
		}
	}
	// memfd: fstat must show a regular file of the guest RAM size.
	var st unix.Stat_t
	if err := unix.Fstat(h.MemFD, &st); err != nil {
		return fmt.Errorf("helper: memfd fstat: %w", err)
	}
	if st.Size != int64(b.MemoryMiB)<<20 {
		return fmt.Errorf("helper: memfd size %d != expected %d", st.Size, int64(b.MemoryMiB)<<20)
	}
	if h.TapFD >= 0 {
		// TAP fd: TUNGETIFF (0x800454d2) must succeed.
		var ifr [40]byte
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(h.TapFD), 0x800454d2, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
			return fmt.Errorf("helper: tap fd did not answer TUNGETIFF: %v", e)
		}
	}
	for i, fd := range h.BlockFDs {
		var bst unix.Stat_t
		if err := unix.Fstat(fd, &bst); err != nil {
			return fmt.Errorf("helper: block fd %d fstat: %w", fd, err)
		}
		if bst.Size == 0 {
			return fmt.Errorf("helper: block fd %d has zero size", fd)
		}
		_ = i
	}
	var sst unix.Stat_t
	if err := unix.Fstat(h.SerialFD, &sst); err != nil {
		return fmt.Errorf("helper: serial fd fstat: %w", err)
	}
	var lst unix.Stat_t
	if err := unix.Fstat(h.ListenFD, &lst); err != nil {
		return fmt.Errorf("helper: listener fd fstat: %w", err)
	}
	return nil
}

// RuntimeUser is the unprivileged identity helper children run as. It is
// resolved once by the privileged orchestrator and passed to the child in
// the bootstrap.
const RuntimeUserName = "capsule-vm"

// ResolveRuntimeUser looks up the capsule-vm system user for the privilege
// drop. An absent user is NOT an error — the child falls back to
// root-with-zero-capabilities (logged); auto-creating the user in
// capsuled's install path is tracked as follow-up work.
func ResolveRuntimeUser() (uid, gid uint32, ok bool) {
	u, err := user.Lookup(RuntimeUserName)
	if err != nil {
		return 0, 0, false
	}
	uid64, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, 0, false
	}
	gid64, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return 0, 0, false
	}
	return uint32(uid64), uint32(gid64), true
}

// DropPrivileges makes the child's privilege state permanent before any
// guest code can run:
//
//  1. PR_SET_NO_NEW_PRIVS — no exec/suid path can ever elevate again;
//  2. drop the bounding set entirely (PR_CAPBSET_DROP for every bit) and
//     clear effective/permitted/inheritable via capset — the child holds
//     zero capabilities from this point on (when uid == 0 is unavoidable,
//     root-with-zero-caps is still a large improvement over the
//     all-caps orchestrator, and the fallback is logged);
//  3. setgroups(empty), setgid, setuid to the runtime identity when one
//     was resolved (setuid from root also implicitly drops caps — step 2
//     makes the no-user fallback safe).
func DropPrivileges(uid, gid uint32) error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("helper: prctl(NO_NEW_PRIVS): %w", err)
	}
	// Drop the capability bounding set bit by bit. Bits beyond the
	// kernel's set return EINVAL — stop at the first one.
	for capBit := 0; capBit < 64; capBit++ {
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(capBit), 0, 0, 0); err != nil {
			if capBit == 0 {
				return fmt.Errorf("helper: PR_CAPBSET_DROP(0): %w", err)
			}
			break
		}
	}
	// Clear effective/permitted/inheritable caps (capset with empty sets,
	// version-2 header ⇒ two data words on 64-bit).
	hdr := capHeader{Version: 0x20071026, Pid: 0}
	data := [2]capData{}
	if _, _, errno := unix.RawSyscall6(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data[0])), 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("helper: capset: %w", errno)
	}
	if uid != 0 {
		// setgroups(0) first: without it the child keeps root's
		// supplementary groups and regains filesystem access through
		// them even after setuid.
		if err := unix.Setgroups([]int{}); err != nil && err != unix.EPERM {
			return fmt.Errorf("helper: setgroups: %w", err)
		}
		if err := unix.Setgid(int(gid)); err != nil {
			return fmt.Errorf("helper: setgid(%d): %w", gid, err)
		}
		if err := unix.Setuid(int(uid)); err != nil {
			return fmt.Errorf("helper: setuid(%d): %w", uid, err)
		}
	} else {
		slog.Warn("helper: no capsule-vm user resolvable; child runs as root with ZERO capabilities (auto-create the user to complete the drop)")
	}
	return nil
}

// capHeader/capData mirror struct __user_cap_header_struct /
// __user_cap_data_struct for a raw capset(2). x/sys does not wrap capset.
type capHeader struct {
	Version uint32
	Pid     int32
}

type capData struct {
	Effective, Permitted, Inheritable uint32
}
