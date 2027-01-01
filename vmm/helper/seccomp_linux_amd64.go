//go:build linux && amd64

package helper

// The child's seccomp allowlist, hand-built classic BPF (no libseccomp, no
// cgo — the vmm tree stays stdlib + x/sys).
//
// This list was built by static analysis of what the engine's run loop
// actually executes: KVM ioctls on the handed-off fds, guest-memory
// management, the virtio device models (TAP read/write/poll, block, vsock,
// 9p/FUSE share backends), the Go runtime (futex-driven scheduler,
// sigaltstack, GC madvise, rseq/membarrier), the unix-socket vsock bridge
// and the confined share backends (openat2/*at FS ops inside the Landlock
// scope).
//
// IT IS EXPECTED TO NEED LIVE TUNING: the local dev host has no KVM, so the
// first real capture has to happen on the live box. Two levers:
//
//   - CAPSULE_VMM_SECCOMP_DEBUG=1 switches the default action to
//     SECCOMP_RET_LOG: every non-allowlisted syscall is logged by the
//     kernel (audit / dmesg "seccomp" lines) AND ALLOWED, so booting a VM
//     under that flag records the true syscall set (`ausearch -sc seccomp`
//     or dmesg). Tighten this list against that output next round.
//   - In production the default action is KILL: a missing entry fails the
//     VM visibly (child dies, reconciler recreates) — never a silent hole.
//
// The ioctls are fd-restricted by the BPF builder to the descriptors the
// parent handed off (KVM vm/vcpu, TAP, block devices); everything else on
// this list is allowed unconditionally.

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// childSyscallAllowlist returns the syscall numbers the engine run loop
// needs (x86_64).
func childSyscallAllowlist() []uint32 {
	return []uint32{
		// KVM run loop + vCPU ioctls (fd-restricted separately).
		unix.SYS_IOCTL,
		// Guest RAM: the memfd mapping and its lifecycle.
		unix.SYS_MMAP, unix.SYS_MUNMAP, unix.SYS_MPROTECT, unix.SYS_MADVISE,
		unix.SYS_FTRUNCATE, unix.SYS_FALLOCATE,
		// Descriptor plumbing.
		unix.SYS_READ, unix.SYS_WRITE, unix.SYS_READV, unix.SYS_WRITEV,
		unix.SYS_PREAD64, unix.SYS_PWRITE64,
		unix.SYS_CLOSE, unix.SYS_DUP, unix.SYS_DUP3, unix.SYS_FCNTL,
		unix.SYS_LSEEK, unix.SYS_FSYNC, unix.SYS_FDATASYNC, unix.SYS_FLOCK,
		// Unix sockets: vsock bridge + control channel (AF_UNIX enforced
		// where the ABI exposes it: socket/socketpair check the domain).
		unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_BIND,
		unix.SYS_LISTEN, unix.SYS_ACCEPT4, unix.SYS_SENDTO, unix.SYS_RECVFROM,
		unix.SYS_SENDMSG, unix.SYS_RECVMSG, unix.SYS_SHUTDOWN,
		unix.SYS_GETSOCKOPT, unix.SYS_SETSOCKOPT, unix.SYS_GETSOCKNAME,
		unix.SYS_GETPEERNAME,
		// Blocking/waking primitives (Go runtime netpoller + sched).
		unix.SYS_FUTEX, unix.SYS_EPOLL_CREATE1, unix.SYS_EPOLL_CTL,
		unix.SYS_EPOLL_PWAIT, unix.SYS_EPOLL_PWAIT2, unix.SYS_POLL,
		unix.SYS_PPOLL, unix.SYS_PIPE2, unix.SYS_EVENTFD2,
		// Go runtime thread creation: the scheduler/GC spawn OS threads
		// lazily through clone(2). (Flags cannot be meaningfully
		// restricted by classic BPF — seccomp userspace notification is
		// out of scope; the child is otherwise unprivileged, so a clone
		// cannot elevate anything.)
		unix.SYS_CLONE, unix.SYS_CLONE3, unix.SYS_SET_TID_ADDRESS,
		// Time.
		unix.SYS_CLOCK_GETTIME, unix.SYS_CLOCK_NANOSLEEP, unix.SYS_NANOSLEEP,
		unix.SYS_GETTIMEOFDAY, unix.SYS_SETITIMER,
		// Process/thread control (Go runtime + per-VM stop signalling).
		unix.SYS_EXIT, unix.SYS_EXIT_GROUP, unix.SYS_RT_SIGACTION,
		unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK,
		unix.SYS_TGKILL, unix.SYS_GETPID, unix.SYS_GETTID,
		unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY,
		unix.SYS_RSEQ, unix.SYS_MEMBARRIER,
		// File metadata/status (share backends + serial log).
		unix.SYS_FSTAT, unix.SYS_NEWFSTATAT, unix.SYS_FSTATFS,
		unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHOWN, unix.SYS_FCHOWNAT,
		unix.SYS_UTIMENSAT,
		// Confined share backends: openat2/*at confined FS ops inside the
		// Landlock scope; getdents64 is the directory stream. Plain
		// open(2) stays (the confined root's initial openat2-equivalent
		// entry uses it on the share root); Landlock is the primary
		// filesystem guard — open() can only succeed inside the scope.
		unix.SYS_OPEN, unix.SYS_OPENAT, unix.SYS_OPENAT2, unix.SYS_GETDENTS64,
		unix.SYS_UNLINKAT, unix.SYS_MKDIRAT, unix.SYS_RENAMEAT,
		unix.SYS_RENAMEAT2, unix.SYS_SYMLINKAT, unix.SYS_LINKAT,
		unix.SYS_MKNODAT, unix.SYS_READLINKAT,
		// Misc the runtime/backends touch.
		unix.SYS_GETRANDOM, unix.SYS_PRCTL,
	}
}

// applySeccomp loads the BPF filter into the current process. debugLog
// switches the default action to SECCOMP_RET_LOG (log + allow); ioctl is
// restricted to the passed fd numbers. An error means the filter could not
// be installed: the caller must NOT continue as an unconfined child
// silently (helper mode's contract), but Landlock-style kernel gaps are
// handled at their own call site — seccomp installation failing is
// treated as fatal because every supported kernel has it.
func applySeccomp(fds []int, debugLog bool) error {
	nrList := childSyscallAllowlist()
	seen := make(map[uint32]bool, len(nrList))
	nr := make([]uint32, 0, len(nrList))
	for _, v := range nrList {
		if !seen[v] {
			seen[v] = true
			nr = append(nr, v)
		}
	}

	fdWords := make([]uint32, 0, len(fds))
	for _, fd := range fds {
		if fd < 0 || fd > 0x7fffffff {
			continue
		}
		fdWords = append(fdWords, uint32(fd))
	}
	prog := buildSeccompProgram(seccompPolicy{
		AllowNR:    nr,
		IoctlNR:    unix.SYS_IOCTL,
		IoctlFDs:   fdWords,
		DefaultLog: debugLog,
	})

	insns := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		insns[i] = unix.SockFilter{Code: in.Code, Jt: in.Jt, Jf: in.Jf, K: in.K}
	}
	fprog := &unix.SockFprog{Len: uint16(len(insns)), Filter: &insns[0]}

	// PR_SET_NO_NEW_PRIVS is both a load requirement and part of the
	// privilege-drop contract (no exec-into-more-privilege).
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("helper: prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	// x/sys has no seccomp(2) wrapper; the syscall is
	// seccomp(SET_MODE_FILTER, 0, prog).
	_, _, errno := unix.RawSyscall6(unix.SYS_SECCOMP, uintptr(unix.SECCOMP_MODE_FILTER), 0,
		uintptr(unsafe.Pointer(fprog)), 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("helper: seccomp(SET_MODE_FILTER): %w", errno)
	}
	return nil
}
