//go:build linux && amd64

package helper

// Landlock ruleset for the helper child (kernel-level filesystem
// confinement, on top of the share backends' own openat2 confinement).
//
// Scope: ONLY the paths the child legitimately touches — the VM's serial
// log (write) and its payload share directories (rw, because the 9p/FUSE
// backends run in the child). Everything else on the host filesystem
// becomes inaccessible to the child at the LSM layer, independent of any
// path-handling bug.
//
// Kernel support is probed first (Landlock ABI via
// landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)); an
// unsupported or disabled kernel is logged and skipped — non-fatal, since
// the share backends' openat2 confinement still holds and seccomp still
// bounds the syscall surface.

import (
	"fmt"
	"log/slog"
	"unsafe"

	"golang.org/x/sys/unix"
)

// landlockAccessBits is what the child grants: read+write file content,
// read directories, create entries (regular files/dirs/fifos/symlinks),
// rename/remove within the scope, and ioctl on regular files within it
// (ABI >= 5 adds IOCTL_DEV; it is added only when supported).
func landlockAccessBits(abiVersion uint32) uint64 {
	acc := uint64(0) |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_TRUNCATE
	if abiVersion >= 5 {
		acc |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	return acc
}

// landlockProbeABI returns the kernel's Landlock ABI version, or 0 when
// unsupported.
func landlockProbeABI() uint32 {
	ver, _, errno := unix.RawSyscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0,
		uintptr(unix.LANDLOCK_CREATE_RULESET_VERSION))
	if errno != 0 {
		return 0
	}
	return uint32(ver)
}

// applyLandlock installs a Landlock ruleset allowing rw access under the
// given paths (plus write to each serial path). Best-effort: an unsupported
// kernel logs and returns nil.
func applyLandlock(paths []string, writePaths []string) error {
	abi := landlockProbeABI()
	if abi == 0 {
		slog.Warn("helper: landlock unsupported on this kernel; skipping FS confinement (seccomp and fd handoff still bound the child)")
		return nil
	}
	acc := landlockAccessBits(abi)

	// Create the ruleset handling the highest handled-ABI access bits.
	handled := acc
	if abi < 5 {
		handled &^= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	rsAttr := unix.LandlockRulesetAttr{Access_fs: handled}
	fd, _, errno := unix.RawSyscall(unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&rsAttr)), unsafe.Sizeof(rsAttr), 0)
	if errno != 0 {
		// Some kernels support fewer bits than we asked for; retry with
		// just the core set (ABI 1).
		rsAttr.Access_fs &= ^uint64(unix.LANDLOCK_ACCESS_FS_TRUNCATE) &^
			unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
		fd, _, errno = unix.RawSyscall(unix.SYS_LANDLOCK_CREATE_RULESET,
			uintptr(unsafe.Pointer(&rsAttr)), unsafe.Sizeof(rsAttr), 0)
		if errno != 0 {
			slog.Warn("helper: landlock create_ruleset failed; skipping FS confinement", "err", errno)
			return nil
		}
	}
	rulesetFD := int(fd)
	defer unix.Close(rulesetFD)

	addPath := func(path string, access uint64) error {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		attr := unix.LandlockPathBeneathAttr{
			Allowed_access: access,
			Parent_fd:      int32(fd),
		}
		return rawLandlockAddRule(rulesetFD, &attr)
	}
	for _, p := range paths {
		if err := addPath(p, acc); err != nil {
			return fmt.Errorf("helper: landlock add %s: %w", p, err)
		}
	}
	for _, p := range writePaths {
		if err := addPath(p, acc); err != nil {
			return fmt.Errorf("helper: landlock add write %s: %w", p, err)
		}
	}

	// Restrict: no_new_privs first (required to self-restrict without caps).
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("helper: landlock prctl: %w", err)
	}
	if _, _, errno := unix.RawSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0); errno != 0 {
		// E2BIG: too many rules — degrade instead of failing the VM.
		slog.Warn("helper: landlock restrict_self failed; FS confinement not applied", "err", errno)
		return nil
	}
	return nil
}

// rawLandlockAddRule issues landlock_add_rule(rulesetFD,
// LANDLOCK_RULE_PATH_BENEATH, attr, 0) — x/sys has the types but no
// wrapper.
func rawLandlockAddRule(rulesetFD int, attr *unix.LandlockPathBeneathAttr) error {
	_, _, errno := unix.RawSyscall(unix.SYS_LANDLOCK_ADD_RULE,
		uintptr(rulesetFD), uintptr(1 /*LANDLOCK_RULE_PATH_BENEATH*/), uintptr(unsafe.Pointer(attr)))
	if errno != 0 {
		return errno
	}
	return nil
}
