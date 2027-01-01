package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
)

// Bootstrap is the config the parent passes to the child through the
// environment (CAPSULE_VMM_BOOTSTRAP, JSON). It carries everything the
// child needs to run the VM that is NOT privilege-dependent: the parent
// already opened every device fd, loaded the kernel into the memfd and
// computed the CPUID mask; those ride over SCM_RIGHTS and in this struct.

// CPUIDEntryJSON is one CPUID leaf for the wire.
type CPUIDEntryJSON struct {
	Function uint32 `json:"function"`
	Index    uint32 `json:"index"`
	EAX      uint32 `json:"eax"`
	EBX      uint32 `json:"ebx"`
	ECX      uint32 `json:"ecx"`
	EDX      uint32 `json:"edx"`
}

// ShareSpec is one share the child exports.
type ShareSpec struct {
	Tag       string `json:"tag"`
	Path      string `json:"path"`
	VirtioFS  bool   `json:"virtiofs"`
	MaxBytes  uint64 `json:"maxBytes,omitempty"`
	MaxInodes uint64 `json:"maxInodes,omitempty"`
}

// Bootstrap describes the VM for the child.
type Bootstrap struct {
	// Name is the workload name (cgroup name, logging).
	Name string `json:"name"`
	// VCPUs is the vCPU count; VCPUFDs arrive in order after the VM fd.
	VCPUs int `json:"vcpus"`
	// MemoryMiB is the guest RAM size.
	MemoryMiB uint64 `json:"memoryMiB"`
	// Entry is the kernel entry RIP the parent computed while loading the
	// ELF into the memfd.
	Entry uint64 `json:"entry"`
	// CPUID is the normalized leaf list to install per vCPU.
	CPUID []CPUIDEntryJSON `json:"cpuid,omitempty"`
	// VsockGuestCID is the guest CID (0 → engine default 3).
	VsockGuestCID uint64 `json:"vsockGuestCID,omitempty"`
	// MAC is the guest NIC MAC; empty means no net device (no TAP fd).
	MAC string `json:"mac,omitempty"`
	// BlockReadOnly parallels the handed-off block fds (one flag each).
	BlockReadOnly []bool `json:"blockReadOnly,omitempty"`
	// Shares are the payload/rootfs exports (paths must be inside the
	// Landlock scope and readable by the runtime uid).
	Shares []ShareSpec `json:"shares,omitempty"`
	// SerialPath is the VM's serial log (a Landlock write path).
	SerialPath string `json:"serialPath,omitempty"`
	// LandlockPaths/LandlockWritePaths name the rw/write-only Landlock
	// scopes (share dirs; serial log).
	LandlockPaths       []string `json:"landlockPaths,omitempty"`
	LandlockWritePaths  []string `json:"landlockWritePaths,omitempty"`
	// RuntimeUID/RuntimeGID is the unprivileged identity to drop to. Zero
	// means "no capsule-vm user resolvable": run root with zero
	// capabilities (logged by the child).
	RuntimeUID uint32 `json:"runtimeUid,omitempty"`
	RuntimeGID uint32 `json:"runtimeGid,omitempty"`
	// SeccompDebug switches the filter's default action to
	// SECCOMP_RET_LOG (log + allow) for the live tuning capture.
	SeccompDebug bool `json:"seccompDebug,omitempty"`
	// KVMVCPUMmapSize is the KVM_GET_VCPU_MMAP_SIZE result the parent
	// obtained (the child cannot re-derive it after dropping privileges
	// without another /dev/kvm open).
	KVMVCPUMmapSize int `json:"kvmVcpuMmapSize"`
}

// fd-count arithmetic shared by parent (must send) and child (must
// receive): vm, vcpus, memfd, tap (0/1), blocks, serial, listener.
func expectedFDCount(b Bootstrap) int {
	n := 1 /*vm*/ + b.VCPUs + 1 /*memfd*/ + len(b.BlockReadOnly) + 1 /*serial*/ + 1 /*listener*/
	if b.MAC != "" {
		n++
	}
	return n
}

// Env var names of the child contract.
const (
	EnvMarker      = "CAPSULE_VMM_HELPER"
	EnvCtrlFD      = "CAPSULE_VMM_CTRL_FD"
	EnvBootstrap   = "CAPSULE_VMM_BOOTSTRAP"
	EnvSeccompDebug = "CAPSULE_VMM_SECCOMP_DEBUG"
)

// ParseBootstrapEnv reads the child's env contract. Returns the control
// file, the bootstrap and whether the process is a helper child at all.
func ParseBootstrapEnv() (*os.File, Bootstrap, bool, error) {
	if os.Getenv(EnvMarker) != "1" {
		return nil, Bootstrap{}, false, nil
	}
	fdEnv := os.Getenv(EnvCtrlFD)
	fd, err := strconv.Atoi(fdEnv)
	if err != nil || fd < 0 {
		return nil, Bootstrap{}, true, fmt.Errorf("helper: bad %s=%q", EnvCtrlFD, fdEnv)
	}
	f := os.NewFile(uintptr(fd), "capsule-vmm-control")
	if f == nil {
		return nil, Bootstrap{}, true, errors.New("helper: control fd is not a file")
	}
	raw := os.Getenv(EnvBootstrap)
	var b Bootstrap
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		_ = f.Close()
		return nil, Bootstrap{}, true, fmt.Errorf("helper: bad %s: %w", EnvBootstrap, err)
	}
	return f, b, true, nil
}
