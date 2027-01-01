package helper

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Per-VM cgroup v2 limits (audit finding 13's real enforcement half).
//
// capsuled (privileged) creates a cgroup per VM at
// <cgroupRoot>/capsule-vm.<name>/ and moves the helper child into it.
// Limits:
//
//	memory.max = spec RAM + 256 MiB overhead (the child's own heap, KVM
//	             bookkeeping, device buffers, share backends)
//	cpu.max    = vCPUs × 100000/100000 (one core per vCPU, period 100 ms)
//	pids.max   = 4096 (Go runtime + device goroutines; far fewer)
//
// The controller enabling ("+memory +cpu" in cgroup.subtree_control) is
// written on the parent cgroup; the delegate-write helpers below are pure
// file operations so they are unit-testable with a fake cgroupfs tree.
//
// Best-effort + logged: if the cgroup tree is not writable (nested
// container, cgroup v1 host) the child still runs; the memory-admission
// checks from vmm/admission.go remain the primary bound in that case.

// CgroupSpec is the limit set for one VM's cgroup.
type CgroupSpec struct {
	// Name is the cgroup directory name (capsule-vm.<workload>).
	Name string
	// MemoryMaxBytes is the memory.max value (spec RAM + overhead).
	MemoryMaxBytes int64
	// CPUQuotaUSec is cpu.max's quota in µs per CPUPeriodUSec µs period.
	CPUQuotaUSec int64
	// CPUPeriodUSec is cpu.max's period.
	CPUPeriodUSec int64
	// PidsMax is pids.max.
	PidsMax int64
}

// DefaultCgroupOverheadBytes is the extra memory granted beyond spec RAM
// for the helper process itself.
const DefaultCgroupOverheadBytes = 256 << 20

// DefaultCgroupPidsMax bounds the child's pid count.
const DefaultCgroupPidsMax = 4096

// CGroupV2Root is the standard v2 mount point.
const CGroupV2Root = "/sys/fs/cgroup"

// NewCgroupSpec builds the default spec for a VM of ramBytes and vcpus.
func NewCgroupSpec(name string, ramBytes int64, vcpus int) CgroupSpec {
	return CgroupSpec{
		Name:           "capsule-vm." + name,
		MemoryMaxBytes: ramBytes + DefaultCgroupOverheadBytes,
		CPUQuotaUSec:   int64(vcpus) * 100000,
		CPUPeriodUSec:  100000,
		PidsMax:        DefaultCgroupPidsMax,
	}
}

// writeCgroupFiles materialises the cgroup directory + limit files under
// root (the v2 mount point, or a fake dir in tests). Pure file ops so the
// content is testable.
func writeCgroupFiles(root string, spec CgroupSpec) error {
	dir := filepath.Join(root, spec.Name)
	if err := os.Mkdir(dir, 0o755); err != nil {
		if !os.IsExist(err) {
			return fmt.Errorf("cgroup mkdir %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("+memory +cpu"), 0o644); err != nil {
		// The parent write can fail when controllers are already enabled
		// ("+memory" already present) or delegation is missing — surface
		// it, the caller decides how loud to be.
		return fmt.Errorf("cgroup subtree_control: %w", err)
	}
	limits := map[string]string{
		"memory.max": fmt.Sprintf("%d", spec.MemoryMaxBytes),
		"cpu.max":    fmt.Sprintf("%d %d", spec.CPUQuotaUSec, spec.CPUPeriodUSec),
		"pids.max":   fmt.Sprintf("%d", spec.PidsMax),
	}
	for file, val := range limits {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(val), 0o644); err != nil {
			return fmt.Errorf("cgroup write %s: %w", file, err)
		}
	}
	return nil
}

// attachPidToCgroup writes the pid into the cgroup's procs file.
func attachPidToCgroup(root string, spec CgroupSpec, pid int) error {
	dir := filepath.Join(root, spec.Name)
	return os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(fmt.Sprintf("%d", pid)), 0o644)
}

// setCgroupRootForTest is unused in production; tests substitute the root
// path by calling writeCgroupFiles with a fake tree.

// WriteCgroup creates the cgroup and writes its limit files at the real
// v2 mount point (CGroupV2Root). Best-effort callers log the error.
func WriteCgroup(spec CgroupSpec) error {
	return writeCgroupFiles(CGroupV2Root, spec)
}

// AttachPidToCgroup moves a pid into the VM's cgroup.
func AttachPidToCgroup(spec CgroupSpec, pid int) error {
	return attachPidToCgroup(CGroupV2Root, spec, pid)
}

// memoryControllerAvailable reports whether the host's cgroup v2 tree has
// the memory controller available (portable helper for tests).
func memoryControllerAvailable(root string) bool {
	b, err := os.ReadFile(filepath.Join(root, "cgroup.controllers"))
	if err != nil {
		return false
	}
	return strings.Contains(string(b), "memory")
}
