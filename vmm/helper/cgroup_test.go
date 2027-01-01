package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Cgroup writing tests: the v2 file operations are driven against a fake
// cgroupfs tree so the limit values and file names are pinned without a
// real cgroup mount.

func TestWriteCgroupFiles(t *testing.T) {
	root := t.TempDir()
	spec := NewCgroupSpec("web", 512<<20, 2)
	if err := writeCgroupFiles(root, spec); err != nil {
		t.Fatalf("write cgroup files: %v", err)
	}
	dir := filepath.Join(root, "capsule-vm.web")

	mem, err := os.ReadFile(filepath.Join(dir, "memory.max"))
	if err != nil {
		t.Fatalf("memory.max: %v", err)
	}
	wantMem := int64(512 << 20) + DefaultCgroupOverheadBytes
	if strings.TrimSpace(string(mem)) != itoa(wantMem) {
		t.Fatalf("memory.max = %q, want %q", mem, itoa(wantMem))
	}
	cpu, err := os.ReadFile(filepath.Join(dir, "cpu.max"))
	if err != nil {
		t.Fatalf("cpu.max: %v", err)
	}
	if strings.TrimSpace(string(cpu)) != "200000 100000" {
		t.Fatalf("cpu.max = %q, want 2 vCPU quota", cpu)
	}
	pids, _ := os.ReadFile(filepath.Join(dir, "pids.max"))
	if strings.TrimSpace(string(pids)) != itoa(DefaultCgroupPidsMax) {
		t.Fatalf("pids.max = %q", pids)
	}
	sc, _ := os.ReadFile(filepath.Join(root, "cgroup.subtree_control"))
	if !strings.Contains(string(sc), "+memory") || !strings.Contains(string(sc), "+cpu") {
		t.Fatalf("subtree_control = %q", sc)
	}

	// Attach the pid.
	if err := attachPidToCgroup(root, spec, 4242); err != nil {
		t.Fatalf("attach pid: %v", err)
	}
	procs, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if strings.TrimSpace(string(procs)) != "4242" {
		t.Fatalf("cgroup.procs = %q, want 4242", procs)
	}

	// Idempotent re-apply (cgroup dir exists).
	if err := writeCgroupFiles(root, spec); err != nil {
		t.Fatalf("re-apply: %v", err)
	}
}

func TestMemoryControllerAvailable(t *testing.T) {
	root := t.TempDir()
	if memoryControllerAvailable(root) {
		t.Fatal("empty tree reported memory controller")
	}
	if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("cpuset cpu io memory"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !memoryControllerAvailable(root) {
		t.Fatal("memory controller not detected")
	}
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
