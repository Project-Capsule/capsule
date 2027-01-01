package vmm

import (
	"strings"
	"testing"
)

// Admission-control tests (audit finding 13). All use injected HostCapacity
// values ("fake host stats") and an isolated tracker instance so tests never
// depend on the real machine's RAM.

func TestValidateAgainstHostRejectsOvercommit(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		h    HostCapacity
		want string
	}{
		{"more vcpus than host CPUs", Config{VCPUs: 4, MemoryMiB: 512}, HostCapacity{NCPUs: 2, MemTotalMiB: 8192, MemAvailableMiB: 4096}, "logical CPUs"},
		{"more vcpus than KVM allows", Config{VCPUs: 24, MemoryMiB: 512}, HostCapacity{NCPUs: 32, MaxVCPUs: 16, MemTotalMiB: 8192, MemAvailableMiB: 4096}, "KVM per-VM limit"},
		{"ram beyond MemAvailable", Config{VCPUs: 2, MemoryMiB: 8192}, HostCapacity{NCPUs: 32, MemTotalMiB: 8192, MemAvailableMiB: 4096}, "available memory"},
		{"ram beyond MemTotal", Config{VCPUs: 2, MemoryMiB: 8192}, HostCapacity{NCPUs: 32, MemTotalMiB: 4096, MemAvailableMiB: 8193}, "total memory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.ValidateAgainstHost(tc.h)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestValidateAgainstHostSkipsUnknownFacts(t *testing.T) {
	// A host that exposes nothing (h == zero) must not reject everything:
	// the memory checks degrade, vCPU count still needs a positive value.
	c := Config{VCPUs: 32, MemoryMiB: 1 << 20}
	if err := c.ValidateAgainstHost(HostCapacity{}); err != nil {
		t.Fatalf("zero HostCapacity rejected a config: %v", err)
	}
	if err := (Config{VCPUs: 0, MemoryMiB: 64}).ValidateAgainstHost(HostCapacity{}); err == nil {
		t.Fatal("zero vcpus must still be rejected")
	}
}

func TestValidateAgainstHostAcceptsSaneConfig(t *testing.T) {
	c := Config{VCPUs: 2, MemoryMiB: 512}
	h := HostCapacity{NCPUs: 8, MaxVCPUs: 32, MemTotalMiB: 8192, MemAvailableMiB: 6144}
	if err := c.ValidateAgainstHost(h); err != nil {
		t.Fatalf("sane config rejected: %v", err)
	}
}

// TestAggregateTrackerBudgetEnforcedAndSurfacesUsage drives the aggregate
// memory tracker with an explicit budget (standing in for the probed 75% of
// host RAM on an 8 GiB box: 6144 MiB).
func TestAggregateTrackerBudgetEnforcedAndSurfacesUsage(t *testing.T) {
	tr := &tracker{}
	if err := tr.reserveWithBudget(4096, 6144); err != nil {
		t.Fatalf("first reserve rejected: %v", err)
	}
	err := tr.reserveWithBudget(3072, 6144)
	if err == nil {
		t.Fatal("reserve past budget accepted")
	}
	// The rejection error must name the current usage and the budget so an
	// operator can act on it.
	for _, want := range []string{"4096 MiB", "6144 MiB", "75%"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("rejection error %q does not mention %q", err, want)
		}
	}
	// A smaller VM that fits is admitted.
	if err := tr.reserveWithBudget(1024, 6144); err != nil {
		t.Fatalf("1024 within remaining budget rejected: %v", err)
	}
	// Release re-opens the budget.
	trRelease(tr, 4096)
	if err := tr.reserveWithBudget(2048, 6144); err != nil {
		t.Fatalf("reserve after release rejected: %v", err)
	}
	// Over-release is clamped, never negative.
	trRelease(tr, 99999)
	if tr.reserved() != 0 {
		t.Fatalf("tracker went negative: %d", tr.reserved())
	}
}

func trRelease(t *tracker, miB uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if miB > t.reservedMiB {
		t.reservedMiB = 0
		return
	}
	t.reservedMiB -= miB
}

func (t *tracker) reserved() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.reservedMiB
}

// TestAggregateTrackerConcurrent is a -race hammer on the default tracker's
// accounting (the driver reserves/releases from reconcile goroutines).
func TestAggregateTrackerConcurrent(t *testing.T) {
	SetAggregateMemoryLimitMiB(1024)
	defer SetAggregateMemoryLimitMiB(0)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			for j := 0; j < 200; j++ {
				if err := ReserveVMMemory(8); err == nil {
					ReleaseVMMemory(8)
				}
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if got := ReservedVMMemoryMiB(); got > 1024 {
		t.Fatalf("aggregate reservation exceeded the budget: %d", got)
	}
}
