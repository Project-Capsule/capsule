package vmm

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Host-aware admission control (audit finding 13, wave-4 partial: no
// cgroups yet).
//
// The old validation accepted 1 TiB of RAM and 32 vCPUs per VM regardless of
// the host: guest RAM is MAP_NORESERVE, so a VM far larger than the host
// boots happily, pages materialize on touch, and the OOM killer — facing a
// process that holds every VM's RAM — picks a victim that may be capsuled
// itself (PID 1). This file adds the checks that can be made without
// cgroups:
//
//   - per-VM vCPUs must not exceed the host's logical CPUs (or the KVM
//     per-VM limit when /dev/kvm can be opened);
//   - per-VM RAM must fit inside the host's MemAvailable at admission time;
//   - the sum of all live VM reservations must stay within a budget
//     (default 75% of host RAM, overridable), so N VMs cannot collectively
//     overcommit the box.
//
// The checks live in the vmm package (not the driver) because they are
// engine policy: any embedding of the engine gets the same guardrails. They
// are called from the driver's EnsureRunning path so a rejection surfaces as
// a workload error. cgroup-based enforcement (memory.max/cpu.max around a
// per-VM helper process) is the second half of finding 13.

// HostCapacity describes the host resources admission checks consult.
type HostCapacity struct {
	// NCPUs is the number of logical CPUs available to the process.
	NCPUs int
	// MaxVCPUs is the KVM per-VM vCPU limit from KVM_CAP_NR_VCPUS, or 0
	// when unknown (/dev/kvm not openable, non-Linux host, probe
	// disabled).
	MaxVCPUs int
	// MemTotalMiB is the host's physical RAM (MemTotal from
	// /proc/meminfo), 0 when unknown.
	MemTotalMiB uint64
	// MemAvailableMiB is the estimated memory available for starting a new
	// VM without swapping (MemAvailable from /proc/meminfo), 0 when
	// unknown.
	MemAvailableMiB uint64
}

// kvmMaxVCPUsProbe is installed by the linux/amd64 engine (machine init) so
// ProbeHost can ask KVM for its per-VM vCPU limit without making this file
// platform-specific. Nil on hosts where /dev/kvm is unavailable.
var kvmMaxVCPUsProbe func() int

// ProbeHost reads the host's capacity. Memory numbers come from
// /proc/meminfo (Linux); on other hosts they are 0 and the memory checks
// degrade to the aggregate budget only (see ValidateAgainstHost). Never
// fails: an unprobeable host yields zero fields and the corresponding checks
// are skipped rather than rejecting every VM on a platform quirk.
func ProbeHost() HostCapacity {
	h := HostCapacity{NCPUs: runtime.NumCPU()}
	if kvmMaxVCPUsProbe != nil {
		h.MaxVCPUs = kvmMaxVCPUsProbe()
	}
	total, avail := readMeminfoMiB()
	h.MemTotalMiB, h.MemAvailableMiB = total, avail
	return h
}

// readMeminfoMiB reads MemTotal and MemAvailable (falling back to
// MemFree+Buffers+Cached when the kernel is too old for MemAvailable) from
// /proc/meminfo, in MiB. Returns 0s when /proc/meminfo is absent.
func readMeminfoMiB() (uint64, uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	var total, free, buffers, cached, available, haveAvail uint64
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024)
	for sc.Scan() {
		line := sc.Text()
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		// Value is "<n> kB"; the trailing unit is ignored (meminfo is
		// always in kB).
		n, err := strconv.ParseUint(strings.Fields(val)[0], 10, 64)
		if err != nil {
			continue
		}
		mib := n / 1024
		switch strings.TrimSpace(key) {
		case "MemTotal":
			total = mib
		case "MemFree":
			free = mib
		case "Buffers":
			buffers = mib
		case "Cached":
			cached = mib
		case "MemAvailable":
			available, haveAvail = mib, 1
		}
	}
	if haveAvail == 0 {
		available = free + buffers + cached
	}
	return total, available
}

// ValidateAgainstHost checks a config against probed host capacity. This is
// the host-aware half of admission control (the structural half lives in
// Config.Validate, which stays side-effect free). Checks degrade to no-ops
// for facts the host did not expose (0 fields), so an unprobeable platform
// does not reject every VM.
func (c Config) ValidateAgainstHost(h HostCapacity) error {
	if c.VCPUs < 1 {
		return fmt.Errorf("vmm: vcpus must be at least 1 (got %d)", c.VCPUs)
	}
	if h.MaxVCPUs > 0 && c.VCPUs > h.MaxVCPUs {
		return fmt.Errorf("vmm: vcpus %d exceeds the KVM per-VM limit of %d on this host", c.VCPUs, h.MaxVCPUs)
	}
	if h.NCPUs > 0 && c.VCPUs > h.NCPUs {
		return fmt.Errorf("vmm: vcpus %d exceeds the host's %d logical CPUs; a VM cannot be wider than the machine it runs on", c.VCPUs, h.NCPUs)
	}
	if h.MemAvailableMiB > 0 && c.MemoryMiB > h.MemAvailableMiB {
		return fmt.Errorf("vmm: memory_mib %d exceeds the host's available memory %d MiB (MemAvailable from /proc/meminfo)",
			c.MemoryMiB, h.MemAvailableMiB)
	}
	if h.MemTotalMiB > 0 && c.MemoryMiB > h.MemTotalMiB {
		return fmt.Errorf("vmm: memory_mib %d exceeds the host's total memory %d MiB", c.MemoryMiB, h.MemTotalMiB)
	}
	return nil
}

// Admit validates c structurally AND against the live host, then reserves
// its RAM against the package-wide aggregate budget. It returns the
// reserved MiB (for the caller's bookkeeping — ReleaseVMMemory must be
// called with the same value when the VM stops). On error nothing is
// reserved.
//
// This is the one-call entry the driver uses; embedding code that wants the
// pieces separately uses Validate, ValidateAgainstHost and
// ReserveVMMemory directly.
func Admit(c Config) (uint64, error) {
	if err := c.Validate(); err != nil {
		return 0, err
	}
	if err := c.ValidateAgainstHost(ProbeHost()); err != nil {
		return 0, err
	}
	if err := ReserveVMMemory(c.MemoryMiB); err != nil {
		return 0, err
	}
	return c.MemoryMiB, nil
}

// DefaultAggregateFraction is the fraction of host RAM the aggregate tracker
// allows all VMs combined to reserve (75%): the box keeps a quarter for
// capsuled, its workloads and the page cache.
const DefaultAggregateFraction = 0.75

// tracker is the package-wide aggregate reservation registry.
type tracker struct {
	mu          sync.Mutex
	reservedMiB uint64
	// limitMiB is the aggregate budget; 0 means "probe on first reserve".
	limitMiB uint64
}

var defaultTracker = &tracker{}

// SetAggregateMemoryLimitMiB overrides the aggregate VM-memory budget.
// Operators on small boxes can raise it for known-good workloads or lower it
// for tighter isolation. Must be called before the first VM starts to be
// meaningful mid-flight reservations use it on their next call.
func SetAggregateMemoryLimitMiB(miB uint64) {
	defaultTracker.mu.Lock()
	defaultTracker.limitMiB = miB
	defaultTracker.mu.Unlock()
}

// aggregateBudgetMiB returns the effective aggregate budget, probing the
// host once if no explicit limit was set. With 75% of a 8 GiB VPS that is
// ~6 GiB — comfortably above the homelab default of a few 256–512 MiB VMs
// while still keeping 2 GiB for capsuled itself.
func (t *tracker) budget() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.limitMiB != 0 {
		return t.limitMiB
	}
	t.mu.Unlock()
	total, _ := readMeminfoMiB()
	t.mu.Lock()
	if t.limitMiB == 0 {
		// Recompute under the lock; another goroutine may have raced us.
		if total > 0 {
			t.limitMiB = uint64(float64(total) * DefaultAggregateFraction)
			if t.limitMiB == 0 {
				t.limitMiB = 1
			}
		}
	}
	return t.limitMiB
}

// AggregateMemoryLimitMiB returns the effective aggregate budget in MiB
// (0 when the host RAM is unknown).
func AggregateMemoryLimitMiB() uint64 { return defaultTracker.budget() }

// ReserveVMMemory accounts miB of VM RAM against the aggregate budget. The
// rejection error names the current usage so an operator can see why a
// workload was refused. Call ReleaseVMMemory(miB) when the VM stops.
func ReserveVMMemory(miB uint64) error {
	if miB == 0 {
		return nil
	}
	budget := defaultTracker.budget()
	return defaultTracker.reserveWithBudget(miB, budget)
}

// reserveWithBudget is the accounting core, shared with the unit tests so
// they assert the real rejection wording. budget==0 tracks without a cap
// (host RAM unknown).
func (t *tracker) reserveWithBudget(miB, budget uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if budget != 0 && t.reservedMiB+miB > budget {
		return fmt.Errorf(
			"vmm: refusing VM of %d MiB: %d MiB of the %d MiB aggregate VM-memory budget is already reserved by running VMs (limit %d MiB = %.0f%% of host RAM); stop a VM or lower per-VM memory",
			miB, t.reservedMiB, budget, budget, DefaultAggregateFraction*100)
	}
	t.reservedMiB += miB
	return nil
}

// ReleaseVMMemory releases a prior reservation. Over-release is clamped so
// a bookkeeping bug cannot push the tracker negative and silently enlarge
// the budget.
func ReleaseVMMemory(miB uint64) {
	if miB == 0 {
		return
	}
	defaultTracker.mu.Lock()
	defer defaultTracker.mu.Unlock()
	if miB > defaultTracker.reservedMiB {
		defaultTracker.reservedMiB = 0
		return
	}
	defaultTracker.reservedMiB -= miB
}

// ReservedVMMemoryMiB reports the currently reserved aggregate (tests +
// diagnostics).
func ReservedVMMemoryMiB() uint64 {
	defaultTracker.mu.Lock()
	defer defaultTracker.mu.Unlock()
	return defaultTracker.reservedMiB
}
