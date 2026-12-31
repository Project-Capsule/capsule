package vmm

import (
	"testing"
	"time"
)

// TestVCPUIdleBackoff verifies the ExitHLT/ExitIntr backoff policy stays
// latency-friendly for the first rounds (no sleep), yields without sleeping
// in the middle band, and only sleeps once a guest has been idle for a very
// long consecutive run.
func TestVCPUIdleBackoff(t *testing.T) {
	// The first band must be free of any sleep: measure a bounded number of
	// rounds that would take ~150ms if each slept.
	start := time.Now()
	for i := 1; i <= 4000; i++ {
		vcpuIdleBackoff(i)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("low-round backoff slept: %v for 4000 rounds", d)
	}

	// The middle band yields (fast) rather than sleeping.
	start = time.Now()
	for i := 4096; i < 4096+2000; i++ {
		vcpuIdleBackoff(i)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("mid-band backoff slept: %v for 2000 rounds", d)
	}

	// The top band sleeps 50µs per round: a bounded, small delay.
	start = time.Now()
	vcpuIdleBackoff(70000)
	if d := time.Since(start); d < 20*time.Microsecond || d > time.Second {
		t.Fatalf("top-band backoff duration = %v, want ~50µs", d)
	}
}
