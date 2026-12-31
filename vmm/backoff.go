package vmm

import (
	"runtime"
	"time"
)

// vcpuIdleBackoff throttles a vCPU goroutine stuck serving consecutive
// ExitHLT/ExitIntr KVM exits with no intervening work.
//
// Why it exists: KVM surfaces HLT and interrupt-window exits as KVM_RUN
// round-trips; a guest that hlt-loops or spins with interrupts masked (or a
// guest racing its own boot) can otherwise drive one host core at 100% in
// nothing but continue statements, for as long as the VM lives. The policy is
// deliberately conservative — every virtio/PIO device handler runs
// synchronously on the same goroutine, so the backoff only ever applies to
// *consecutive* idle exits and resets on the first real exit:
//
//	rounds <  4096: yield nothing (plain continue; interrupt latency matters)
//	rounds <  65536: runtime.Gosched() each round (other goroutines run, still hot)
//	otherwise:      50 µs sleep each round (misbehaving guest, ~20k rounds/s)
func vcpuIdleBackoff(rounds int) {
	switch {
	case rounds < 4096:
		// Pure continue: latency-sensitive wakeups (device IRQs, timers) must
		// not be delayed.
	case rounds < 65536:
		runtime.Gosched()
	default:
		time.Sleep(50 * time.Microsecond)
	}
}
