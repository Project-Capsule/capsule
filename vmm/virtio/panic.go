package virtio

import (
	"fmt"
	"log/slog"
	"runtime/debug"
)

// guardGoroutine is a deferred recover helper for device-owned background
// goroutines (net RX, 9p server/feeder/parser, vsock dial waiter). A panic in
// one of these goroutines used to terminate capsuled — PID 1 with every
// workload on the box — because the VMM runs in-process. Recovering here logs
// the panic and stack, then reports a per-VM fatal error through the callback
// wired by Machine, which asks only that VM's vCPUs to stop.
//
// This is explicitly a stopgap: it converts a single-VM failure into a clean
// VMM error, but the real isolation boundary is the per-VM helper process
// described in PLAN.md.
func guardGoroutine(where string, onPanic func(error)) {
	if r := recover(); r != nil {
		slog.Error("virtio: recovered goroutine panic",
			"where", where, "panic", r, "stack", string(debug.Stack()))
		if onPanic != nil {
			onPanic(fmt.Errorf("virtio %s panic: %v", where, r))
		}
	}
}
