//go:build linux

package main

import (
	"log/slog"
	"os"

	"golang.org/x/sys/unix"
)

// hardenProcess applies cheap process-level protections to capsuled/PID 1.
//
//   - PR_SET_DUMPABLE=0 stops core dumps and makes /proc/self/mem (and similar
//     ptrace-attached access) unavailable to unprivileged readers. capsuled's
//     address space holds the TLS private key and every guest's RAM (including
//     capsule-guest secrets); a crash dump or debugger attach should not leak
//     them.
//   - oom_score_adj=-500 makes the kernel prefer killing guests/other
//     processes over capsuled, which is PID 1 and holds all VM memory; OOM-
//     killing PID 1 is a host/box outage. Negative values require
//     CAP_SYS_RESOURCE (capsuled runs as root as PID 1), and failures are
//     logged but non-fatal for dev/non-root runs.
func hardenProcess() {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		slog.Warn("capsuled: prctl(PR_SET_DUMPABLE, 0) failed", "err", err)
	}
	f, err := os.OpenFile("/proc/self/oom_score_adj", os.O_WRONLY, 0)
	if err != nil {
		slog.Warn("capsuled: open oom_score_adj failed", "err", err)
		return
	}
	_, werr := f.WriteString("-500\n")
	cerr := f.Close()
	if werr != nil {
		slog.Warn("capsuled: write oom_score_adj failed", "err", werr)
	} else if cerr != nil {
		slog.Warn("capsuled: close oom_score_adj failed", "err", cerr)
	}
}
