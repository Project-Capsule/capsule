package vmm

import (
	"os"
	"strings"

	engine "github.com/geekgonecrazy/capsule/vmm"
)

// ExecModeEnv selects the VM execution mode: "helper" runs each VM in a
// per-VM unprivileged helper child process (the jailer replacement —
// required for full isolation of untrusted guests); anything else (or
// unset) keeps the verified in-process engine. SAFETY VALVE: helper mode
// ships off-by-default because its fd handoff and seccomp allowlist have
// not been executed on a real KVM host yet; the live session must capture
// the seccomp trace (CAPSULE_VMM_SECCOMP_DEBUG=1) and flip the default
// deliberately.
const ExecModeEnv = "CAPSULE_VMM_EXEC_MODE"

// ExecMode resolves the configured execution mode. The default is the
// in-process engine. Build-tag-free so the selection logic is testable on
// the dev host.
func ExecMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(ExecModeEnv))) {
	case "helper":
		return engine.ExecModeHelper
	default:
		return engine.ExecModeInproc
	}
}
