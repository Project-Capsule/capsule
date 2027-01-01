package vmm

import (
	"testing"

	engine "github.com/geekgonecrazy/capsule/vmm"
)

func TestExecModeDefaultIsInproc(t *testing.T) {
	t.Setenv("CAPSULE_VMM_EXEC_MODE", "")
	if got := ExecMode(); got != engine.ExecModeInproc {
		t.Fatalf("default exec mode = %q, want inproc", got)
	}
}

func TestExecModeHelperOptIn(t *testing.T) {
	for _, v := range []string{"helper", "HELPER", " helper "} {
		t.Setenv("CAPSULE_VMM_EXEC_MODE", v)
		if got := ExecMode(); got != engine.ExecModeHelper {
			t.Fatalf("exec mode %q = %q, want helper", v, got)
		}
	}
	// Any other value falls back to inproc rather than failing the boot.
	t.Setenv("CAPSULE_VMM_EXEC_MODE", "bogus")
	if got := ExecMode(); got != engine.ExecModeInproc {
		t.Fatalf("unknown exec mode = %q, want inproc fallback", got)
	}
}
