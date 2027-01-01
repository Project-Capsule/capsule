package helper

import "testing"

// Handoff fd-count contract tests: the parent and the child agree on the
// handoff layout through expectedFDCount; a mismatch between the
// bootstrap (what the parent promises) and the actual SCM_RIGHTS message
// fails loudly in the child.
func TestExpectedFDCount(t *testing.T) {
	cases := []struct {
		name string
		b    Bootstrap
		want int
	}{
		{"minimal (no net)", Bootstrap{VCPUs: 1}, 5},   // vm + vcpu + memfd + serial + listener
		{"with net", Bootstrap{VCPUs: 1, MAC: "02:00:00:00:00:01"}, 6},
		{"4 vcpus", Bootstrap{VCPUs: 4, MAC: "02:00:00:00:00:01"}, 9},
		{"with blocks", Bootstrap{VCPUs: 1, MAC: "02:00:00:00:00:01", BlockReadOnly: []bool{true, false}}, 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := expectedFDCount(tc.b); got != tc.want {
				t.Fatalf("expectedFDCount = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestBootstrapEnvParsing(t *testing.T) {
	// Without the marker, ParseBootstrapEnv reports "not a helper child".
	if _, _, isHelper, err := ParseBootstrapEnv(); isHelper || err != nil {
		t.Fatalf("non-helper env: isHelper=%v err=%v", isHelper, err)
	}
}
