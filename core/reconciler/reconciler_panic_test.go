package reconciler

import (
	"context"
	"testing"
	"time"
)

// TestReconcilerTickRecoversPanic verifies a panic during one reconciliation
// pass is logged and swallowed rather than killing capsuled.
func TestReconcilerTickRecoversPanic(t *testing.T) {
	r := New(Config{Service: nil})
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Tick(context.Background())
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("Tick did not return after panic")
	}
}
