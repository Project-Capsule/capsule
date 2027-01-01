package vmm

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tests for the Machine lifecycle state machine (audit finding 30). These
// exercise the portable lifecycle type directly with stub callbacks so they
// run on every host, including darwin where the KVM engine itself cannot
// build.

func newTestLC() *lifecycle { return newLifecycle() }

func TestLifecycleConcurrentStartRejected(t *testing.T) {
	lc := newTestLC()
	if err := lc.beginStart(); err != nil {
		t.Fatalf("first beginStart failed: %v", err)
	}
	// While starting, another Start must be rejected instead of racing
	// through setup concurrently (the pre-finding-30 bug: two Starts both
	// passed the atomic checks and each ran setup).
	if err := lc.beginStart(); err == nil {
		t.Fatal("concurrent beginStart was accepted; must be rejected")
	}
	// A failed setup is terminal — no retry on a half-built machine.
	lc.setupFailed(errors.New("boom"))
	if err := lc.beginStart(); !errors.Is(err, ErrMachineTerminal) {
		t.Fatalf("beginStart after failed setup = %v, want ErrMachineTerminal", err)
	}
	if lc.phase() != phaseFailed {
		t.Fatalf("phase = %s, want failed", lc.phase())
	}
}

func TestLifecycleTerminalStatesRejectStart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*lifecycle)
		want  machinePhase
	}{
		{"stopped", func(l *lifecycle) {
			_ = l.beginStart()
			if !l.setupSucceeded() {
				t.Fatal("setupSucceeded rejected")
			}
			l.beginStop(nil)
			l.finished(nil)
		}, phaseStopped},
		{"failed", func(l *lifecycle) {
			_ = l.beginStart()
			l.beginStop(errors.New("guest fault"))
			l.finished(nil)
		}, phaseFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lc := newTestLC()
			tc.setup(lc)
			if lc.phase() != tc.want {
				t.Fatalf("phase = %s, want %s", lc.phase(), tc.want)
			}
			if err := lc.beginStart(); err == nil {
				t.Fatal("beginStart on terminal state must fail")
			}
		})
	}
}

func TestLifecycleStopDuringSetupAborts(t *testing.T) {
	lc := newTestLC()
	_ = lc.beginStart()
	// The caller asks for a stop while setup is in flight.
	lc.beginStop(nil)
	if !lc.setupAborted() {
		t.Fatal("setup did not observe the stop request")
	}
	if lc.setupSucceeded() {
		t.Fatal("setupSucceeded must return false after a stop request")
	}
	lc.finishStopped(nil)
	if lc.phase() != phaseStopped {
		t.Fatalf("phase = %s, want stopped", lc.phase())
	}
	if err := lc.wait(); err != nil {
		t.Fatalf("Wait after clean stop-during-setup = %v, want nil", err)
	}
}

func TestLifecycleStopDuringSetupRecordsReasonOnFailure(t *testing.T) {
	lc := newTestLC()
	_ = lc.beginStart()
	lc.beginStop(errors.New("guest panic while starting"))
	lc.setupFailed(errors.New("kvm open failed"))
	if err := lc.wait(); err == nil || err.Error() != "kvm open failed" {
		t.Fatalf("Wait = %v, want the setup failure", err)
	}
	if lc.err().Error() != "guest panic while starting" {
		t.Fatalf("Err = %v, want the stop reason", lc.err())
	}
}

func TestLifecycleWaitBlocksUntilTerminal(t *testing.T) {
	lc := newTestLC()
	_ = lc.beginStart()
	if !lc.setupSucceeded() {
		t.Fatal("setupSucceeded rejected")
	}
	done := make(chan error, 1)
	go func() { done <- lc.wait() }()
	select {
	case err := <-done:
		t.Fatalf("Wait returned before the machine was terminal: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	lc.beginStop(nil)
	lc.finished(nil)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Wait after clean stop = %v, want nil", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Wait never returned")
	}
}

func TestLifecycleFirstStopReasonWins(t *testing.T) {
	lc := newTestLC()
	_ = lc.beginStart()
	if !lc.setupSucceeded() {
		t.Fatal("setupSucceeded rejected")
	}
	if !lc.beginStop(errors.New("first")) {
		t.Fatal("first beginStop must report true")
	}
	if lc.beginStop(errors.New("second")) {
		t.Fatal("second beginStop must report false")
	}
	lc.finished(nil)
	if got := lc.err().Error(); got != "first" {
		t.Fatalf("Err = %q, want %q", got, "first")
	}
}

func TestLifecycleWaitContextHonoursCancel(t *testing.T) {
	lc := newTestLC()
	_ = lc.beginStart()
	if !lc.setupSucceeded() {
		t.Fatal("setupSucceeded rejected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := lc.waitContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waitContext = %v, want DeadlineExceeded", err)
	}
	// The machine finishes later; the recorded reason is still clean.
	lc.beginStop(nil)
	lc.finished(nil)
}

// TestLifecycleStartRaceHammer drives beginStart/setup/stop from many
// goroutines; under -race it verifies the state machine serializes Start
// and no goroutine observes an impossible transition.
func TestLifecycleStartRaceHammer(t *testing.T) {
	for round := 0; round < 50; round++ {
		lc := newTestLC()
		var startWins atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := lc.beginStart(); err == nil {
					startWins.Add(1)
				}
			}()
		}
		// A stop arrives from an independent goroutine at an arbitrary
		// point — this is the "Shutdown during setup" race.
		wg.Add(1)
		go func() {
			defer wg.Done()
			lc.beginStop(nil)
		}()
		wg.Wait()
		if startWins.Load() > 1 {
			t.Fatalf("round %d: %d goroutines claimed the start; state machine failed to serialize", round, startWins.Load())
		}
		// Whatever happened, ending the round must reach exactly one
		// terminal close of done. A phase of starting is legitimate: the
		// stop goroutine may have run before any beginStart.
		switch lc.phase() {
		case phaseStarting, phaseStopping:
			lc.finishStopped(nil)
		case phaseRunning:
			lc.beginStop(nil)
			lc.finished(nil)
		case phaseFailed:
		default:
			t.Fatalf("round %d: unexpected phase %s", round, lc.phase())
		}
	}
}
