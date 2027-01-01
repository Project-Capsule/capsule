package vmm

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

// Machine lifecycle state machine (audit finding 30).
//
// The engine previously tracked Start/Shutdown with two boolean atomics:
// a concurrent Start could race through setup() twice (leaking KVM fds and
// double-mapping guest RAM), a Shutdown arriving during setup was silently
// dropped (the VM came up after the caller had been told it stopped), and a
// failed setup left the machine half-built but reusable.
//
// lifecycle is the replacement, held in a build-tag-free file so the state
// machine itself is unit-testable on any host. The linux/amd64 engine embeds
// it; the contract it enforces:
//
//   - Exactly one Start may drive a machine from idle to running. A second
//     concurrent Start (or a Start of a running/stopping machine) is
//     rejected with a clear error. Start of a machine in a terminal state
//     (stopped/failed) is rejected too: a failed or torn-down machine is
//     NOT retryable — half-built KVM state cannot be safely reassembled, so
//     the caller creates a new Machine instead (documented contract).
//   - Shutdown/Stop during setup (phase starting) flips the phase to
//     stopping immediately, the in-flight setup observes it and aborts
//     promptly, teardown runs, and the machine ends in a terminal state.
//     The stop request is honored, not dropped.
//   - Wait blocks until a terminal phase, including when called while setup
//     is still in flight.
//
// stopSignalled is the lock-free mirror of "phase >= stopping or a stop was
// requested during setup" for the hot vCPU run loops, which must never take
// the state mutex.

type machinePhase int32

const (
	phaseIdle machinePhase = iota
	phaseStarting
	phaseRunning
	phaseStopping
	phaseStopped
	phaseFailed
)

func (p machinePhase) String() string {
	switch p {
	case phaseIdle:
		return "idle"
	case phaseStarting:
		return "starting"
	case phaseRunning:
		return "running"
	case phaseStopping:
		return "stopping"
	case phaseStopped:
		return "stopped"
	case phaseFailed:
		return "failed"
	default:
		return "unknown"
	}
}

// ErrMachineTerminal is returned when Start is called on a machine that
// already ran to a terminal state. A failed or stopped Machine cannot be
// restarted: create a new one.
var ErrMachineTerminal = errors.New("vmm: machine has already run to a terminal state; create a new Machine")

// errStopDuringSetup is returned by a setup that observed a stop request
// mid-flight; the caller (Start) reports it so the operator sees why the
// machine never came up.
var errStopDuringSetup = errors.New("vmm: stop requested while machine was starting")

// lifecycle guards a Machine's phase transitions.
type lifecycle struct {
	mu sync.Mutex
	// current is the machine's lifecycle phase.
	current machinePhase
	// stopSignalled is the lock-free stop mirror for vCPU run loops and
	// the setup abort checks. It is set by beginStop (any stop path) and
	// by terminal transitions.
	stopSignalled atomic.Bool
	// stopErr holds the first failure reason that triggered a stop.
	stopErr error
	// waitErr is the reason Wait reports once the machine is terminal.
	waitErr error
	// done is closed exactly once, when the machine reaches a terminal
	// phase. terminalOnce guards it: several paths can race to declare
	// the machine terminal (stop-during-start, the helper control loop,
	// finalize) and only the first wins.
	done         chan struct{}
	terminalOnce sync.Once
}

func newLifecycle() *lifecycle { return &lifecycle{done: make(chan struct{})} }

// beginStart claims the idle→starting transition. It returns a non-nil
// error when the machine is in any other phase, so concurrent Starts are
// serialized and rejected instead of racing through setup.
func (l *lifecycle) beginStart() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch l.current {
	case phaseIdle:
		l.current = phaseStarting
		return nil
	case phaseStarting:
		return errors.New("vmm: machine start already in progress")
	case phaseRunning:
		return errors.New("vmm: machine is already running")
	case phaseStopping:
		return errors.New("vmm: machine is stopping")
	case phaseStopped, phaseFailed:
		return fmt.Errorf("vmm: %w (phase %s)", ErrMachineTerminal, l.current)
	default:
		return fmt.Errorf("vmm: machine in unexpected phase %s", l.current)
	}
}

// setupAborted reports whether a stop was requested while setup was in
// flight, and hence whether the caller must abandon setup and tear down
// instead of launching vCPUs. beginStop (used by every stop path,
// including Shutdown during setup) sets the signal.
func (l *lifecycle) setupAborted() bool {
	return l.stopSignalled.Load()
}

// setupSucceeded transitions starting→running. It returns false when a stop
// was requested concurrently (the caller must tear down instead of
// launching vCPUs); the phase is already stopping in that case.
func (l *lifecycle) setupSucceeded() bool {
	if l.stopSignalled.Load() {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopSignalled.Load() {
		return false
	}
	l.current = phaseRunning
	return true
}

// setupFailed marks a failed setup terminal (phase failed). This is
// permanent: the machine holds half-built KVM resources and must not be
// restarted — callers create a new Machine.
func (l *lifecycle) setupFailed(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.current = phaseFailed
	l.waitErr = err
	l.stopSignalled.Store(true)
	close(l.done)
}

// finishStopped marks a stop-during-setup terminal (phase stopped). err
// describes why setup stopped; nil keeps Wait's clean-stop contract.
func (l *lifecycle) finishStopped(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.current = phaseStopped
	l.waitErr = err
	l.terminalOnce.Do(func() { close(l.done) })
}

// beginStop records the stop reason and transitions running→stopping. It
// returns true when this call initiated the stop (first-writer wins on
// stopErr; later callers see the first reason).
func (l *lifecycle) beginStop(err error) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil && l.stopErr == nil {
		l.stopErr = err
	}
	l.stopSignalled.Store(true)
	switch l.current {
	case phaseRunning, phaseStarting:
		l.current = phaseStopping
		return true
	default:
		return false
	}
}

// recordStopErr records err as the stop failure reason without changing the
// phase. Used by finalize's recover path when the teardown itself panicked.
func (l *lifecycle) recordStopErr(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil && l.stopErr == nil {
		l.stopErr = err
	}
}

// finished marks the machine terminal after a run/teardown completed. A
// recorded stopErr wins over err as the reported reason and fails the phase
// (a machine that stopped because something went wrong reports failed, not
// a clean stop).
func (l *lifecycle) finished(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopErr != nil {
		l.current = phaseFailed
		l.waitErr = l.stopErr
	} else {
		l.current = phaseStopped
		l.waitErr = err
	}
	l.terminalOnce.Do(func() { close(l.done) })
}

// phase returns the current phase.
func (l *lifecycle) phase() machinePhase {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.current
}

// stopRequested is the lock-free check for run loops and setup abort points.
func (l *lifecycle) stopRequested() bool { return l.stopSignalled.Load() }

// wait blocks until the machine is terminal and returns the reported reason.
func (l *lifecycle) wait() error {
	<-l.done
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.waitErr
}

// waitContext blocks until the machine is terminal, ctx is done, or ctx has
// no deadline and the machine runs to completion. Returns ctx.Err() on
// cancellation without stopping the teardown, which keeps running in the
// background.
func (l *lifecycle) waitContext(ctx context.Context) error {
	if ctx == nil {
		return l.wait()
	}
	select {
	case <-l.done:
		l.mu.Lock()
		defer l.mu.Unlock()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// err returns the recorded failure reason, if any.
func (l *lifecycle) err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopErr != nil {
		return l.stopErr
	}
	return l.waitErr
}
