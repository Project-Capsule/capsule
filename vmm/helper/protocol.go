// Package helper implements the per-VM helper-process mechanism: the
// control protocol between capsuled (the privileged orchestrator) and the
// unprivileged per-VM child, the child's privilege-drop bootstrap
// (no_new_privs, zero capabilities, Landlock, hand-built seccomp BPF), the
// SCM_RIGHTS fd handoff, and per-VM cgroup placement.
//
// This is the jailer replacement (PLAN.md §0 HIGH PRIORITY; the audit's
// keystone). Threat model: a malicious guest with root inside the VM can
// trigger arbitrary bugs in the device models. In helper mode those bugs
// happen in a process that
//
//   - is NOT capsuled (PID 1 holding every other workload): a panic, wedge
//     or OOM kills one VM, not the box;
//   - holds no Linux capabilities and cannot regain them (no_new_privs);
//   - runs as an unprivileged uid (capsule-vm) when one can be resolved;
//   - sees the host filesystem only through a Landlock allowlist covering
//     its serial log and payload shares;
//   - may only issue an allowlisted syscall set under seccomp, with ioctl
//     additionally restricted to the handed-off KVM/TAP/block fds.
//
// The privileged orchestrator keeps every capability-requiring step: it
// opens /dev/kvm, creates the VM and vCPUs, allocates guest RAM as a
// memfd, opens the TAP and block devices, creates the serial log and the
// per-VM vsock-bridge listener. The child receives those descriptors over
// a socketpair via SCM_RIGHTS and runs the device models and vCPU loops.
//
// Dependency rules: this package imports only the standard library and
// golang.org/x/sys (plus nothing from Capsule) so it can sit under the
// engine without dragging the rest of capsuled in. The engine's child
// runtime registers itself here via ChildRunner (set in an init by the
// vmm package) — the dependency direction is engine→helper, never
// helper→engine, which avoids an import cycle.
package helper

import (
	"encoding/json"
	"fmt"
)

// Protocol framing: 4-byte little-endian length, then JSON. Lengths are
// bounded (maxFrameBytes) so a broken peer cannot force a huge allocation.

const maxFrameBytes = 1 << 20

// Frame is one control-protocol message.
type Frame struct {
	// Type is the message type (constants below).
	Type string `json:"type"`
	// Code carries the child exit code on exit frames.
	Code int `json:"code,omitempty"`
	// Reason carries a human-readable detail on exit frames.
	Reason string `json:"reason,omitempty"`
}

// Frame types exchanged over the control socketpair.
const (
	// TypeReady: child → parent after the child received the fds, dropped
	// privileges, applied Landlock/seccomp and finished device/vCPU
	// construction. Payload carries nothing yet; a send failure detail
	// rides on Reason with Code != 0.
	TypeReady = "ready"
	// TypeRun: parent → child, permission to enter the vCPU run loops.
	TypeRun = "run"
	// TypeStop: parent → child, graceful stop (the child performs the
	// same poweroff path as an in-process Shutdown).
	TypeStop = "stop"
	// TypeExit: child → parent, the VM stopped (cleanly or with an
	// error); sent once, then the child exits the process.
	TypeExit = "exit"
)

// WriteFrame encodes and writes one frame. One write per frame keeps the
// peer's reader simple (read 4-byte length, read body).
func WriteFrame(w interface{ Write([]byte) (int, error) }, f Frame) error {
	body, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("helper: encode frame %s: %w", f.Type, err)
	}
	if len(body) > maxFrameBytes {
		return fmt.Errorf("helper: frame %s too large (%d bytes)", f.Type, len(body))
	}
	hdr := [4]byte{}
	n := len(body)
	hdr[0] = byte(n)
	hdr[1] = byte(n >> 8)
	hdr[2] = byte(n >> 16)
	hdr[3] = byte(n >> 24)
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("helper: write frame header: %w", err)
	}
	if _, err := w.Write(body); err != nil {
		return fmt.Errorf("helper: write frame body: %w", err)
	}
	return nil
}

// ReadFrame reads one frame. EOF is returned verbatim so callers can
// distinguish "peer hung up" from protocol errors.
func ReadFrame(r interface{ Read([]byte) (int, error) }) (Frame, error) {
	var hdr [4]byte
	if _, err := ioReadFull(r, hdr[:]); err != nil {
		return Frame{}, err // includes clean EOF
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16 | int(hdr[3])<<24
	if n < 0 || n > maxFrameBytes {
		return Frame{}, fmt.Errorf("helper: frame length %d out of range", n)
	}
	body := make([]byte, n)
	if _, err := ioReadFull(r, body); err != nil {
		return Frame{}, fmt.Errorf("helper: read frame body: %w", err)
	}
	var f Frame
	if err := json.Unmarshal(body, &f); err != nil {
		return Frame{}, fmt.Errorf("helper: decode frame: %w", err)
	}
	return f, nil
}

// ioReadFull is a tiny io.ReadFull equivalent so this file does not import
// io (it does elsewhere, but keeping frame I/O dependency-free helps the
// fuzz tests).
func ioReadFull(r interface{ Read([]byte) (int, error) }, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// ReadFrameConn reads one frame from a deadline-capable net.Conn.
func ReadFrameConn(c interface {
	Read([]byte) (int, error)
}, f *Frame) error {
	got, err := ReadFrame(c)
	if err != nil {
		return err
	}
	*f = got
	return nil
}
