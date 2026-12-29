//go:build linux && amd64

package vmm

import (
	"context"
	"fmt"
	"net"
	"time"

	capsulev1 "github.com/geekgonecrazy/capsule/models/capsule/v1"
	engine "github.com/geekgonecrazy/capsule/vmm"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// guestVsockPort is the port capsule-guest listens on inside every VM.
// Must match cmd/capsule-guest/main.go.
const guestVsockPort = 52

// dialGuest dials the capsule-guest gRPC agent inside the VM through the
// in-process virtio-vsock device. The engine performs the virtio-vsock
// REQUEST/RESPONSE handshake and returns a net.Conn carrying the stream.
//
// We establish the vsock stream ourselves before handing it to gRPC because
// grpc.DialContext with WithBlock retries dialer errors in a backoff loop
// until its context expires; doing the handshake first lets waitForGuestReady
// observe "guest not ready" immediately and retry every 50ms instead of
// burning the full dial timeout on each attempt.
func dialGuest(ctx context.Context, machine *engine.Machine, port uint32) (*grpc.ClientConn, error) {
	preconnected, err := machine.DialVsock(ctx, port)
	if err != nil {
		return nil, err
	}
	used := false
	dialer := func(dctx context.Context, _ string) (net.Conn, error) {
		if !used {
			used = true
			return preconnected, nil
		}
		return machine.DialVsock(dctx, port)
	}
	conn, err := grpc.DialContext(ctx, "vsock",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(dialer),
		grpc.WithBlock(),
	)
	if err != nil {
		if !used {
			_ = preconnected.Close()
		}
		return nil, err
	}
	return conn, nil
}

// waitForGuestReady dials the guest agent and sends Ping until it
// succeeds or timeout elapses. Returns the live gRPC connection on
// success. Polled tightly (50ms) because this sits in the apply→exec
// critical path — the VM is usually ready within a few hundred ms of
// start, and a 250ms inter-attempt sleep was costing us ~125ms of avg
// latency on every cold VM start. Per-attempt dial/ping timeouts stay
// generous (2s) so a single hiccup doesn't fail the whole wait.
func waitForGuestReady(ctx context.Context, machine *engine.Machine, timeout time.Duration) (*grpc.ClientConn, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := dialGuest(dctx, machine, guestVsockPort)
		cancel()
		if err == nil {
			pctx, pcancel := context.WithTimeout(ctx, 2*time.Second)
			_, perr := capsulev1.NewGuestAgentClient(conn).Ping(pctx, &capsulev1.PingRequest{})
			pcancel()
			if perr == nil {
				return conn, nil
			}
			_ = conn.Close()
			lastErr = perr
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil, fmt.Errorf("guest agent not ready within %s: %w", timeout, lastErr)
}
