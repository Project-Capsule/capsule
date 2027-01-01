//go:build !(linux && amd64)

// Stub Machine for platforms where the KVM x86_64 VMM engine is unavailable
// (notably darwin host builds/tests and linux/arm64 cross-compiles). capsuled
// runs on linux/amd64; this stub keeps the shared tree compiling and returns
// a clear error if the engine is invoked.
package vmm

import (
	"context"
	"errors"
	"net"
)

// ErrUnsupported is returned by every operation on non-linux/amd64 platforms.
var ErrUnsupported = errors.New("vmm: in-process KVM engine is only supported on linux/amd64")

// Machine is a stub on unsupported platforms.
type Machine struct {
	cfg Config
}

// New validates cfg and returns an unsupported Machine.
func New(cfg Config) (*Machine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Machine{cfg: cfg}, nil
}

func (m *Machine) Start(sockDir string) error     { return ErrUnsupported }
func (m *Machine) Wait() error                    { return ErrUnsupported }
func (m *Machine) Stop() error                    { return ErrUnsupported }
func (m *Machine) Shutdown(context.Context) error { return ErrUnsupported }
func (m *Machine) Running() bool                  { return false }
func (m *Machine) Err() error                     { return ErrUnsupported }
func (m *Machine) DialVsock(context.Context, uint32) (net.Conn, error) {
	return nil, ErrUnsupported
}
