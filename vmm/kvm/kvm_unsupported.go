//go:build !(linux && amd64)

// Package kvm is a stub on platforms other than linux/amd64 so the rest of
// the tree compiles for cross-target builds and host-side tests. The real
// implementation uses raw KVM ioctls and lives in the linux && amd64 files.
package kvm

import "errors"

// ErrUnsupported is returned by every operation on unsupported platforms.
var ErrUnsupported = errors.New("kvm is only supported on linux/amd64")
