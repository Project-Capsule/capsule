//go:build !(linux && amd64)

package helper

import "errors"

// RunHelper on unsupported platforms: the KVM engine is linux/amd64-only,
// so no other platform ever sets the helper env marker; this stub keeps
// cross builds (darwin host builds, linux/arm64 cross-compiles) compiling.
func RunHelper() error {
	return errors.New("helper: the per-VM helper process is only supported on linux/amd64")
}
