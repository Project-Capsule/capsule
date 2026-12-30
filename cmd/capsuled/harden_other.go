//go:build !linux

package main

// hardenProcess is a no-op on non-Linux hosts (dev builds/CLI-only platforms
// where capsuled is not PID 1). The Linux implementation lives in
// harden_linux.go.
func hardenProcess() {}
