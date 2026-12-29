// Package virtio implements the parts of the virtio device model used by the
// in-process VMM: the virtio-mmio transport, split virtqueues, and virtio
// block/net/vsock/9p devices plus the non-virtio 16550 UART used for the
// guest serial console.
//
// The package is pure Go and has no dependency on the KVM layer or the VMM
// machine: devices talk to guest memory through the Memory interface and
// raise interrupts through a callback installed by the transport. This keeps
// it unit-testable on any host and suitable for extraction.
package virtio

import "fmt"

// Memory abstracts guest physical memory access for virtio devices.
type Memory interface {
	// Read copies len(p) bytes starting at guest physical address addr.
	Read(addr uint64, p []byte) error
	// Write copies p to guest physical address addr.
	Write(addr uint64, p []byte) error
}

// SliceMemory is a flat Memory backed by a byte slice, useful for tests and
// for guests whose RAM is a single contiguous low-memory region.
type SliceMemory []byte

func (m SliceMemory) Read(addr uint64, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	end := addr + uint64(len(p))
	if end < addr || end > uint64(len(m)) {
		return fmt.Errorf("guest read [%#x, %#x) outside memory (%d bytes)", addr, end, len(m))
	}
	copy(p, m[addr:end])
	return nil
}

func (m SliceMemory) Write(addr uint64, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	end := addr + uint64(len(p))
	if end < addr || end > uint64(len(m)) {
		return fmt.Errorf("guest write [%#x, %#x) outside memory (%d bytes)", addr, end, len(m))
	}
	copy(m[addr:end], p)
	return nil
}
