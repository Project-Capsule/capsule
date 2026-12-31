package virtio

import "fmt"

// Memory abstracts guest physical memory access for virtio devices.
//
// Validate exists so a device can prove a descriptor range is real guest RAM
// before it allocates or does any I/O for it (audit finding 15). Without it a
// descriptor advertising Len=64 MiB at an invalid address forces callers to
// allocate first and fail later, per doorbell, in parallel across devices and
// vCPUs.
type Memory interface {
	// Read copies len(p) bytes starting at guest physical address addr.
	Read(addr uint64, p []byte) error
	// Write copies p to guest physical address addr.
	Write(addr uint64, p []byte) error
	// Validate reports whether the range [addr, addr+length) is entirely
	// accessible guest memory. It allocates nothing and copies nothing, so
	// callers can use it as a pre-flight check before allocating buffers
	// sized by guest-supplied lengths.
	Validate(addr uint64, length uint64) error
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

func (m SliceMemory) Validate(addr uint64, length uint64) error {
	if length == 0 {
		return nil
	}
	end := addr + length
	if end < addr || end > uint64(len(m)) {
		return fmt.Errorf("guest range [%#x, %#x) outside memory (%d bytes)", addr, end, len(m))
	}
	return nil
}
