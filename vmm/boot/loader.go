package boot

import (
	"bytes"
	"debug/elf"
	"fmt"
	"io"
	"os"
)

// LoadedKernel describes the result of loading a vmlinux ELF into guest RAM:
// the entry point and the highest guest-physical address occupied by any
// PT_LOAD segment (exclusive). Callers use MaxAddr to place an initramfs
// without overlapping the kernel image.
type LoadedKernel struct {
	Entry   uint64
	MaxAddr uint64
}

// LoadKernelFile loads an uncompressed x86_64 vmlinux ELF image into guest
// physical memory starting at address 0 and returns its entry point.
func LoadKernelFile(path string, mem []byte) (uint64, error) {
	info, err := LoadKernelFileInfo(path, mem)
	return info.Entry, err
}

// LoadKernelFileInfo is LoadKernelFile plus the loaded image's end address.
func LoadKernelFileInfo(path string, mem []byte) (LoadedKernel, error) {
	f, err := os.Open(path)
	if err != nil {
		return LoadedKernel{}, err
	}
	defer f.Close()
	return LoadKernelELFInfo(f, mem)
}

// LoadKernelELF loads an ELF64 x86_64 vmlinux image from r into mem at each
// PT_LOAD segment's physical address (p_paddr) and returns the ELF entry
// point. This is the boot method expected by a kernel built for direct
// 64-bit boot (e.g. the shared vmlinux); compressed bzImages are not
// supported here.
func LoadKernelELF(r io.ReaderAt, mem []byte) (uint64, error) {
	info, err := LoadKernelELFInfo(r, mem)
	return info.Entry, err
}

// LoadKernelELFInfo loads an ELF64 x86_64 vmlinux image from r into mem at
// each PT_LOAD segment's physical address (p_paddr) and reports the entry and
// end address of the loaded image.
func LoadKernelELFInfo(r io.ReaderAt, mem []byte) (LoadedKernel, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return LoadedKernel{}, fmt.Errorf("parse kernel ELF: %w", err)
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 {
		return LoadedKernel{}, fmt.Errorf("kernel ELF is not 64-bit (class %v)", f.Class)
	}
	if f.Machine != elf.EM_X86_64 {
		return LoadedKernel{}, fmt.Errorf("kernel ELF is not x86_64 (machine %v)", f.Machine)
	}
	loaded := false
	var maxEnd uint64
	for i, p := range f.Progs {
		if p.Type != elf.PT_LOAD {
			continue
		}
		if p.Filesz > p.Memsz {
			return LoadedKernel{}, fmt.Errorf("ELF segment %d: filesz %d exceeds memsz %d", i, p.Filesz, p.Memsz)
		}
		// Physical addresses are what the kernel's startup code expects
		// (the ELF virtual addresses are in the kernel direct map).
		start := p.Paddr
		end := start + p.Memsz
		if end < start || end > uint64(len(mem)) {
			return LoadedKernel{}, fmt.Errorf("ELF segment %d at %#x size %#x exceeds guest memory %#x", i, start, p.Memsz, len(mem))
		}
		if p.Filesz > 0 {
			sec := io.NewSectionReader(r, int64(p.Off), int64(p.Filesz))
			if _, err := io.ReadFull(sec, mem[start:start+p.Filesz]); err != nil {
				return LoadedKernel{}, fmt.Errorf("read ELF segment %d: %w", i, err)
			}
		}
		if p.Memsz > p.Filesz {
			clear(mem[start+p.Filesz : end])
		}
		if end > maxEnd {
			maxEnd = end
		}
		loaded = true
	}
	if !loaded {
		return LoadedKernel{}, fmt.Errorf("kernel ELF has no PT_LOAD segments")
	}
	if f.Entry == 0 || f.Entry >= uint64(len(mem)) {
		return LoadedKernel{}, fmt.Errorf("kernel ELF entry %#x outside guest memory", f.Entry)
	}
	return LoadedKernel{Entry: f.Entry, MaxAddr: maxEnd}, nil
}

// LoadKernelBytes is a convenience wrapper around LoadKernelELF for tests.
func LoadKernelBytes(image []byte, mem []byte) (uint64, error) {
	return LoadKernelELF(bytes.NewReader(image), mem)
}

// LoadKernelBytesInfo is the byte-slice variant of LoadKernelFileInfo.
func LoadKernelBytesInfo(image []byte, mem []byte) (LoadedKernel, error) {
	return LoadKernelELFInfo(bytes.NewReader(image), mem)
}
