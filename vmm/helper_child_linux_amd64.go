//go:build linux && amd64

package vmm

// Helper-process child side: the engine run loop inside the unprivileged
// per-VM helper child. Registered into helper.ChildRunner via init; the
// helper bootstrap (fd handoff → privilege drop → Landlock → seccomp) has
// already completed when this runs, so the engine here executes with the
// child's full isolation from its first instruction of guest code.
//
// Everything below mirrors the in-process setup() — same device order
// (block, net, vsock, shares), same IRQ/MMIO slot assignment, same vCPU
// configuration — except that all descriptors arrive over SCM_RIGHTS, the
// guest RAM is the memfd mapped MAP_SHARED, and the boot tables were
// written by the parent. The vsock bridge is served over the per-VM unix
// listener fd instead of direct in-process DialVsock.

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"time"
	"unsafe"

	engineboot "github.com/geekgonecrazy/capsule/vmm/boot"
	"github.com/geekgonecrazy/capsule/vmm/helper"
	"github.com/geekgonecrazy/capsule/vmm/kvm"
	"github.com/geekgonecrazy/capsule/vmm/uart"
	"github.com/geekgonecrazy/capsule/vmm/virtio"

	"golang.org/x/sys/unix"
)

func init() { helper.ChildRunner = runHelperChild }

// runHelperChild builds the VM from the handed-off fds and runs it until
// it stops, then reports the exit over the control channel.
func runHelperChild(b helper.Bootstrap, fds *helper.HandoffFDs, ctrl *os.File) error {
	m := &Machine{cfg: Config{
		VCPUs:         b.VCPUs,
		MemoryMiB:     b.MemoryMiB,
		MAC:           b.MAC,
		VsockGuestCID: b.VsockGuestCID,
	}}
	m.lifecycle = newLifecycle()

	// Guest RAM: the parent's memfd, mapped MAP_SHARED (the boot tables
	// are already loaded into it).
	total := b.MemoryMiB << 20
	mem, err := unix.Mmap(fds.MemFD, 0, int(total), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("vmm: helper child: mmap memfd: %w", err)
	}
	m.mem = mem
	lowSize := total
	if lowSize > engineboot.MMIOGapStart {
		lowSize = engineboot.MMIOGapStart
	}
	highSize := total - lowSize
	m.guestMem = &guestMemory{data: mem, lowSize: lowSize, total: total}

	vm, err := kvm.VMFromFD(fds.VMFD, b.KVMVCPUMmapSize)
	if err != nil {
		return err
	}
	m.vm = vm
	m.vmPtr.Store(vm)
	baseAddr := uintptr(unsafe.Pointer(&mem[0]))
	if err := vm.SetUserMemoryRegion(0, 0, 0, lowSize, uint64(baseAddr)); err != nil {
		return err
	}
	if highSize > 0 {
		if err := vm.SetUserMemoryRegion(1, 0, engineboot.FirstAddrPast32Bits, highSize,
			uint64(baseAddr+uintptr(lowSize))); err != nil {
			return err
		}
	}

	// Virtio devices in the same deterministic order as the in-process
	// setup and the parent's mmioLayout: block, net, vsock, shares.
	addDevice := func(dev virtio.Device) {
		idx := len(m.transports)
		gsi := irqBase + uint32(idx)
		base := mmioBaseAddr + uint64(idx)*mmioDeviceSize
		t := virtio.NewTransport(dev, func() { m.pulseIRQ(gsi) })
		m.transports = append(m.transports, &mmioDevice{base: base, t: t})
	}

	for i, fd := range fds.BlockFDs {
		f := os.NewFile(uintptr(fd), "block-device")
		ro := i < len(b.BlockReadOnly) && b.BlockReadOnly[i]
		size, err := blockSizeFromFD(f)
		if err != nil {
			return fmt.Errorf("vmm: helper child: block fd %d size: %w", fd, err)
		}
		bd := virtio.NewBlockDevice(f, size, ro, m.guestMem)
		m.blockDevs = append(m.blockDevs, bd)
		addDevice(bd)
	}

	if b.MAC != "" {
		hw, perr := net.ParseMAC(b.MAC)
		if perr != nil || len(hw) != 6 {
			return fmt.Errorf("vmm: helper child: bad MAC %q", b.MAC)
		}
		var mac [6]byte
		copy(mac[:], hw)
		tap := virtio.NewTAPFromFD(fds.TapFD)
		m.netDev = virtio.NewNetDevice(m.guestMem, tap, mac)
		m.netDev.SetPanicHandler(func(err error) { m.requestStop(err) })
		addDevice(m.netDev)
	}

	cid := b.VsockGuestCID
	if cid == 0 {
		cid = virtio.VsockGuestCID
	}
	m.vsockDev = virtio.NewVsockDevice(m.guestMem, cid)
	m.vsockDev.SetPanicHandler(func(err error) { m.requestStop(err) })
	addDevice(m.vsockDev)

	// Shares (9p / virtio-fs with quota). The FUSE/9p backends run HERE in
	// the child — that is why the Landlock scope includes the share dirs.
	for _, sh := range b.Shares {
		if sh.VirtioFS {
			vf := virtio.NewVirtioFSDevice(m.guestMem, sh.Tag, sh.Path, sh.MaxBytes, sh.MaxInodes)
			m.virtioFS = append(m.virtioFS, vf)
			addDevice(vf)
			continue
		}
		np := virtio.NewNinePDevice(m.guestMem, sh.Tag, sh.Path, sh.MaxBytes, sh.MaxInodes)
		np.SetPanicHandler(func(err error) { m.requestStop(err) })
		m.ninePs = append(m.ninePs, np)
		addDevice(np)
	}

	// Serial: the handed-off log fd wrapped exactly like the in-process
	// engine does (CappedWriter + AsyncWriter — same console-flood
	// guarantees).
	serialOut := os.NewFile(uintptr(fds.SerialFD), "serial-log")
	if serialOut == nil {
		return fmt.Errorf("vmm: helper child: bad serial fd")
	}
	capped := uart.NewCappedWriter(serialOut, uart.SerialLogLimit)
	sink := uart.NewAsyncWriter(capped)
	m.serialSink = sink
	serialOutWrapped := io.Writer(sink)
	m.uarts[0] = uart.New(serialOutWrapped, func() { m.pulseIRQ(4) })
	m.uarts[1] = uart.New(io.Discard, func() { m.pulseIRQ(3) })
	m.uarts[2] = uart.New(io.Discard, func() { m.pulseIRQ(4) })
	m.uarts[3] = uart.New(io.Discard, func() { m.pulseIRQ(3) })

	// vCPU configuration: the parent computed the normalized CPUID and
	// the kernel entry point.
	var cpuid []kvm.CPUIDEntry
	for _, e := range b.CPUID {
		cpuid = append(cpuid, kvm.CPUIDEntry{
			Function: e.Function, Index: e.Index, EAX: e.EAX, EBX: e.EBX, ECX: e.ECX, EDX: e.EDX,
		})
	}
	gdt := engineboot.BootGDT()
	for i, fd := range fds.VCPUFDs {
		vc, err := vm.VCPUFromFD(fd)
		if err != nil {
			return fmt.Errorf("vmm: helper child: attach vcpu %d: %w", i, err)
		}
		vh := &vcpuHandle{k: vc, id: i}
		m.vcpus = append(m.vcpus, vh)
		if err := configureVCPU(vc, b.Entry, cpuid, gdt); err != nil {
			return fmt.Errorf("vmm: helper child: configure vcpu %d: %w", i, err)
		}
	}

	// vsock bridge: serve capsuled's dialGuest on the per-VM unix socket.
	if err := serveVsockBridge(m, fds.ListenFD); err != nil {
		return fmt.Errorf("vmm: helper child: vsock bridge: %w", err)
	}

	// Wait for the run frame (or an early stop), then launch the vCPU
	// loops exactly like the in-process Start tail.
	for {
		f, err := readCtrlFrame(ctrl)
		if err != nil {
			// Parent gone: stop instead of running uncontrolled.
			m.requestStop(fmt.Errorf("vmm: helper child: control channel lost: %w", err))
			return err
		}
		switch f.Type {
		case helper.TypeRun:
			goto run
		case helper.TypeStop:
			m.requestStop(nil)
			m.closeResources()
			m.lifecycle.finished(nil)
			return writeExitFrame(ctrl, m.Err())
		default:
			// Ignore unexpected frames.
		}
	}
run:
	m.vcpuWG.Add(len(m.vcpus))
	for _, v := range m.vcpus {
		go m.runVCPU(v)
	}
	go m.finalize()

	// Control loop: the parent's stop request or the engine's own
	// lifecycle end.
	go func() {
		for {
			f, err := readCtrlFrame(ctrl)
			if err != nil {
				// Parent gone: stop the VM (never run uncontrolled).
				m.requestStop(fmt.Errorf("vmm: helper child: control channel lost"))
				return
			}
			switch f.Type {
			case helper.TypeStop:
				m.requestStop(nil)
				return
			default:
			}
		}
	}()

	<-m.done
	return writeExitFrame(ctrl, m.Err())
}

// writeExitFrame reports the VM exit over the control channel.
func writeExitFrame(ctrl *os.File, err error) error {
	f := helper.Frame{Type: helper.TypeExit, Code: 0}
	if err != nil {
		f.Code = 1
		f.Reason = err.Error()
	}
	return helper.WriteFrame(ctrl, f)
}

// readCtrlFrame reads one control frame from the child's control file.
func readCtrlFrame(ctrl *os.File) (helper.Frame, error) {
	return helper.ReadFrame(ctrl)
}

// blockSizeFromFD replicates openBlockDevice's size derivation for an
// already-open block-device fd (stat for regular files, BLKGETSIZE64 for
// device nodes).
func blockSizeFromFD(f *os.File) (uint64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if st.Mode().IsRegular() && st.Size() > 0 {
		return uint64(st.Size()), nil
	}
	var size uint64
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), blkGetSize64, uintptr(unsafe.Pointer(&size))); errno != 0 {
		return 0, errno
	}
	if size == 0 {
		return 0, fmt.Errorf("device has zero size")
	}
	return size, nil
}

// serveVsockBridge accepts connections on the handed-off listener fd and
// bridges each one to the child's virtio-vsock device. Framing: one line
// "CONNECT <port>\n", then the raw stream in both directions. Any read or
// dial error closes both ends — a vsock stream is a stream; there is no
// error recovery to negotiate.
func serveVsockBridge(m *Machine, listenFD int) error {
	lnFile := os.NewFile(uintptr(listenFD), "vsock-listen")
	ln, err := net.FileListener(lnFile)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // listener closed (child shutting down)
			}
			go bridgeVsockConn(m, c)
		}
	}()
	return nil
}

func bridgeVsockConn(m *Machine, uc net.Conn) {
	defer uc.Close()
	// Read the CONNECT line (bounded).
	var line [64]byte
	n := 0
	buf := make([]byte, 1)
	for n < len(line) {
		nn, err := uc.Read(buf)
		if err != nil {
			return
		}
		if buf[0] == '\n' {
			break
		}
		line[n] = buf[0]
		n++
		_ = nn
	}
	var port uint32
	if _, err := fmt.Sscanf(string(line[:n]), "CONNECT %d", &port); err != nil || port == 0 {
		return
	}
	// Dial the guest. The parent retries at its layer during guest boot
	// (waitForGuestReady), so a not-ready dial just closes the unix conn
	// and the parent sees EOF.
	dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	guest, err := m.vsockDev.Dial(dctx, port)
	if err != nil {
		return
	}
	defer guest.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(guest, uc); done <- struct{}{} }()
	go func() { _, _ = io.Copy(uc, guest); done <- struct{}{} }()
	<-done
	// One direction ended: tear down both. (Full close; vsock conns fail
	// cleanly on close.)
	_ = uc.Close()
	_ = guest.Close()
	<-done
}
