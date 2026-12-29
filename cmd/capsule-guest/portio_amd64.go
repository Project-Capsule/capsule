//go:build linux && amd64

package main

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// guestPoweroff writes the ACPI PM1a_CNT SLP_EN byte to the VMM's clean
// poweroff port (0x604). Uses IOPL(3) because ioperm() only grants ports
// below 0x400; falls back to the VMM's secondary poweroff port at 0x300.
func guestPoweroff() error {
	if _, _, errno := unix.Syscall(unix.SYS_IOPL, 3, 0, 0); errno == 0 {
		asmOutb(0x604, 0x20)
		return nil
	}
	if err := unix.Ioperm(0x300, 1, 1); err != nil {
		return fmt.Errorf("ioperm(0x300): %w", err)
	}
	asmOutb(0x300, 0x20)
	return nil
}

func asmOutb(port uint16, val byte)
