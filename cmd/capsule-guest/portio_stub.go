//go:build linux && !amd64

package main

import "fmt"

func guestPoweroff() error {
	return fmt.Errorf("guest poweroff port is only implemented on linux/amd64")
}
