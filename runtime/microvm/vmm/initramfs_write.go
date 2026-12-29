package vmm

import (
	"fmt"
	"os"

	"github.com/geekgonecrazy/capsule/vmm/boot"
)

// writeInitramfsFile builds the tiny initramfs containing capsule-guest as
// /init and writes it to dst. Kept separate from initramfs.go's pure builder
// so the encoding logic stays easy to unit test.
func writeInitramfsFile(initBinary, dst string) error {
	data, err := boot.BuildInitramfs(initBinary)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	return nil
}
