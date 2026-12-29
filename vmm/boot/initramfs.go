package boot

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"time"
)

// initramfs entries are tiny: the static Go capsule-guest binary plus the
// device nodes the kernel needs before devtmpfs is mounted. The archive is
// gzip-compressed cpio "newc" (CONFIG_RD_GZIP), which the kernel unpacks into
// its rootfs tmpfs and then execs /init.

type cpioEntry struct {
	name    string
	mode    uint32
	data    []byte
	rdevMaj uint32
	rdevMin uint32
}

// buildInitramfs reads the static capsule-guest binary at initPath and
// returns a gzip-compressed newc cpio archive suitable for InitrdPath.
func BuildInitramfs(initPath string) ([]byte, error) {
	initBin, err := os.ReadFile(initPath)
	if err != nil {
		return nil, fmt.Errorf("read guest init %s: %w", initPath, err)
	}
	entries := []cpioEntry{
		{name: "dev", mode: 0040755},
		{name: "proc", mode: 0040755},
		{name: "sys", mode: 0040755},
		{name: "run", mode: 0040755},
		{name: "tmp", mode: 0041777},
		{name: "newroot", mode: 0040755},
		{name: "dev/console", mode: 0020600, rdevMaj: 5, rdevMin: 1},
		{name: "dev/null", mode: 0020666, rdevMaj: 1, rdevMin: 3},
		{name: "dev/zero", mode: 0020666, rdevMaj: 1, rdevMin: 5},
		{name: "dev/tty", mode: 0020666, rdevMaj: 5, rdevMin: 0},
		{name: "init", mode: 0100755, data: initBin},
	}
	raw := encodeNewc(entries)

	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	zw.Header.ModTime = time.Unix(0, 0)
	zw.Header.OS = 3
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// encodeNewc writes entries as a cpio "newc" (070701) archive ending in the
// TRAILER!!! record. Pure function of its inputs so tests can validate the
// layout without a kernel.
func encodeNewc(entries []cpioEntry) []byte {
	var out bytes.Buffer
	ino := uint32(1)
	write := func(name string, mode, ino, nlink, filesize, maj, min uint32, data []byte) {
		hdr := fmt.Sprintf("070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
			ino, mode, 0, 0, nlink, 0, filesize, 0, 0, maj, min, uint32(len(name)+1), 0)
		out.WriteString(hdr)
		out.WriteString(name)
		out.WriteByte(0)
		for out.Len()%4 != 0 {
			out.WriteByte(0)
		}
		if len(data) > 0 {
			out.Write(data)
			for out.Len()%4 != 0 {
				out.WriteByte(0)
			}
		}
	}
	for i, e := range entries {
		nlink := uint32(1)
		if e.mode&0170000 == 0040000 {
			nlink = 2
		}
		write(e.name, e.mode, ino+uint32(i), nlink, uint32(len(e.data)), e.rdevMaj, e.rdevMin, e.data)
	}
	write("TRAILER!!!", 0, ino+uint32(len(entries)), 1, 0, 0, 0, nil)
	for out.Len()%512 != 0 {
		out.WriteByte(0)
	}
	return out.Bytes()
}
