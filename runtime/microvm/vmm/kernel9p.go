package vmm

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"strings"
)

// kernelSupports9p reports whether the vmlinux ELF at path appears to have
// the 9p client + virtio transport + filesystem compiled in (built-in, not
// modules — the shared VM rootfs has no 9p modules). It inspects the kernel's
// embedded IKCONFIG blob (IKCFG_ST ... IKCFG_ED) when present.
//
// A kernel without an embedded config (stripped/compressed separately) or
// with a config we cannot decompress returns false, which makes the adapter
// generate the payload.ext4 block fallback as well as the 9p share. This
// conservative default keeps VMs bootable on kernels whose 9p support is
// unknown.
func kernelSupports9p(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	const startMarker = "IKCFG_ST"
	const endMarker = "IKCFG_ED"
	s := bytes.Index(data, []byte(startMarker))
	if s < 0 {
		return false
	}
	s += len(startMarker)
	e := bytes.Index(data[s:], []byte(endMarker))
	if e < 0 {
		return false
	}
	blob := data[s : s+e]
	zr, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return false
	}
	defer zr.Close()
	cfg, err := io.ReadAll(zr)
	if err != nil && len(cfg) == 0 {
		return false
	}
	text := string(cfg)
	has := func(key string) bool {
		return strings.Contains(text, key+"=y\n") || strings.HasSuffix(text, key+"=y")
	}
	return has("CONFIG_NET_9P") && has("CONFIG_NET_9P_VIRTIO") && has("CONFIG_9P_FS")
}
