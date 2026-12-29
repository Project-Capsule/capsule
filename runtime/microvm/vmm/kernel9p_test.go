package vmm

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func writeKernelConfigFile(t *testing.T, marker string, cfg string) string {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("junk before marker\n")
	if marker != "" {
		buf.WriteString("IKCFG_ST")
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write([]byte(cfg)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		buf.WriteString("IKCFG_ED")
	}
	buf.WriteString("junk after marker\n")
	p := filepath.Join(t.TempDir(), "vmlinux")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKernelSupports9pConfigInspection(t *testing.T) {
	good := "CONFIG_NET_9P=y\nCONFIG_NET_9P_VIRTIO=y\nCONFIG_9P_FS=y\n"
	if !kernelSupports9p(writeKernelConfigFile(t, "marker", good)) {
		t.Fatalf("expected 9p enabled kernel to be detected")
	}
	no9p := "CONFIG_NET_9P is not set\nCONFIG_9P_FS=y\n"
	if kernelSupports9p(writeKernelConfigFile(t, "marker", no9p)) {
		t.Fatalf("kernel without NET_9P should not be detected as 9p-capable")
	}
	if kernelSupports9p(writeKernelConfigFile(t, "", "")) {
		t.Fatalf("kernel with no IKCONFIG blob should be treated as unknown/unsupported")
	}
	if kernelSupports9p(filepath.Join(t.TempDir(), "missing")) {
		t.Fatalf("missing file should return false")
	}
}
