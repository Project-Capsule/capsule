package boot

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestEncodeNewcLayout(t *testing.T) {
	tiny := []byte("#!/bin/sh\n")
	raw := encodeNewc([]cpioEntry{
		{name: "dev", mode: 0040755},
		{name: "dev/console", mode: 0020600, rdevMaj: 5, rdevMin: 1},
		{name: "init", mode: 0100755, data: tiny},
	})
	if len(raw)%512 != 0 {
		t.Fatalf("archive length %d is not 512-byte aligned", len(raw))
	}
	// First header must be the newc magic and name "dev".
	if string(raw[:6]) != "070701" {
		t.Fatalf("magic = %q", raw[:6])
	}
	pos := 0
	seen := map[string]cpioEntry{}
	var trailer bool
	for pos < len(raw) {
		if pos+110 > len(raw) {
			t.Fatalf("truncated header at %d", pos)
		}
		hdr := raw[pos : pos+110]
		if string(hdr[:6]) != "070701" {
			t.Fatalf("bad magic at %d: %q", pos, hdr[:6])
		}
		field := func(i int) uint32 {
			v, err := strconv.ParseUint(string(hdr[6+i*8:6+(i+1)*8]), 16, 32)
			if err != nil {
				t.Fatalf("field %d: %v", i, err)
			}
			return uint32(v)
		}
		mode := field(1)
		filesize := field(6)
		rdevMaj := field(9)
		rdevMin := field(10)
		namesize := field(11)
		nameStart := pos + 110
		name := strings.TrimRight(string(raw[nameStart:nameStart+int(namesize)-1]), "\x00")
		dataStart := (nameStart + int(namesize) + 3) &^ 3
		dataEnd := dataStart + int(filesize)
		e := cpioEntry{name: name, mode: mode, rdevMaj: rdevMaj, rdevMin: rdevMin, data: raw[dataStart:dataEnd]}
		if name == "TRAILER!!!" {
			trailer = true
			break
		}
		seen[name] = e
		pos = (dataEnd + 3) &^ 3
	}
	if !trailer {
		t.Fatalf("missing TRAILER!!!")
	}
	if e, ok := seen["dev"]; !ok || e.mode&0170000 != 0040000 {
		t.Fatalf("dev dir entry = %+v ok=%v", e, ok)
	}
	if e, ok := seen["dev/console"]; !ok || e.mode&0170000 != 0020000 || e.rdevMaj != 5 || e.rdevMin != 1 {
		t.Fatalf("dev/console entry = %+v ok=%v", e, ok)
	}
	if e, ok := seen["init"]; !ok || e.mode != 0100755 || !bytes.Equal(e.data, tiny) {
		t.Fatalf("init entry = %+v ok=%v", e, ok)
	}
}

func TestBuildInitramfsGzip(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "capsule-guest")
	payload := bytes.Repeat([]byte("guest-payload-"), 1000)
	if err := os.WriteFile(bin, payload, 0o755); err != nil {
		t.Fatal(err)
	}
	gz, err := BuildInitramfs(bin)
	if err != nil {
		t.Fatal(err)
	}
	if len(gz) < 2 || gz[0] != 0x1f || gz[1] != 0x8b {
		t.Fatalf("initramfs is not gzip: %x", hex.EncodeToString(gz[:min(len(gz), 4)]))
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	zr.Close()
	if !bytes.Contains(raw, []byte("070701")) || !bytes.Contains(raw, []byte("TRAILER!!!")) {
		t.Fatalf("decompressed archive lacks newc markers")
	}
	if !bytes.Contains(raw, payload[:64]) {
		t.Fatalf("decompressed archive lacks init payload")
	}
}
