package helper

import (
	"bytes"
	"testing"
)

// Protocol framing tests. The engine's control channel rides on these;
// malformed frames must fail closed (bounded lengths, no partial decode).

func TestFrameRoundTrip(t *testing.T) {
	for _, f := range []Frame{
		{Type: TypeReady},
		{Type: TypeExit, Code: 0, Reason: "clean stop"},
		{Type: TypeExit, Code: 1, Reason: "vcpu panic: kaboom"},
		{Type: TypeStop},
	} {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, f); err != nil {
			t.Fatalf("write %s: %v", f.Type, err)
		}
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("read %s: %v", f.Type, err)
		}
		if got != f {
			t.Fatalf("round trip %s: got %+v want %+v", f.Type, got, f)
		}
	}
}

func TestReadFrameRejectsOversizedLength(t *testing.T) {
	// Length header claims 2 MiB — beyond maxFrameBytes.
	buf := []byte{0, 0, 32, 0} // 0x00200000 = 2 MiB
	if _, err := ReadFrame(bytes.NewReader(buf)); err == nil {
		t.Fatal("oversized frame length accepted")
	}
}

func TestReadFrameRejectsGarbage(t *testing.T) {
	buf := bytes.NewReader([]byte{4, 0, 0, 0, 'n', 'o', 'p', 'e'})
	if _, err := ReadFrame(buf); err == nil {
		t.Fatal("garbage body accepted as a frame")
	}
}

func TestReadFrameEOF(t *testing.T) {
	if _, err := ReadFrame(bytes.NewReader(nil)); err == nil {
		t.Fatal("EOF must surface as an error")
	}
}

func TestWriteFrameOneshot(t *testing.T) {
	// One Write per header and body: a length-prefix read must find a
	// complete frame after the first read chunk.
	var buf bytes.Buffer
	if err := WriteFrame(&buf, Frame{Type: TypeRun}); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	if hdr := uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24; int(hdr) != len(raw)-4 {
		t.Fatalf("length header %d does not match body %d", hdr, len(raw)-4)
	}
	if !bytes.Contains(raw, []byte(`"type":"run"`)) {
		t.Fatalf("frame JSON unexpected: %s", raw[4:])
	}
}
