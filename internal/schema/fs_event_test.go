package schema

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestRawFSEventSize(t *testing.T) {
	got := binary.Size(RawFSEvent{})
	if got != 296 {
		t.Fatalf("RawFSEvent size = %d bytes, want 296 bytes", got)
	}
}

func TestDecodeRawFSEvent(t *testing.T) {
	want := RawFSEvent{
		TimestampNs: 555555,
		PID:         9001,
		UID:         1000,
		OpType:      FSOpRename,
		Flags:       0,
	}
	copy(want.Comm[:], "python3")
	copy(want.Path[:], "/tmp/ks_protected/doc1.txt")
	copy(want.NewPath[:], "/tmp/ks_protected/doc1.txt.locked")

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, want); err != nil {
		t.Fatalf("binary.Write failed: %v", err)
	}

	got, err := DecodeRawFSEvent(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeRawFSEvent failed: %v", err)
	}
	if CString(got.Path[:]) != "/tmp/ks_protected/doc1.txt" || CString(got.NewPath[:]) != "/tmp/ks_protected/doc1.txt.locked" {
		t.Fatalf("decoded paths mismatch: path=%q new=%q", CString(got.Path[:]), CString(got.NewPath[:]))
	}
}
