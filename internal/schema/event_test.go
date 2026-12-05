package schema

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestRawProcEventSize(t *testing.T) {
	got := binary.Size(RawProcEvent{})
	if got != 128 {
		t.Fatalf("RawProcEvent size = %d bytes, want 128 bytes (C struct alignment mismatch)", got)
	}
}

func TestDecodeRawProcEvent(t *testing.T) {
	want := RawProcEvent{
		TimestampNs: 987654321,
		PID:         4242,
		PPID:        1001,
		UID:         1000,
		GID:         1000,
		EventType:   EventTypeExec,
		ExitCode:    0,
	}
	copy(want.Comm[:], "bash")
	copy(want.ParentComm[:], "python3")
	copy(want.ExeName[:], "bash")

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, want); err != nil {
		t.Fatalf("binary.Write failed: %v", err)
	}

	got, err := DecodeRawProcEvent(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeRawProcEvent failed: %v", err)
	}
	if got.PID != want.PID || CString(got.Comm[:]) != "bash" || CString(got.ParentComm[:]) != "python3" {
		t.Fatalf("decoded mismatch: got %+v", got)
	}
}

func TestDecodeShortBufferRejected(t *testing.T) {
	if _, err := DecodeRawProcEvent([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for short buffer, got nil")
	}
}
