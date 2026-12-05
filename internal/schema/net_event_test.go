package schema

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestRawNetEventSize(t *testing.T) {
	got := binary.Size(RawNetEvent{})
	if got != 56 {
		t.Fatalf("RawNetEvent size = %d bytes, want 56 bytes", got)
	}
}

func TestDecodeRawNetEventIPv4(t *testing.T) {
	want := RawNetEvent{
		TimestampNs: 777777,
		PID:         5150,
		UID:         1000,
		Family:      FamilyIPv4,
		DPort:       [2]byte{0x11, 0x5c}, // 4444
		DstIP:       [16]byte{127, 0, 0, 1},
	}
	copy(want.Comm[:], "nc")

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, want); err != nil {
		t.Fatalf("binary.Write failed: %v", err)
	}

	got, err := DecodeRawNetEvent(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeRawNetEvent failed: %v", err)
	}
	if got.DestPort() != 4444 || got.DestIPString() != "127.0.0.1" || CString(got.Comm[:]) != "nc" {
		t.Fatalf("decoded mismatch: ip=%s port=%d comm=%s", got.DestIPString(), got.DestPort(), CString(got.Comm[:]))
	}
}
