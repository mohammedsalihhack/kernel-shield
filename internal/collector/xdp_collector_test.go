package collector

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/salih/kernel-shield/internal/policy"
	"github.com/salih/kernel-shield/internal/schema"
)

func TestRawXDPEventSize(t *testing.T) {
	got := binary.Size(schema.RawXDPEvent{})
	if got != 32 {
		t.Fatalf("RawXDPEvent size = %d bytes, want 32 bytes", got)
	}
}

func TestDecodeRawXDPEvent(t *testing.T) {
	want := schema.RawXDPEvent{
		TimestampNs: 11223344,
		SrcIP:       [4]byte{10, 200, 1, 2},
		DstIP:       [4]byte{10, 200, 1, 1},
		SrcPort:     45123,
		DstPort:     80,
		Protocol:    17,
		Action:      schema.XDPActionDropped,
		Reason:      schema.XDPReasonRateLimit,
		PPSObserved: 120,
	}

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, want); err != nil {
		t.Fatalf("binary.Write failed: %v", err)
	}

	got, err := schema.DecodeRawXDPEvent(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeRawXDPEvent failed: %v", err)
	}
	if got.SrcIPString() != "10.200.1.2" || got.DstIPString() != "10.200.1.1" || got.PPSObserved != 120 {
		t.Fatalf("decoded mismatch: %+v", got)
	}
}

func TestRefuseWlan0Attach(t *testing.T) {
	if _, err := NewXDPCollector("kali", "wlan0", policy.ModeObserve, 25, false); err == nil {
		t.Fatal("expected error when attempting to attach XDP to wlan0, got nil")
	}
}
