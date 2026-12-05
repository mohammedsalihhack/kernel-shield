package detector

import (
	"testing"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

func TestSuspiciousPortAndShellAlert(t *testing.T) {
	det := NewNetDetector()
	ev := schema.SecurityEvent{
		Module:      "network",
		EventType:   "net_connect",
		PID:         4001,
		UID:         1000,
		ProcessName: "nc",
		Timestamp:   time.Now().UTC(),
		Attributes: map[string]string{
			"family":   "ipv4",
			"dst_ip":   "127.0.0.1",
			"dst_port": "4444",
		},
	}
	alerts := det.Evaluate(ev)
	if len(alerts) < 2 {
		t.Fatalf("expected both NET-001 and NET-002 alerts, got %+v", alerts)
	}
}

func TestConnectionBurstAlert(t *testing.T) {
	det := NewNetDetector()
	base := time.Now().UTC()
	var triggered bool
	for i := 0; i < 12; i++ {
		ev := schema.SecurityEvent{
			Module:      "network",
			EventType:   "net_connect",
			PID:         4002,
			UID:         1000,
			ProcessName: "scanner_test",
			Timestamp:   base.Add(time.Duration(i) * 100 * time.Millisecond),
			Attributes: map[string]string{
				"family":   "ipv4",
				"dst_ip":   "127.0.0.1",
				"dst_port": "8080",
			},
		}
		for _, a := range det.Evaluate(ev) {
			if a.RuleID == "NET-003" {
				triggered = true
			}
		}
	}
	if !triggered {
		t.Fatal("expected NET-003 burst alert after 12 connections")
	}
}
