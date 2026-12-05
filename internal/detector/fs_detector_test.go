package detector

import (
	"testing"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

func TestProtectedPathAlert(t *testing.T) {
	det := NewFSDetector()
	ev := schema.SecurityEvent{
		Module:      "filesystem",
		EventType:   "fs_open_write",
		PID:         3001,
		UID:         1000,
		ProcessName: "python3",
		Timestamp:   time.Now().UTC(),
		Attributes:  map[string]string{"path": "/tmp/ks_protected/secret.txt"},
	}
	alerts := det.Evaluate(ev)
	if len(alerts) == 0 || alerts[0].RuleID != "FS-001" {
		t.Fatalf("expected FS-001 alert, got %+v", alerts)
	}
}

func TestSuspiciousExtensionRenameAlert(t *testing.T) {
	det := NewFSDetector()
	ev := schema.SecurityEvent{
		Module:      "filesystem",
		EventType:   "fs_rename",
		PID:         3002,
		UID:         1000,
		ProcessName: "sim_ransom",
		Timestamp:   time.Now().UTC(),
		Attributes: map[string]string{
			"path":     "/tmp/demo/file1.txt",
			"new_path": "/tmp/demo/file1.txt.locked",
		},
	}
	alerts := det.Evaluate(ev)
	found := false
	for _, a := range alerts {
		if a.RuleID == "FS-002" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected FS-002 alert, got %+v", alerts)
	}
}

func TestRapidModificationBurstAlert(t *testing.T) {
	det := NewFSDetector()
	base := time.Now().UTC()
	var triggered bool
	for i := 0; i < 16; i++ {
		ev := schema.SecurityEvent{
			Module:      "filesystem",
			EventType:   "fs_open_write",
			PID:         3003,
			UID:         1000,
			ProcessName: "sim_ransom",
			Timestamp:   base.Add(time.Duration(i) * 50 * time.Millisecond),
			Attributes:  map[string]string{"path": "/tmp/demo/f.txt"},
		}
		for _, a := range det.Evaluate(ev) {
			if a.RuleID == "FS-003" {
				triggered = true
			}
		}
	}
	if !triggered {
		t.Fatal("expected FS-003 burst alert after 16 writes in <1s")
	}
}
