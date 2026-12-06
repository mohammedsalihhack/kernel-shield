package detector

import (
	"testing"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

func TestSuspiciousParentShellAlert(t *testing.T) {
	det := NewProcessDetector()
	ev := schema.SecurityEvent{
		EventType:   "process_exec",
		PID:         2000,
		PPID:        1500,
		UID:         1000,
		ProcessName: "bash",
		ParentName:  "python3",
		Executable:  "/usr/bin/bash",
	}
	alerts := det.Evaluate(ev)
	if len(alerts) == 0 || alerts[0].RuleID != "PROC-001" {
		t.Fatalf("expected PROC-001 alert, got %+v", alerts)
	}
}

func TestTempDirExecutionAlert(t *testing.T) {
	det := NewProcessDetector()
	ev := schema.SecurityEvent{
		EventType:   "process_exec",
		PID:         2001,
		PPID:        1500,
		UID:         1000,
		ProcessName: "payload",
		ParentName:  "zsh",
		Executable:  "/tmp/payload",
	}
	alerts := det.Evaluate(ev)
	if len(alerts) == 0 || alerts[0].RuleID != "PROC-002" {
		t.Fatalf("expected PROC-002 alert, got %+v", alerts)
	}
}

func TestBenignExecutionProducesNoAlert(t *testing.T) {
	det := NewProcessDetector()
	ev := schema.SecurityEvent{
		EventType:   "process_exec",
		PID:         2002,
		PPID:        1500,
		UID:         1000,
		ProcessName: "ls",
		ParentName:  "zsh",
		Executable:  "/usr/bin/ls",
	}
	alerts := det.Evaluate(ev)
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts for benign ls, got %+v", alerts)
	}
}

func TestSudoSeverityDependsOnParent(t *testing.T) {
	det := NewProcessDetector()
	mk := func(parent string) schema.SecurityEvent {
		return schema.SecurityEvent{Module: "process", EventType: "process_exec", PID: 10, UID: 1000,
			ProcessName: "sudo", ParentName: parent, Executable: "/usr/bin/sudo", Timestamp: time.Now().UTC()}
	}
	sev := func(parent string) string {
		for _, a := range det.Evaluate(mk(parent)) {
			if a.RuleID == "PROC-003" {
				return a.Severity
			}
		}
		return ""
	}
	if got := sev("zsh"); got != "low" {
		t.Errorf("sudo typed in zsh = %q, want low", got)
	}
	if got := sev("python3"); got != "medium" {
		t.Errorf("sudo spawned by python3 = %q, want medium", got)
	}
}
