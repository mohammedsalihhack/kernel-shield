package detector

import (
	"testing"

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
