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

func TestTempExecFromBuildToolIsLowButShellIsHigh(t *testing.T) {
	det := NewProcessDetector()
	sev := func(parent string, uid uint32) string {
		ev := schema.SecurityEvent{Module: "process", EventType: "process_exec", PID: 77, UID: uid,
			ProcessName: "api.test", ParentName: parent, Executable: "/tmp/go-build1/b293/api.test", Timestamp: time.Now().UTC()}
		for _, a := range det.Evaluate(ev) {
			if a.RuleID == "PROC-002" {
				return a.Severity
			}
		}
		return ""
	}
	if got := sev("go", 1000); got != "low" {
		t.Errorf("go test binary = %q, want low", got)
	}
	if got := sev("bash", 1000); got != "high" {
		t.Errorf("tmp exec from bash = %q, want high", got)
	}
	if got := sev("go", 0); got != "high" {
		t.Errorf("tmp exec by root even with build parent = %q, want high", got)
	}
}

func TestPkexecFromDesktopComponentIsLow(t *testing.T) {
	det := NewProcessDetector()
	for parent, want := range map[string]string{"xfce4-power-man": "low", "gnome-control-c": "low", "python3": "medium"} {
		ev := schema.SecurityEvent{Module: "process", EventType: "process_exec", PID: 5, UID: 1000,
			ProcessName: "pkexec", ParentName: parent, Executable: "/usr/bin/pkexec", Timestamp: time.Now().UTC()}
		got := ""
		for _, a := range det.Evaluate(ev) {
			if a.RuleID == "PROC-003" {
				got = a.Severity
			}
		}
		if got != want {
			t.Errorf("pkexec parent %q = %q, want %q", parent, got, want)
		}
	}
}
