package engine

import (
	"testing"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

func TestReverseShellCorrelation(t *testing.T) {
	eng := NewCorrelationEngine()
	t0 := time.Now().UTC()

	// Step 1: python3 (PID 5000) connects to 127.0.0.1:4444
	netEv := schema.SecurityEvent{
		Module:      "network",
		EventType:   "net_connect",
		PID:         5000,
		UID:         1000,
		ProcessName: "python3",
		Timestamp:   t0,
		Attributes: map[string]string{
			"family":   "ipv4",
			"dst_ip":   "127.0.0.1",
			"dst_port": "4444",
		},
	}
	eng.ProcessEvent(netEv)

	// Step 2: python3 (PPID 5000) spawns bash (PID 5001) 1s later
	execEv := schema.SecurityEvent{
		Module:      "process",
		EventType:   "process_exec",
		PID:         5001,
		PPID:        5000,
		UID:         1000,
		ProcessName: "bash",
		ParentName:  "python3",
		Executable:  "/usr/bin/bash",
		Timestamp:   t0.Add(1 * time.Second),
	}
	alerts := eng.ProcessEvent(execEv)

	found := false
	for _, a := range alerts {
		if a.RuleID == "CORR-001" && a.Severity == "critical" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected CORR-001 critical alert, got %+v", alerts)
	}
}

func TestDropperWriteExecuteCorrelation(t *testing.T) {
	eng := NewCorrelationEngine()
	t0 := time.Now().UTC()

	writeEv := schema.SecurityEvent{
		Module:      "filesystem",
		EventType:   "fs_open_write",
		PID:         6000,
		UID:         1000,
		ProcessName: "curl",
		Timestamp:   t0,
		Attributes:  map[string]string{"path": "/tmp/ks_dropper_bin"},
	}
	eng.ProcessEvent(writeEv)

	execEv := schema.SecurityEvent{
		Module:      "process",
		EventType:   "process_exec",
		PID:         6001,
		PPID:        6000,
		UID:         1000,
		ProcessName: "ks_dropper_bin",
		ParentName:  "zsh",
		Executable:  "/tmp/ks_dropper_bin",
		Timestamp:   t0.Add(500 * time.Millisecond),
	}
	alerts := eng.ProcessEvent(execEv)

	found := false
	for _, a := range alerts {
		if a.RuleID == "CORR-002" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected CORR-002 critical alert, got %+v", alerts)
	}
}

func TestAlertDeduplication(t *testing.T) {
	eng := NewCorrelationEngine()
	t0 := time.Now().UTC()

	ev := schema.SecurityEvent{
		Module:      "filesystem",
		EventType:   "fs_open_write",
		PID:         7000,
		UID:         1000,
		ProcessName: "python3",
		Timestamp:   t0,
		Attributes:  map[string]string{"path": "/tmp/ks_protected/a.txt"},
	}

	first := eng.ProcessEvent(ev)
	second := eng.ProcessEvent(ev)

	if len(first) == 0 {
		t.Fatal("expected first alert to emit")
	}
	if len(second) != 0 {
		t.Fatalf("expected duplicate alert within 5s to be suppressed, got %+v", second)
	}
}

func TestDropperChainDowngradedForBuildToolsOnly(t *testing.T) {
	run := func(parent string) string {
		e := NewCorrelationEngine()
		now := time.Now().UTC()
		exe := "/tmp/go-build9/b1/x.test"
		e.ProcessEvent(schema.SecurityEvent{Module: "filesystem", EventType: "fs_open_write", PID: 9, UID: 1000,
			ProcessName: "link", Timestamp: now, Attributes: map[string]string{"path": exe}})
		for _, a := range e.ProcessEvent(schema.SecurityEvent{Module: "process", EventType: "process_exec", PID: 10, UID: 1000,
			ProcessName: "x.test", ParentName: parent, Executable: exe, Timestamp: now.Add(300 * time.Millisecond)}) {
			if a.RuleID == "CORR-002" {
				return a.Severity
			}
		}
		return ""
	}
	if got := run("go"); got != "low" {
		t.Errorf("go test chain = %q, want low", got)
	}
	if got := run("python3"); got != "critical" {
		t.Errorf("python3 dropper chain = %q, want critical", got)
	}
}
