package detector

import (
	"fmt"
	"strings"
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

func writeEv(pid uint32, name, path string, ts time.Time) schema.SecurityEvent {
	return schema.SecurityEvent{
		Module: "filesystem", EventType: "fs_open_write", PID: pid, UID: 1000,
		ProcessName: name, Timestamp: ts, Attributes: map[string]string{"path": path},
	}
}

func rules(alerts []schema.Alert) map[string]string {
	m := map[string]string{}
	for _, a := range alerts {
		m[a.RuleID] = a.Severity
	}
	return m
}

func TestRapidModificationBurstAlert(t *testing.T) {
	det := NewFSDetector()
	det.ProcExe = func(uint32) string { return "" }
	base := time.Now().UTC()
	got := map[string]string{}
	for i := 0; i < 16; i++ {
		ev := writeEv(3003, "sim_ransom", fmt.Sprintf("/home/user/Documents/f%d.txt", i), base.Add(time.Duration(i)*50*time.Millisecond))
		for k, v := range rules(det.Evaluate(ev)) {
			got[k] = v
		}
	}
	if got["FS-003"] != "medium" {
		t.Fatalf("16 distinct user files in <1s: want FS-003 medium (no renames/deletes), got %v", got)
	}
}

func TestBurstEscalatesToHighWithRenamesAndDeletes(t *testing.T) {
	det := NewFSDetector()
	det.ProcExe = func(uint32) string { return "" }
	base := time.Now().UTC()
	got := map[string]string{}
	for i := 0; i < 16; i++ {
		ev := writeEv(3010, "sim_ransom", fmt.Sprintf("/home/user/Documents/f%d.txt", i), base.Add(time.Duration(i)*50*time.Millisecond))
		if i%2 == 0 {
			ev.EventType = "fs_rename"
			ev.Attributes["new_path"] = ev.Attributes["path"] + ".x1"
		}
		for k, v := range rules(det.Evaluate(ev)) {
			got[k] = v
		}
	}
	if got["FS-003"] != "high" {
		t.Fatalf("with renames FS-003 must be high, got %v", got)
	}
}

// Regression for the false positives seen on a real desktop: Firefox/Mousepad/glycin churn.
func TestBrowserAndDesktopNoiseDoesNotLookLikeRansomware(t *testing.T) {
	det := NewFSDetector()
	det.ProcExe = func(uint32) string { return "" }
	base := time.Now().UTC()
	noise := []string{
		"/home/kali/.mozilla/firefox/x.default-esr/bounce-tracking-protection.sqlite-journal",
		"/home/kali/.mozilla/firefox/x.default-esr/storage/default/https+++claude.ai/idb/a.sqlite-wal",
		"/home/kali/.mozilla/firefox/x.default-esr/storage/default/https+++claude.ai/ls/usage",
		"/home/kali/.config/Code/Cache/x1", "/home/kali/.local/share/foo/bar",
		"/tmp/gdk-pixbuf-glycin-tmp.F3ORZ3", "/var/lib/postgresql/18/main/base/1/2",
	}
	for i := 0; i < 200; i++ {
		ev := writeEv(2741, "Indexed~ IO #66", fmt.Sprintf("%s%d", noise[i%len(noise)], i), base.Add(time.Duration(i)*10*time.Millisecond))
		if a := det.Evaluate(ev); len(a) != 0 {
			t.Fatalf("app noise produced alert %+v", a)
		}
	}
}

func TestSameFileRewrittenManyTimesIsNotABurst(t *testing.T) {
	det := NewFSDetector()
	det.ProcExe = func(uint32) string { return "" }
	base := time.Now().UTC()
	for i := 0; i < 200; i++ {
		if a := det.Evaluate(writeEv(4001, "libreoffice", "/home/user/Documents/report.odt", base.Add(time.Duration(i)*5*time.Millisecond))); len(a) != 0 {
			t.Fatalf("one file rewritten 200x must not alert, got %+v", a)
		}
	}
}

func TestLabPathsStillDetected(t *testing.T) {
	det := NewFSDetector()
	det.ProcExe = func(uint32) string { return "" }
	base := time.Now().UTC()
	found := false
	for i := 0; i < 40; i++ {
		ev := writeEv(4100, "python3", fmt.Sprintf("/tmp/ks_rt_ransom/d%d/f%d.txt", i%3, i), base.Add(time.Duration(i)*20*time.Millisecond))
		if _, ok := rules(det.Evaluate(ev))["FS-004"]; ok {
			found = true
		}
	}
	if !found {
		t.Fatal("the project's own red-team lab path (/tmp/ks_rt_ransom) must still trigger FS-004")
	}
}

func TestAlertShowsExecutableNotJustThreadName(t *testing.T) {
	det := NewFSDetector()
	det.ProcExe = func(uint32) string { return "firefox-esr" }
	base := time.Now().UTC()
	var desc string
	for i := 0; i < 16; i++ {
		for _, a := range det.Evaluate(writeEv(2741, "LS Thread", fmt.Sprintf("/home/u/Pictures/p%d.jpg", i), base)) {
			if a.RuleID == "FS-003" {
				desc = a.Description
			}
		}
	}
	if !strings.Contains(desc, "exe=firefox-esr") || !strings.Contains(desc, "LS Thread") {
		t.Fatalf("description should name the exe and the thread, got %q", desc)
	}
}

func TestBulkToolsAreLowUnknownProcessesAreMedium(t *testing.T) {
	sevFor := func(name string) string {
		det := NewFSDetector()
		det.ProcExe = func(uint32) string { return "" }
		base := time.Now().UTC()
		out := ""
		for i := 0; i < 16; i++ {
			for _, a := range det.Evaluate(writeEv(5000, name, fmt.Sprintf("/home/u/proj/build/f%d.txt", i), base)) {
				if a.RuleID == "FS-003" {
					out = a.Severity
				}
			}
		}
		return out
	}
	if got := sevFor("cp"); got != "low" {
		t.Errorf("cp = %q, want low", got)
	}
	if got := sevFor("totally_unknown"); got != "medium" {
		t.Errorf("unknown = %q, want medium", got)
	}
}
