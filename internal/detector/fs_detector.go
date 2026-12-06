package detector

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

type fsOpRecord struct {
	ts   time.Time
	dir  string
	path string
	kind string // "write", "rename" or "unlink"
}

type FSDetector struct {
	mu                sync.Mutex
	protectedPrefixes []string
	suspiciousExts    []string
	allowlistedProcs  map[string]bool
	window            time.Duration
	burstThreshold    int
	dirSpreadThresh   int
	// dataRoots are the places where user documents live. FS-003/FS-004 only count activity
	// there: browsers, IDEs and desktop apps constantly rewrite their own hidden profile/cache
	// files (sqlite journals, WAL, temp files) and must not look like ransomware.
	dataRoots []string
	// ProcExe resolves the executable of a PID (injectable for tests). Thread names such as
	// "LS Thread" are useless for analysts; the executable is not.
	ProcExe         func(pid uint32) string
	pidActivity     map[uint32][]fsOpRecord
	lastBurstAlert  map[uint32]time.Time
	lastSpreadAlert map[uint32]time.Time
}

func NewFSDetector() *FSDetector {
	return &FSDetector{
		protectedPrefixes: []string{
			"/tmp/ks_protected",
			"/etc/passwd",
			"/etc/shadow",
			"/etc/sudoers",
			"/etc/crontab",
		},
		suspiciousExts: []string{
			".enc", ".locked", ".crypt", ".encrypted", ".ransom",
		},
		allowlistedProcs: map[string]bool{
			"dpkg": true, "apt": true, "apt-get": true,
			"systemd-journal": true, "go": true, "clang": true,
			"Cache2 I/O": true, "postgres": true,
		},
		dataRoots: []string{"/home/", "/root/", "/srv/", "/mnt/", "/media/", "/tmp/ks_"},
		ProcExe: func(pid uint32) string {
			p, err := os.Readlink("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe")
			if err != nil {
				return ""
			}
			return filepath.Base(strings.TrimSuffix(p, " (deleted)"))
		},
		window:          5 * time.Second,
		burstThreshold:  15,
		dirSpreadThresh: 3,
		pidActivity:     make(map[uint32][]fsOpRecord),
		lastBurstAlert:  make(map[uint32]time.Time),
		lastSpreadAlert: make(map[uint32]time.Time),
	}
}

// isUserData reports whether path is a regular user-document location: under a data root and
// not inside a hidden directory (".mozilla", ".config", ".cache", ".local" ...) and not a
// database sidecar file.
func (d *FSDetector) isUserData(path string) bool {
	clean := filepath.Clean(path)
	for _, suf := range []string{"-journal", "-wal", "-shm"} {
		if strings.HasSuffix(clean, suf) {
			return false
		}
	}
	for _, root := range d.dataRoots {
		if !strings.HasPrefix(clean, root) {
			continue
		}
		rest := strings.TrimPrefix(clean, root)
		parts := strings.Split(rest, "/")
		if root == "/home/" && len(parts) > 0 {
			parts = parts[1:] // skip the user name
		}
		for _, c := range parts {
			if strings.HasPrefix(c, ".") {
				return false
			}
		}
		return true
	}
	return false
}

// procLabel returns `"thread" [exe]` when the kernel thread name differs from the executable.
func (d *FSDetector) procLabel(ev schema.SecurityEvent) string {
	if d.ProcExe != nil {
		if exe := d.ProcExe(ev.PID); exe != "" && exe != ev.ProcessName {
			return fmt.Sprintf("%q [exe=%s]", ev.ProcessName, exe)
		}
	}
	return fmt.Sprintf("%q", ev.ProcessName)
}

func (d *FSDetector) IsAllowlistedProcess(name string) bool {
	return d.allowlistedProcs[name]
}

func (d *FSDetector) IsProtectedPath(p string) bool {
	for _, prefix := range d.protectedPrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func (d *FSDetector) Evaluate(ev schema.SecurityEvent) []schema.Alert {
	if ev.Module != "filesystem" {
		return nil
	}

	path := ev.Attributes["path"]
	newPath := ev.Attributes["new_path"]
	if path == "" || strings.HasPrefix(path, "/proc/") || strings.HasPrefix(path, "/dev/null") {
		return nil
	}

	var alerts []schema.Alert

	// Rule FS-001: Protected path modification
	if d.IsProtectedPath(path) || (newPath != "" && d.IsProtectedPath(newPath)) {
		alerts = append(alerts, schema.Alert{
			RuleID:      "FS-001",
			RuleName:    "Protected Path Modification",
			Severity:    "high",
			Description: fmt.Sprintf("Process %q (PID=%d, UID=%d) performed %s on %q", ev.ProcessName, ev.PID, ev.UID, ev.EventType, path),
			Event:       ev,
		})
	}

	// Rule FS-002: Suspicious encryption extension rename
	if ev.EventType == "fs_rename" && newPath != "" {
		lower := strings.ToLower(newPath)
		for _, ext := range d.suspiciousExts {
			if strings.HasSuffix(lower, ext) {
				alerts = append(alerts, schema.Alert{
					RuleID:      "FS-002",
					RuleName:    "Suspicious Encryption Extension Rename",
					Severity:    "critical",
					Description: fmt.Sprintf("Process %q (PID=%d) renamed %q -> %q", ev.ProcessName, ev.PID, path, newPath),
					Event:       ev,
				})
				break
			}
		}
	}

	// Rule FS-003 & FS-004: Rapid file burst + multi-directory spread
	if !d.allowlistedProcs[ev.ProcessName] && !strings.Contains(path, "/.cache/") && d.isUserData(path) {
		alerts = append(alerts, d.checkBurstAndSpread(ev, path)...)
	}

	return alerts
}

func (d *FSDetector) checkBurstAndSpread(ev schema.SecurityEvent, path string) []schema.Alert {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := ev.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-d.window)
	dir := filepath.Dir(path)

	records := d.pidActivity[ev.PID]
	kept := records[:0]
	distinctDirs := make(map[string]bool)
	for _, r := range records {
		if r.ts.After(cutoff) {
			kept = append(kept, r)
			distinctDirs[r.dir] = true
		}
	}
	kind := "write"
	switch ev.EventType {
	case "fs_rename":
		kind = "rename"
	case "fs_unlink":
		kind = "unlink"
	}
	kept = append(kept, fsOpRecord{ts: now, dir: dir, path: path, kind: kind})
	distinctDirs[dir] = true
	d.pidActivity[ev.PID] = kept

	if len(d.pidActivity) > 2048 {
		for pid, recList := range d.pidActivity {
			if len(recList) == 0 || recList[len(recList)-1].ts.Before(cutoff) {
				delete(d.pidActivity, pid)
				delete(d.lastBurstAlert, pid)
				delete(d.lastSpreadAlert, pid)
			}
		}
	}

	// Count DISTINCT files (a database rewriting one file 100x is not 100 victims) and look for
	// destructive corroboration: renames/deletes of user files in the same window.
	distinctFiles := make(map[string]bool, len(kept))
	destructive := 0
	for _, r := range kept {
		distinctFiles[r.path] = true
		if r.kind != "write" {
			destructive++
		}
	}
	nFiles := len(distinctFiles)
	severity := "medium" // behaviour alone is an indicator, not proof
	corroboration := "no renames/deletes observed"
	if destructive >= 5 {
		severity = "high"
		corroboration = fmt.Sprintf("%d renames/deletes in the same window", destructive)
	}

	// cp/rm/tar/git/package managers legitimately touch many files: keep the alert, drop to low.
	exe := ev.ProcessName
	if d.ProcExe != nil {
		if x := d.ProcExe(ev.PID); x != "" {
			exe = x
		}
	}
	if IsBulkFileTool(exe) {
		severity = "low"
		corroboration = "known bulk file utility"
	}

	var out []schema.Alert

	if nFiles >= d.burstThreshold {
		if last, ok := d.lastBurstAlert[ev.PID]; !ok || now.Sub(last) >= d.window {
			d.lastBurstAlert[ev.PID] = now
			out = append(out, schema.Alert{
				RuleID:      "FS-003",
				RuleName:    "Rapid File Modification Burst (Ransomware Indicator)",
				Severity:    severity,
				Description: fmt.Sprintf("Process %s (PID=%d, UID=%d) modified %d distinct user files in %s (%s; latest: %q)", d.procLabel(ev), ev.PID, ev.UID, nFiles, d.window, corroboration, path),
				Event:       ev,
			})
		}
	}

	if nFiles >= 10 && len(distinctDirs) >= d.dirSpreadThresh {
		if last, ok := d.lastSpreadAlert[ev.PID]; !ok || now.Sub(last) >= d.window {
			d.lastSpreadAlert[ev.PID] = now
			out = append(out, schema.Alert{
				RuleID:      "FS-004",
				RuleName:    "Multi-Directory Rapid File Spread",
				Severity:    severity,
				Description: fmt.Sprintf("Process %s (PID=%d) modified %d distinct files across %d directories in %s (%s)", d.procLabel(ev), ev.PID, nFiles, len(distinctDirs), d.window, corroboration),
				Event:       ev,
			})
		}
	}

	return out
}
