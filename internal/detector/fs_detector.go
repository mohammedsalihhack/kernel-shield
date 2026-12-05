package detector

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

type fsOpRecord struct {
	ts  time.Time
	dir string
}

type FSDetector struct {
	mu                sync.Mutex
	protectedPrefixes []string
	suspiciousExts    []string
	allowlistedProcs  map[string]bool
	window            time.Duration
	burstThreshold    int
	dirSpreadThresh   int
	pidActivity       map[uint32][]fsOpRecord
	lastBurstAlert    map[uint32]time.Time
	lastSpreadAlert   map[uint32]time.Time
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
		window:          5 * time.Second,
		burstThreshold:  15,
		dirSpreadThresh: 3,
		pidActivity:     make(map[uint32][]fsOpRecord),
		lastBurstAlert:  make(map[uint32]time.Time),
		lastSpreadAlert: make(map[uint32]time.Time),
	}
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
	if !d.allowlistedProcs[ev.ProcessName] && !strings.Contains(path, "/.cache/") {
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
	kept = append(kept, fsOpRecord{ts: now, dir: dir})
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

	var out []schema.Alert

	if len(kept) >= d.burstThreshold {
		if last, ok := d.lastBurstAlert[ev.PID]; !ok || now.Sub(last) >= d.window {
			d.lastBurstAlert[ev.PID] = now
			out = append(out, schema.Alert{
				RuleID:      "FS-003",
				RuleName:    "Rapid File Modification Burst (Ransomware Indicator)",
				Severity:    "high",
				Description: fmt.Sprintf("Process %q (PID=%d, UID=%d) performed %d file ops in %s (latest: %q)", ev.ProcessName, ev.PID, ev.UID, len(kept), d.window, path),
				Event:       ev,
			})
		}
	}

	if len(kept) >= 10 && len(distinctDirs) >= d.dirSpreadThresh {
		if last, ok := d.lastSpreadAlert[ev.PID]; !ok || now.Sub(last) >= d.window {
			d.lastSpreadAlert[ev.PID] = now
			out = append(out, schema.Alert{
				RuleID:      "FS-004",
				RuleName:    "Multi-Directory Rapid File Spread",
				Severity:    "high",
				Description: fmt.Sprintf("Process %q (PID=%d) modified %d files across %d distinct directories in %s", ev.ProcessName, ev.PID, len(kept), len(distinctDirs), d.window),
				Event:       ev,
			})
		}
	}

	return out
}
