package detector

import (
	"fmt"
	"strings"

	"github.com/salih/kernel-shield/internal/schema"
)

type Detector interface {
	Evaluate(ev schema.SecurityEvent) []schema.Alert
}

type ProcessDetector struct {
	shells            map[string]bool
	suspiciousParents map[string]bool
	netTools          map[string]bool
	privEscBinaries   map[string]bool
	noisyParents      map[string]bool
}

func NewProcessDetector() *ProcessDetector {
	return &ProcessDetector{
		shells: map[string]bool{
			"sh": true, "bash": true, "dash": true, "zsh": true, "fish": true,
		},
		suspiciousParents: map[string]bool{
			"python": true, "python3": true, "perl": true, "ruby": true,
			"php": true, "node": true, "java": true,
			"nginx": true, "apache2": true, "httpd": true,
			"curl": true, "wget": true, "nc": true, "ncat": true, "socat": true,
		},
		netTools: map[string]bool{
			"nc": true, "ncat": true, "netcat": true, "socat": true,
			"curl": true, "wget": true, "nmap": true,
		},
		privEscBinaries: map[string]bool{
			"sudo": true, "su": true, "pkexec": true, "doas": true,
		},
		noisyParents: map[string]bool{
			"xfce4-panel-gen": true,
		},
	}
}

func (d *ProcessDetector) IsNoisy(ev schema.SecurityEvent) bool {
	if d.noisyParents[ev.ProcessName] || d.noisyParents[ev.ParentName] {
		return true
	}
	// Kali xfce4-panel-gen spawns short subshells ("sh") that run ip/cut/head/grep
	if ev.ParentName == "sh" && (ev.ProcessName == "ip" || ev.ProcessName == "cut" || ev.ProcessName == "head" || ev.ProcessName == "grep") {
		return true
	}
	return false
}

func (d *ProcessDetector) Evaluate(ev schema.SecurityEvent) []schema.Alert {
	if ev.EventType != "process_exec" {
		return nil
	}

	var alerts []schema.Alert

	// Rule 1: Suspicious parent spawning a shell (e.g., python3 -> bash, nginx -> sh)
	if d.shells[ev.ProcessName] && d.suspiciousParents[ev.ParentName] {
		alerts = append(alerts, schema.Alert{
			RuleID:      "PROC-001",
			RuleName:    "Suspicious Parent Spawning Shell",
			Severity:    "high",
			Description: fmt.Sprintf("Parent %q (PPID=%d) spawned shell %q (PID=%d, UID=%d)", ev.ParentName, ev.PPID, ev.ProcessName, ev.PID, ev.UID),
			Event:       ev,
		})
	}

	// Rule 2: Execution from world-writable temporary directories (/tmp, /dev/shm, /var/tmp)
	if strings.HasPrefix(ev.Executable, "/tmp/") ||
		strings.HasPrefix(ev.Executable, "/dev/shm/") ||
		strings.HasPrefix(ev.Executable, "/var/tmp/") {
		sev, note := "high", ""
		if ev.UID >= 1000 && IsBuildToolchain(ev.ParentName) {
			sev, note = "low", fmt.Sprintf(" (spawned by build tool %q)", ev.ParentName)
		}
		alerts = append(alerts, schema.Alert{
			RuleID:      "PROC-002",
			RuleName:    "Execution From Temporary Directory",
			Severity:    sev,
			Description: fmt.Sprintf("Process %q (PID=%d, UID=%d) executed binary from temp path %q%s", ev.ProcessName, ev.PID, ev.UID, ev.Executable, note),
			Event:       ev,
		})
	}

	// Rule 3: Privilege escalation tool invoked by non-root user
	if d.privEscBinaries[ev.ProcessName] && ev.UID != 0 {
		// A human typing sudo in a shell is routine (low). sudo/su/pkexec started by anything else
		// (a script interpreter, a server, a GUI app, cron) deserves attention (medium).
		sev := "medium"
		if ev.UID >= 1000 && (d.shells[ev.ParentName] || isDesktopComponent(ev.ParentName)) {
			sev = "low"
		}
		alerts = append(alerts, schema.Alert{
			RuleID:      "PROC-003",
			RuleName:    "Privilege Escalation Utility Executed",
			Severity:    sev,
			Description: fmt.Sprintf("Non-root UID=%d executed %q (PID=%d, Parent=%q)", ev.UID, ev.ProcessName, ev.PID, ev.ParentName),
			Event:       ev,
		})
	}

	// Rule 4: Root (UID=0) executing network/reverse-shell tool from interactive shell
	if ev.UID == 0 && d.netTools[ev.ProcessName] && d.shells[ev.ParentName] {
		alerts = append(alerts, schema.Alert{
			RuleID:      "PROC-004",
			RuleName:    "Privileged Network Tool From Shell",
			Severity:    "medium",
			Description: fmt.Sprintf("Root shell %q spawned network tool %q (PID=%d)", ev.ParentName, ev.ProcessName, ev.PID),
			Event:       ev,
		})
	}

	return alerts
}

// isDesktopComponent matches well-known desktop-environment helpers that legitimately call
// pkexec/sudo (power manager, settings daemons, polkit agents). Name-based, so it only lowers
// severity to "low"; it never hides the event.
func isDesktopComponent(name string) bool {
	for _, pfx := range []string{"xfce4-", "gnome-", "kde", "plasma", "polkit", "lxqt-", "mate-", "cinnamon", "budgie-"} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}
