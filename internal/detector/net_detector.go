package detector

import (
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

type NetDetector struct {
	mu               sync.Mutex
	suspiciousPorts  map[int]string
	shellOrRawTools  map[string]bool
	interpreters     map[string]bool
	standardWebPorts map[int]bool
	window           time.Duration
	burstThreshold   int
	pidConns         map[uint32][]time.Time
	lastBurstAlert   map[uint32]time.Time
}

func NewNetDetector() *NetDetector {
	return &NetDetector{
		suspiciousPorts: map[int]string{
			4444:  "Metasploit / Reverse Shell Default",
			1337:  "Common C2 / Backdoor Port",
			31337: "Back Orifice / Legacy Backdoor",
			5555:  "ADB / Unauthenticated Remote Port",
			6666:  "IRC / Botnet C2 Port",
			9001:  "Tor / Common Reverse Shell Port",
		},
		shellOrRawTools: map[string]bool{
			"sh": true, "bash": true, "dash": true, "zsh": true,
			"nc": true, "ncat": true, "netcat": true, "socat": true,
		},
		interpreters: map[string]bool{
			"python": true, "python3": true, "perl": true, "ruby": true, "php": true,
		},
		standardWebPorts: map[int]bool{
			53: true, 80: true, 443: true, 8080: true, 8443: true,
		},
		window:         5 * time.Second,
		burstThreshold: 10,
		pidConns:       make(map[uint32][]time.Time),
		lastBurstAlert: make(map[uint32]time.Time),
	}
}

func (d *NetDetector) IsNoisy(ev schema.SecurityEvent) bool {
	ip := ev.Attributes["dst_ip"]
	port := ev.Attributes["dst_port"]
	// Local DNS stub resolver queries happen constantly on desktop Linux
	if (ip == "127.0.0.53" || ip == "127.0.0.1" || ip == "::1") && port == "53" {
		return true
	}
	return false
}

func (d *NetDetector) Evaluate(ev schema.SecurityEvent) []schema.Alert {
	if ev.Module != "network" {
		return nil
	}

	dstIP := ev.Attributes["dst_ip"]
	portStr := ev.Attributes["dst_port"]
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		return nil
	}

	var alerts []schema.Alert

	// Rule NET-001: Outbound connection to known high-risk C2 / reverse-shell port
	if reason, ok := d.suspiciousPorts[port]; ok {
		alerts = append(alerts, schema.Alert{
			RuleID:      "NET-001",
			RuleName:    "Suspicious High-Risk Port Connection",
			Severity:    "high",
			Description: fmt.Sprintf("Process %q (PID=%d, UID=%d) connected to %s:%d (%s)", ev.ProcessName, ev.PID, ev.UID, dstIP, port, reason),
			Event:       ev,
		})
	}

	// Rule NET-002: Shell / raw socket tool or interpreter making non-standard outbound connection
	if d.shellOrRawTools[ev.ProcessName] {
		alerts = append(alerts, schema.Alert{
			RuleID:      "NET-002",
			RuleName:    "Shell or Raw Network Tool Outbound Connection",
			Severity:    "high",
			Description: fmt.Sprintf("Shell/net tool %q (PID=%d, UID=%d) initiated connection to %s:%d", ev.ProcessName, ev.PID, ev.UID, dstIP, port),
			Event:       ev,
		})
	} else if d.interpreters[ev.ProcessName] && !d.standardWebPorts[port] {
		alerts = append(alerts, schema.Alert{
			RuleID:      "NET-002",
			RuleName:    "Interpreter Non-Standard Outbound Connection",
			Severity:    "medium",
			Description: fmt.Sprintf("Interpreter %q (PID=%d, UID=%d) connected to %s:%d", ev.ProcessName, ev.PID, ev.UID, dstIP, port),
			Event:       ev,
		})
	}

	// Rule NET-003: High outbound connection rate (>=10 connections in 5s by one PID)
	if burst := d.checkBurst(ev, dstIP, port); burst != nil {
		alerts = append(alerts, *burst)
	}

	return alerts
}

func (d *NetDetector) checkBurst(ev schema.SecurityEvent, dstIP string, port int) *schema.Alert {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := ev.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-d.window)

	times := d.pidConns[ev.PID]
	kept := times[:0]
	for _, ts := range times {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	d.pidConns[ev.PID] = kept

	if len(d.pidConns) > 2048 {
		for pid, tsList := range d.pidConns {
			if len(tsList) == 0 || tsList[len(tsList)-1].Before(cutoff) {
				delete(d.pidConns, pid)
				delete(d.lastBurstAlert, pid)
			}
		}
	}

	if len(kept) >= d.burstThreshold {
		if last, ok := d.lastBurstAlert[ev.PID]; !ok || now.Sub(last) >= d.window {
			d.lastBurstAlert[ev.PID] = now
			return &schema.Alert{
				RuleID:      "NET-003",
				RuleName:    "Outbound Connection Burst (Scan/Beacon Indicator)",
				Severity:    "medium",
				Description: fmt.Sprintf("Process %q (PID=%d) made %d connections in %s (latest: %s:%d)", ev.ProcessName, ev.PID, len(kept), d.window, dstIP, port),
				Event:       ev,
			}
		}
	}
	return nil
}
