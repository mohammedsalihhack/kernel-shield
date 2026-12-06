package engine

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/salih/kernel-shield/internal/detector"
	"github.com/salih/kernel-shield/internal/schema"
)

type pidContext struct {
	lastSuspiciousNet time.Time
	netTarget         string
	lastShellSpawn    time.Time
	shellName         string
	lastFSBurst       time.Time
	lastSuspRename    time.Time
}

type CorrelationEngine struct {
	ProcDet *detector.ProcessDetector
	FSDet   *detector.FSDetector
	NetDet  *detector.NetDetector

	mu               sync.Mutex
	corrWindow       time.Duration
	dedupWindow      time.Duration
	pidState         map[uint32]*pidContext
	tempWrittenFiles map[string]time.Time
	recentAlerts     map[string]time.Time
	suppressedCount  atomic.Uint64
}

func NewCorrelationEngine() *CorrelationEngine {
	return &CorrelationEngine{
		ProcDet:          detector.NewProcessDetector(),
		FSDet:            detector.NewFSDetector(),
		NetDet:           detector.NewNetDetector(),
		corrWindow:       15 * time.Second,
		dedupWindow:      5 * time.Second,
		pidState:         make(map[uint32]*pidContext),
		tempWrittenFiles: make(map[string]time.Time),
		recentAlerts:     make(map[string]time.Time),
	}
}

func (e *CorrelationEngine) SuppressedAlerts() uint64 {
	return e.suppressedCount.Load()
}

func isTrustedBrowserBurst(ev schema.SecurityEvent, ruleID string) bool {
	if ruleID != "NET-002" && ruleID != "FS-003" {
		return false
	}
	comm := ev.ProcessName
	if strings.HasPrefix(comm, "DNS Res") || strings.HasPrefix(comm, "Isolated Web") {
		return true
	}
	switch comm {
	case "firefox-esr", "firefox", "Socket Thread", "WebExtensions",
		"Privileged Cont", "RDD Process", "Utility Process",
		"chrome", "chromium", "brave":
		return true
	default:
		return false
	}
}

func (e *CorrelationEngine) ProcessEvent(ev schema.SecurityEvent) []schema.Alert {
	var rawAlerts []schema.Alert

	switch ev.Module {
	case "process":
		rawAlerts = append(rawAlerts, e.ProcDet.Evaluate(ev)...)
	case "filesystem":
		rawAlerts = append(rawAlerts, e.FSDet.Evaluate(ev)...)
	case "network":
		rawAlerts = append(rawAlerts, e.NetDet.Evaluate(ev)...)
	case "lsm":
		rawAlerts = append(rawAlerts, evaluateLSMEvent(ev)...)
	case "xdp":
		rawAlerts = append(rawAlerts, evaluateXDPEvent(ev)...)
	case "crashguard":
		rawAlerts = append(rawAlerts, evaluateCrashGuardEvent(ev)...)
	}

	var filteredRaw []schema.Alert
	for _, a := range rawAlerts {
		if isTrustedBrowserBurst(ev, a.RuleID) {
			e.suppressedCount.Add(1)
			continue
		}
		filteredRaw = append(filteredRaw, a)
	}

	corrAlerts := e.correlate(ev, filteredRaw)
	filteredRaw = append(filteredRaw, corrAlerts...)

	var finalAlerts []schema.Alert
	for _, a := range filteredRaw {
		if a.RiskScore == 0 {
			a.RiskScore = schema.SeverityScore(a.Severity)
		}
		if e.shouldEmit(a) {
			finalAlerts = append(finalAlerts, a)
		} else {
			e.suppressedCount.Add(1)
		}
	}
	return finalAlerts
}

func evaluateLSMEvent(ev schema.SecurityEvent) []schema.Alert {
	decision := ev.Attributes["decision"]
	target := ev.Attributes["target"]

	if decision == "blocked_eperm" {
		return []schema.Alert{{
			RuleID:      "LSM-001",
			RuleName:    "Kernel BPF LSM Policy Enforced (-EPERM)",
			Severity:    "high",
			RiskScore:   85,
			Description: fmt.Sprintf("Kernel blocked %s by %q (PID=%d, UID=%d) on target %q", ev.EventType, ev.ProcessName, ev.PID, ev.UID, target),
			Event:       ev,
		}}
	}

	return []schema.Alert{{
		RuleID:      "LSM-002",
		RuleName:    "BPF LSM Policy Match (Observe Mode)",
		Severity:    "medium",
		RiskScore:   45,
		Description: fmt.Sprintf("Kernel observed %s by %q (PID=%d, UID=%d) on target %q (allowed in observe mode)", ev.EventType, ev.ProcessName, ev.PID, ev.UID, target),
		Event:       ev,
	}}
}

func evaluateXDPEvent(ev schema.SecurityEvent) []schema.Alert {
	srcIP := ev.Attributes["src_ip"]
	proto := ev.Attributes["protocol"]
	decision := ev.Attributes["decision"]
	reason := ev.Attributes["reason"]
	pps := ev.Attributes["pps_observed"]
	iface := ev.Attributes["interface"]

	switch reason {
	case "ip_denylist":
		return []schema.Alert{{
			RuleID:      "XDP-001",
			RuleName:    "XDP Denylisted Source IP Ingress",
			Severity:    "high",
			RiskScore:   85,
			Description: fmt.Sprintf("XDP [%s] on %s matched denylisted IP %s (%s) -> decision=%s", ev.Attributes["attach_mode"], iface, srcIP, proto, decision),
			Event:       ev,
		}}
	case "rate_limit_exceeded":
		return []schema.Alert{{
			RuleID:      "XDP-002",
			RuleName:    "XDP DDoS Packet Flood Rate-Limit Triggered",
			Severity:    "high",
			RiskScore:   85,
			Description: fmt.Sprintf("XDP [%s] on %s detected %s pps from %s (%s) -> decision=%s", ev.Attributes["attach_mode"], iface, pps, srcIP, proto, decision),
			Event:       ev,
		}}
	case "protocol_filtered":
		return []schema.Alert{{
			RuleID:      "XDP-003",
			RuleName:    "XDP Disallowed Protocol Ingress",
			Severity:    "medium",
			RiskScore:   55,
			Description: fmt.Sprintf("XDP [%s] on %s filtered %s packet from %s -> decision=%s", ev.Attributes["attach_mode"], iface, proto, srcIP, decision),
			Event:       ev,
		}}
	default:
		return nil
	}
}

func evaluateCrashGuardEvent(ev schema.SecurityEvent) []schema.Alert {
	switch ev.EventType {
	case "psi_memory_pressure", "psi_cpu_pressure":
		return []schema.Alert{{
			RuleID:      "SYS-001",
			RuleName:    "Kernel PSI Resource Stall Pressure",
			Severity:    ev.Severity,
			RiskScore:   75,
			Description: fmt.Sprintf("Kernel PSI %s stall detected (some_avg10=%s%%, full_avg10=%s%%)", ev.Attributes["resource"], ev.Attributes["some_avg10"], ev.Attributes["full_avg10"]),
			Event:       ev,
		}}
	case "process_resource_spike":
		return []schema.Alert{{
			RuleID:      "SYS-002",
			RuleName:    "Runaway Process Resource Spike (Crash Prevention)",
			Severity:    "high",
			RiskScore:   85,
			Description: fmt.Sprintf("Process %q (PID=%d) exceeded resource guardrail: %s", ev.ProcessName, ev.PID, ev.Attributes["reason"]),
			Event:       ev,
		}}
	default:
		return nil
	}
}

func (e *CorrelationEngine) shouldEmit(a schema.Alert) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := a.Event.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}

	scopeKey := fmt.Sprintf("%d", a.Event.PID)
	if a.Event.Module == "xdp" {
		scopeKey = a.Event.Attributes["src_ip"]
	} else if a.RuleID == "SYS-001" {
		scopeKey = a.Event.Attributes["resource"]
	}

	key := fmt.Sprintf("%s:%s", a.RuleID, scopeKey)
	if last, ok := e.recentAlerts[key]; ok && now.Sub(last) < e.dedupWindow {
		return false
	}
	e.recentAlerts[key] = now

	if len(e.recentAlerts) > 4096 {
		for k, ts := range e.recentAlerts {
			if now.Sub(ts) >= e.dedupWindow {
				delete(e.recentAlerts, k)
			}
		}
	}
	return true
}

func (e *CorrelationEngine) getOrCreatePID(pid uint32) *pidContext {
	ctx, ok := e.pidState[pid]
	if !ok {
		ctx = &pidContext{}
		e.pidState[pid] = ctx
	}
	return ctx
}

func (e *CorrelationEngine) correlate(ev schema.SecurityEvent, baseAlerts []schema.Alert) []schema.Alert {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := ev.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var out []schema.Alert
	ctx := e.getOrCreatePID(ev.PID)

	for _, a := range baseAlerts {
		switch a.RuleID {
		case "NET-001", "NET-002":
			ctx.lastSuspiciousNet = now
			ctx.netTarget = fmt.Sprintf("%s:%s", ev.Attributes["dst_ip"], ev.Attributes["dst_port"])
		case "PROC-001":
			pCtx := e.getOrCreatePID(ev.PPID)
			pCtx.lastShellSpawn = now
			pCtx.shellName = ev.ProcessName
			if !pCtx.lastSuspiciousNet.IsZero() && now.Sub(pCtx.lastSuspiciousNet) <= e.corrWindow {
				out = append(out, schema.Alert{
					RuleID:      "CORR-001",
					RuleName:    "Reverse Shell Kill-Chain Correlated",
					Severity:    "critical",
					RiskScore:   95,
					Description: fmt.Sprintf("Process %q (PID=%d) connected to %s and spawned shell %q (PID=%d)", ev.ParentName, ev.PPID, pCtx.netTarget, ev.ProcessName, ev.PID),
					Event:       ev,
				})
			}
		case "FS-003":
			ctx.lastFSBurst = now
		case "FS-002":
			ctx.lastSuspRename = now
		}
	}

	if ev.Module == "network" && !ctx.lastSuspiciousNet.IsZero() {
		if !ctx.lastShellSpawn.IsZero() && now.Sub(ctx.lastShellSpawn) <= e.corrWindow {
			out = append(out, schema.Alert{
				RuleID:      "CORR-001",
				RuleName:    "Reverse Shell Kill-Chain Correlated",
				Severity:    "critical",
				RiskScore:   95,
				Description: fmt.Sprintf("Process %q (PID=%d) spawned shell %q and initiated outbound connection to %s", ev.ProcessName, ev.PID, ctx.shellName, ctx.netTarget),
				Event:       ev,
			})
		} else if ev.ProcessName == "sh" || ev.ProcessName == "bash" || ev.ProcessName == "zsh" || ev.ProcessName == "dash" {
			out = append(out, schema.Alert{
				RuleID:      "CORR-001",
				RuleName:    "Interactive Shell Outbound Network Session",
				Severity:    "critical",
				RiskScore:   95,
				Description: fmt.Sprintf("Interactive shell %q (PID=%d, UID=%d) established outbound connection to %s", ev.ProcessName, ev.PID, ev.UID, ctx.netTarget),
				Event:       ev,
			})
		}
	}

	if ev.Module == "filesystem" && ev.EventType == "fs_open_write" {
		path := ev.Attributes["path"]
		if isTempPath(path) {
			e.tempWrittenFiles[path] = now
		}
	} else if ev.Module == "process" && ev.EventType == "process_exec" && isTempPath(ev.Executable) {
		if writtenAt, ok := e.tempWrittenFiles[ev.Executable]; ok && now.Sub(writtenAt) <= e.corrWindow {
			delete(e.tempWrittenFiles, ev.Executable)
			sev, score, note := "critical", 95, ""
			if ev.UID >= 1000 && detector.IsBuildToolchain(ev.ParentName) {
				sev, score, note = "low", 20, fmt.Sprintf(" [build tool %q: downgraded]", ev.ParentName)
			}
			out = append(out, schema.Alert{
				RuleID:      "CORR-002",
				RuleName:    "Dropper Write-Then-Execute Chain",
				Severity:    sev,
				RiskScore:   score,
				Description: fmt.Sprintf("Temporary payload %q was written and executed within %s by PID=%d (%s)%s", ev.Executable, now.Sub(writtenAt).Round(time.Millisecond), ev.PID, ev.ProcessName, note),
				Event:       ev,
			})
		}
	}

	if !ctx.lastFSBurst.IsZero() && !ctx.lastSuspRename.IsZero() &&
		now.Sub(ctx.lastFSBurst) <= e.corrWindow && now.Sub(ctx.lastSuspRename) <= e.corrWindow {
		out = append(out, schema.Alert{
			RuleID:      "CORR-003",
			RuleName:    "Multi-Stage Ransomware Behavior Confirmed",
			Severity:    "critical",
			RiskScore:   98,
			Description: fmt.Sprintf("Process %q (PID=%d, UID=%d) exhibited both rapid file burst and encryption extension renames", ev.ProcessName, ev.PID, ev.UID),
			Event:       ev,
		})
	}

	if len(e.tempWrittenFiles) > 1024 {
		for p, ts := range e.tempWrittenFiles {
			if now.Sub(ts) > e.corrWindow {
				delete(e.tempWrittenFiles, p)
			}
		}
	}

	return out
}

func isTempPath(p string) bool {
	return strings.HasPrefix(p, "/tmp/") ||
		strings.HasPrefix(p, "/dev/shm/") ||
		strings.HasPrefix(p, "/var/tmp/")
}
