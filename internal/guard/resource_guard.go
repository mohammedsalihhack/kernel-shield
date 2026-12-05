package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

type PSIMetric struct {
	SomeAvg10 float64
	SomeAvg60 float64
	FullAvg10 float64
	FullAvg60 float64
	TotalUs   uint64
}

type PSISnapshot struct {
	CPU    PSIMetric
	Memory PSIMetric
	IO     PSIMetric
}

type Config struct {
	PSIBaseDir    string
	ProcBaseDir   string
	MemLimitMB    uint64
	CPULimitPct   float64
	PSIMemThresh  float64
	PSICPUThresh  float64
	EnforceFreeze bool
}

type ResourceGuard struct {
	cfg            Config
	hostID         string
	mu             sync.Mutex
	prevProcTicks  map[uint32]uint64
	prevSampleTime time.Time
	frozenPIDs     map[uint32]string
	allowlisted    map[string]bool
	ticksPerSec    float64
}

func NewResourceGuard(hostID string, cfg Config) *ResourceGuard {
	if cfg.PSIBaseDir == "" {
		cfg.PSIBaseDir = "/proc/pressure"
	}
	if cfg.ProcBaseDir == "" {
		cfg.ProcBaseDir = "/proc"
	}
	if cfg.MemLimitMB == 0 {
		cfg.MemLimitMB = 400
	}
	if cfg.CPULimitPct <= 0 {
		cfg.CPULimitPct = 85.0
	}
	if cfg.PSIMemThresh <= 0 {
		cfg.PSIMemThresh = 10.0
	}
	if cfg.PSICPUThresh <= 0 {
		cfg.PSICPUThresh = 25.0
	}

	return &ResourceGuard{
		cfg:           cfg,
		hostID:        hostID,
		prevProcTicks: make(map[uint32]uint64),
		frozenPIDs:    make(map[uint32]string),
		ticksPerSec:   100.0,
		allowlisted: map[string]bool{
			"systemd": true, "init": true, "kthreadd": true,
			"postgres": true, "agent": true,
			"zsh": true, "bash": true, "sh": true, "dash": true,
			"Xorg": true, "xfce4-session": true, "xfwm4": true, "xfce4-panel": true,
			"qterminal": true, "code": true,
			"firefox-esr": true, "Isolated Web Co": true, "Privileged Cont": true,
			"file:// Content": true, "WebExtensions": true, "RDD Process": true,
			"Socket Process": true, "Utility Process": true,
			"go": true, "clang": true, "dpkg": true, "apt": true,
		},
	}
}

func (g *ResourceGuard) SetEnforce(enforce bool) {
	g.mu.Lock()
	g.cfg.EnforceFreeze = enforce
	g.mu.Unlock()
}

func (g *ResourceGuard) ListFrozenPIDs() map[uint32]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[uint32]string, len(g.frozenPIDs))
	for k, v := range g.frozenPIDs {
		out[k] = v
	}
	return out
}

func ParsePSIContent(raw string) (PSIMetric, error) {
	var m PSIMetric
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		kind := fields[0]
		for _, kv := range fields[1:] {
			parts := strings.SplitN(kv, "=", 2)
			if len(parts) != 2 {
				continue
			}
			switch parts[0] {
			case "avg10":
				v, _ := strconv.ParseFloat(parts[1], 64)
				if kind == "some" {
					m.SomeAvg10 = v
				} else if kind == "full" {
					m.FullAvg10 = v
				}
			case "avg60":
				v, _ := strconv.ParseFloat(parts[1], 64)
				if kind == "some" {
					m.SomeAvg60 = v
				} else if kind == "full" {
					m.FullAvg60 = v
				}
			case "total":
				if kind == "some" {
					m.TotalUs, _ = strconv.ParseUint(parts[1], 10, 64)
				}
			}
		}
	}
	return m, nil
}

func (g *ResourceGuard) ReadPSI() (PSISnapshot, error) {
	var snap PSISnapshot
	readOne := func(name string) (PSIMetric, error) {
		b, err := os.ReadFile(filepath.Join(g.cfg.PSIBaseDir, name))
		if err != nil {
			return PSIMetric{}, err
		}
		return ParsePSIContent(string(b))
	}

	var err error
	if snap.CPU, err = readOne("cpu"); err != nil {
		return snap, err
	}
	if snap.Memory, err = readOne("memory"); err != nil {
		return snap, err
	}
	if snap.IO, err = readOne("io"); err != nil {
		return snap, err
	}
	return snap, nil
}

func (g *ResourceGuard) Sample() []schema.SecurityEvent {
	now := time.Now().UTC()
	var events []schema.SecurityEvent

	if snap, err := g.ReadPSI(); err == nil {
		if snap.Memory.SomeAvg10 >= g.cfg.PSIMemThresh || snap.Memory.FullAvg10 >= (g.cfg.PSIMemThresh/2) {
			events = append(events, schema.SecurityEvent{
				SchemaVersion: schema.CurrentSchemaVersion,
				Timestamp:     now,
				HostID:        g.hostID,
				Module:        "crashguard",
				EventType:     "psi_memory_pressure",
				ProcessName:   "kernel_psi",
				Severity:      "high",
				Attributes: map[string]string{
					"resource":   "memory",
					"some_avg10": fmt.Sprintf("%.2f", snap.Memory.SomeAvg10),
					"full_avg10": fmt.Sprintf("%.2f", snap.Memory.FullAvg10),
				},
			})
		}
		if snap.CPU.SomeAvg10 >= g.cfg.PSICPUThresh {
			events = append(events, schema.SecurityEvent{
				SchemaVersion: schema.CurrentSchemaVersion,
				Timestamp:     now,
				HostID:        g.hostID,
				Module:        "crashguard",
				EventType:     "psi_cpu_pressure",
				ProcessName:   "kernel_psi",
				Severity:      "medium",
				Attributes: map[string]string{
					"resource":   "cpu",
					"some_avg10": fmt.Sprintf("%.2f", snap.CPU.SomeAvg10),
				},
			})
		}
	}

	events = append(events, g.scanProcesses(now)...)
	return events
}

func (g *ResourceGuard) scanProcesses(now time.Time) []schema.SecurityEvent {
	entries, err := os.ReadDir(g.cfg.ProcBaseDir)
	if err != nil {
		return nil
	}

	g.mu.Lock()
	elapsedSec := now.Sub(g.prevSampleTime).Seconds()
	g.prevSampleTime = now
	g.mu.Unlock()

	selfPID := uint32(os.Getpid())
	pageSize := uint64(os.Getpagesize())
	nextTicks := make(map[uint32]uint64, len(entries))
	var events []schema.SecurityEvent

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(pid64)
		if pid <= 100 || pid == selfPID {
			continue
		}

		statBytes, err := os.ReadFile(filepath.Join(g.cfg.ProcBaseDir, entry.Name(), "stat"))
		if err != nil {
			continue
		}
		comm, ticks, ok := parseProcStat(string(statBytes))
		if !ok {
			continue
		}
		nextTicks[pid] = ticks

		if g.allowlisted[comm] {
			continue
		}

		statmBytes, err := os.ReadFile(filepath.Join(g.cfg.ProcBaseDir, entry.Name(), "statm"))
		if err != nil {
			continue
		}
		statmFields := strings.Fields(string(statmBytes))
		if len(statmFields) < 2 {
			continue
		}
		rssPages, _ := strconv.ParseUint(statmFields[1], 10, 64)
		rssMB := (rssPages * pageSize) / (1024 * 1024)

		var cpuPct float64
		g.mu.Lock()
		prev, hasPrev := g.prevProcTicks[pid]
		_, alreadyFrozen := g.frozenPIDs[pid]
		g.mu.Unlock()

		if hasPrev && elapsedSec > 0.2 && ticks >= prev {
			deltaTicks := float64(ticks - prev)
			cpuPct = (deltaTicks / g.ticksPerSec) / elapsedSec * 100.0
		}

		if !alreadyFrozen && (rssMB >= g.cfg.MemLimitMB || cpuPct >= g.cfg.CPULimitPct) {
			reason := fmt.Sprintf("rss=%dMB (limit=%dMB), cpu=%.1f%% (limit=%.1f%%)",
				rssMB, g.cfg.MemLimitMB, cpuPct, g.cfg.CPULimitPct)

			events = append(events, schema.SecurityEvent{
				SchemaVersion: schema.CurrentSchemaVersion,
				Timestamp:     now,
				HostID:        g.hostID,
				Module:        "crashguard",
				EventType:     "process_resource_spike",
				PID:           pid,
				ProcessName:   comm,
				Severity:      "high",
				Attributes: map[string]string{
					"rss_mb":  strconv.FormatUint(rssMB, 10),
					"cpu_pct": fmt.Sprintf("%.1f", cpuPct),
					"reason":  reason,
				},
			})
		}
	}

	g.mu.Lock()
	g.prevProcTicks = nextTicks
	g.mu.Unlock()

	return events
}

func parseProcStat(raw string) (comm string, totalTicks uint64, ok bool) {
	lParen := strings.IndexByte(raw, '(')
	rParen := strings.LastIndexByte(raw, ')')
	if lParen == -1 || rParen <= lParen+1 || rParen+2 >= len(raw) {
		return "", 0, false
	}
	comm = raw[lParen+1 : rParen]
	rest := strings.Fields(raw[rParen+2:])
	if len(rest) < 13 {
		return "", 0, false
	}
	utime, err1 := strconv.ParseUint(rest[11], 10, 64)
	stime, err2 := strconv.ParseUint(rest[12], 10, 64)
	if err1 != nil || err2 != nil {
		return "", 0, false
	}
	return comm, utime + stime, true
}

func (g *ResourceGuard) FreezeRunawayPID(pid uint32, comm, reason string) (bool, error) {
	if pid <= 100 || pid == uint32(os.Getpid()) || g.allowlisted[comm] {
		return false, fmt.Errorf("refusing to freeze protected process %q (PID=%d)", comm, pid)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if _, exists := g.frozenPIDs[pid]; exists {
		return false, nil
	}
	if !g.cfg.EnforceFreeze {
		return false, nil
	}

	if err := syscall.Kill(int(pid), syscall.SIGSTOP); err != nil {
		return false, err
	}
	g.frozenPIDs[pid] = reason
	return true, nil
}

func (g *ResourceGuard) UnfreezePID(pid uint32) error {
	g.mu.Lock()
	delete(g.frozenPIDs, pid)
	g.mu.Unlock()
	return syscall.Kill(int(pid), syscall.SIGCONT)
}
