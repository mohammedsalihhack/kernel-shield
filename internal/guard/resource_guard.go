package guard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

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

	// Sustain = consecutive 1s samples a process must stay above a limit before it is
	// reported/frozen (0 -> default 5). Avoids acting on short legitimate spikes.
	Sustain int
	// CPUSustain = consecutive samples a process must stay above the CPU limit (0 -> default 30).
	// Compilers, compressors and encoders legitimately pin a core for several seconds; a runaway
	// is a process that does it for a long time. Memory growth is judged with the shorter Sustain.
	CPUSustain int
	// ExtraAllow = additional process names (comm) that are never acted on.
	ExtraAllow []string
	// TrustedExePrefixes = directories an allow-listed binary must live in (default: system dirs).
	TrustedExePrefixes []string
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

	strikes     map[uint32]int    // consecutive over-limit samples (memory)
	cpuStrikes  map[uint32]int    // consecutive over-limit samples (CPU)
	startTimes  map[uint32]uint64 // /proc/<pid>/stat starttime seen at scan (identity check)
	frozenStart map[uint32]uint64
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

	if cfg.Sustain <= 0 {
		cfg.Sustain = 5
	}
	if cfg.CPUSustain <= 0 {
		cfg.CPUSustain = 30
	}
	if len(cfg.TrustedExePrefixes) == 0 {
		cfg.TrustedExePrefixes = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/var/lib/snapd/"}
	}

	g := &ResourceGuard{
		cfg:           cfg,
		strikes:       make(map[uint32]int),
		cpuStrikes:    make(map[uint32]int),
		startTimes:    make(map[uint32]uint64),
		frozenStart:   make(map[uint32]uint64),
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
			// Ubuntu / GNOME desktop (the previous list only covered Kali / XFCE / firefox-esr)
			"gnome-shell": true, "gnome-session-b": true, "gnome-terminal-": true, "Xwayland": true,
			"firefox": true, "Web Content": true, "chrome": true, "chromium": true,
			"snapd": true, "dbus-daemon": true, "pipewire": true, "pulseaudio": true,
			"sshd": true, "cron": true, "NetworkManager": true, "systemd-journal": true,
			// legitimate CPU-heavy tools
			"compile": true, "link": true, "cgo": true, "asm": true, "cc1": true, "cc1plus": true,
			"gcc": true, "g++": true, "ld": true, "collect2": true, "rustc": true, "cargo": true,
			"dpkg-deb": true, "xz": true, "gzip": true, "bzip2": true, "zstd": true, "ffmpeg": true,
		},
	}
	for _, n := range cfg.ExtraAllow {
		if n = strings.TrimSpace(n); n != "" {
			g.allowlisted[n] = true
		}
	}
	return g
}

// exePath returns where /proc/<pid>/exe points ("" if unreadable, e.g. kernel threads).
func (g *ResourceGuard) exePath(pid uint32) string {
	p, err := os.Readlink(filepath.Join(g.cfg.ProcBaseDir, strconv.FormatUint(uint64(pid), 10), "exe"))
	if err != nil {
		return ""
	}
	return p
}

// isTrusted reports whether the process is allow-listed by name AND runs a binary from a
// trusted system directory. A process that merely renames itself (prctl PR_SET_NAME, or a copy
// called "bash" in /tmp or $HOME) does NOT inherit the exemption.
func (g *ResourceGuard) isTrusted(pid uint32, comm string) bool {
	if !g.allowlisted[comm] {
		return false
	}
	exe := g.exePath(pid)
	if exe == "" || strings.HasSuffix(exe, " (deleted)") {
		return false
	}
	for _, pfx := range g.cfg.TrustedExePrefixes {
		if strings.HasPrefix(exe, pfx) {
			return true
		}
	}
	return false
}

// parseProcStatStart returns field 22 (starttime, clock ticks since boot) of /proc/<pid>/stat.
func parseProcStatStart(raw string) (uint64, bool) {
	i := strings.LastIndexByte(raw, ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(raw[i+1:])
	if len(f) < 20 { // field 22 overall == index 19 after ")" (field 3 is index 0)
		return 0, false
	}
	v, err := strconv.ParseUint(f[19], 10, 64)
	return v, err == nil
}

func (g *ResourceGuard) readStartTime(pid uint32) (uint64, bool) {
	b, err := os.ReadFile(filepath.Join(g.cfg.ProcBaseDir, strconv.FormatUint(uint64(pid), 10), "stat"))
	if err != nil {
		return 0, false
	}
	return parseProcStatStart(string(b))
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
	nextStrikes := make(map[uint32]int, len(g.strikes))
	nextCPU := make(map[uint32]int, len(g.cpuStrikes))
	nextStarts := make(map[uint32]uint64, len(entries))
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
		if st, ok := parseProcStatStart(string(statBytes)); ok {
			nextStarts[pid] = st
		}

		if g.isTrusted(pid, comm) {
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

		memOver := rssMB >= g.cfg.MemLimitMB
		cpuOver := cpuPct >= g.cfg.CPULimitPct
		if !alreadyFrozen && (memOver || cpuOver) {
			g.mu.Lock()
			ms, cs := g.strikes[pid], g.cpuStrikes[pid]
			g.mu.Unlock()
			if memOver {
				ms++
				nextStrikes[pid] = ms
			}
			if cpuOver {
				cs++
				nextCPU[pid] = cs
			}
			if !((memOver && ms%g.cfg.Sustain == 0) || (cpuOver && cs%g.cfg.CPUSustain == 0)) {
				continue // over a limit, but not for long enough yet
			}
			reason := fmt.Sprintf("rss=%dMB (limit=%dMB, sustained %d samples), cpu=%.1f%% (limit=%.1f%%, sustained %d samples)",
				rssMB, g.cfg.MemLimitMB, ms, cpuPct, g.cfg.CPULimitPct, cs)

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
	g.strikes = nextStrikes
	g.cpuStrikes = nextCPU
	g.startTimes = nextStarts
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
	if pid <= 100 || pid == uint32(os.Getpid()) || g.isTrusted(pid, comm) {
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

	// Pin the process with a pidfd FIRST, then verify it is still the process that was measured.
	// While the pidfd is open the PID cannot be recycled, so the signal cannot hit a stranger.
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return false, fmt.Errorf("pidfd_open(%d): %w", pid, err)
	}
	defer unix.Close(fd)

	want, seen := g.startTimes[pid]
	cur, ok := g.readStartTime(pid)
	if !seen || !ok || cur != want {
		return false, errors.New("process identity changed since it was measured (PID reuse?) - refusing to signal")
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGSTOP, nil, 0); err != nil {
		return false, err
	}
	g.frozenPIDs[pid] = reason
	g.frozenStart[pid] = cur
	return true, nil
}

func (g *ResourceGuard) UnfreezePID(pid uint32) error {
	g.mu.Lock()
	want, had := g.frozenStart[pid]
	delete(g.frozenPIDs, pid)
	delete(g.frozenStart, pid)
	g.mu.Unlock()

	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return nil // already gone
		}
		return err
	}
	defer unix.Close(fd)
	if had {
		if cur, ok := g.readStartTime(pid); !ok || cur != want {
			return errors.New("process identity changed - not sending SIGCONT")
		}
	}
	return unix.PidfdSendSignal(fd, unix.SIGCONT, nil, 0)
}
