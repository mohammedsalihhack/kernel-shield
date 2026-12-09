package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf/rlimit"

	"github.com/salih/kernel-shield/internal/api"
	"github.com/salih/kernel-shield/internal/collector"
	"github.com/salih/kernel-shield/internal/engine"
	"github.com/salih/kernel-shield/internal/guard"
	"github.com/salih/kernel-shield/internal/notify"
	"github.com/salih/kernel-shield/internal/policy"
	"github.com/salih/kernel-shield/internal/schema"
	"github.com/salih/kernel-shield/internal/storage"
)

const (
	eventQueueSize   = 2048
	dbBatchMax       = 100
	maxEventAge      = 24 * time.Hour
	maxEventRows     = 50000
	runtimeTokenPath = "/run/kernelshield.token"
)

type agentController struct {
	hostID     string
	kernelVer  string
	repo       storage.Repository
	procCol    *collector.ProcessCollector
	fsCol      *collector.FSCollector
	netCol     *collector.NetCollector
	lsmCol     *collector.LSMCollector
	xdpCol     *collector.XDPCollector
	xdpPPS     uint32
	xdpICMP    uint32
	crashGuard *guard.ResourceGuard
}

// audit writes an audit record and reports (instead of silently dropping) any failure.
func (c *agentController) audit(ctx context.Context, e storage.AuditEntry) {
	if c.repo == nil {
		return
	}
	if err := c.repo.RecordAudit(ctx, e); err != nil {
		log.Printf("[AUDIT-ERR] failed to persist audit record action=%s target=%s: %v", e.Action, e.TargetID, err)
	}
}

func (c *agentController) HostID() string           { return c.hostID }
func (c *agentController) KernelVersion() string    { return c.kernelVer }
func (c *agentController) CurrentMode() policy.Mode { return c.lsmCol.PolicyMgr.GetMode() }

func (c *agentController) SetGlobalMode(ctx context.Context, mode policy.Mode, actor string) error {
	if err := c.lsmCol.PolicyMgr.SetMode(mode); err != nil {
		return err
	}
	if c.xdpCol != nil {
		_ = c.xdpCol.Configure(mode, c.xdpPPS, c.xdpICMP)
	}
	c.crashGuard.SetEnforce(mode == policy.ModeEnforce)
	if c.repo != nil {
		_ = c.repo.UpdatePoliciesMode(ctx, string(mode), actor)
	}
	return nil
}

func (c *agentController) ProtectPath(ctx context.Context, path, actor string) error {
	// Never create directories as root on behalf of an API caller: the path must already exist.
	if !filepath.IsAbs(path) {
		return fmt.Errorf("path must be absolute")
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("path %q does not exist: create it first (KernelShield no longer creates directories as root)", path)
	}
	if err := c.lsmCol.PolicyMgr.ProtectPath(path); err != nil {
		return err
	}
	if c.repo != nil {
		c.audit(ctx, storage.AuditEntry{
			Actor:      actor,
			Action:     "protect_path_added",
			TargetType: "filesystem",
			TargetID:   path,
			Outcome:    "success",
		})
	}
	return nil
}

func (c *agentController) BlockExec(ctx context.Context, name, actor string) error {
	if err := c.lsmCol.PolicyMgr.BlockExecutableName(name); err != nil {
		return err
	}
	if c.repo != nil {
		c.audit(ctx, storage.AuditEntry{
			Actor:      actor,
			Action:     "block_exec_added",
			TargetType: "process",
			TargetID:   name,
			Outcome:    "success",
		})
	}
	return nil
}

func (c *agentController) ReleasePID(ctx context.Context, pid uint32, actor string) error {
	_ = c.lsmCol.PolicyMgr.UnquarantinePID(pid)
	_ = c.crashGuard.UnfreezePID(pid)
	if c.repo != nil {
		c.audit(ctx, storage.AuditEntry{
			Actor:      actor,
			Action:     "pid_released",
			TargetType: "process",
			TargetID:   fmt.Sprintf("%d", pid),
			Outcome:    "success",
		})
	}
	return nil
}

func (c *agentController) ProtectedPaths() []string { return c.lsmCol.PolicyMgr.ListProtectedPaths() }
func (c *agentController) BlockedExecs() []string   { return c.lsmCol.PolicyMgr.ListBlockedExecs() }

func (c *agentController) ContainedPIDs() []api.ContainedPIDInfo {
	var out []api.ContainedPIDInfo
	for pid, reason := range c.lsmCol.PolicyMgr.ListQuarantinedPIDs() {
		out = append(out, api.ContainedPIDInfo{PID: pid, Source: "bpf_lsm_quarantine", Reason: reason})
	}
	for pid, reason := range c.crashGuard.ListFrozenPIDs() {
		out = append(out, api.ContainedPIDInfo{PID: pid, Source: "crash_guard_freeze", Reason: reason})
	}
	return out
}

func (c *agentController) LiveModules() []storage.ModuleHealth {
	curMode := string(c.CurrentMode())
	ps := c.procCol.Stats()
	fs := c.fsCol.Stats()
	ns := c.netCol.Stats()
	ls := c.lsmCol.Stats()

	mods := []storage.ModuleHealth{
		{ModuleName: "process", Available: true, Mode: "observe", Processed: ps.Processed, KernelDrops: ps.KernelDrops, QueueDrops: ps.UserspaceDrops},
		{ModuleName: "filesystem", Available: true, Mode: "observe", Processed: fs.Processed, KernelDrops: fs.KernelDrops, QueueDrops: fs.UserspaceDrops},
		{ModuleName: "network", Available: true, Mode: "observe", Processed: ns.Processed, KernelDrops: ns.KernelDrops, QueueDrops: ns.UserspaceDrops},
		{ModuleName: "lsm", Available: true, Mode: curMode, Processed: ls.Processed, KernelDrops: ls.KernelDrops, QueueDrops: ls.UserspaceDrops},
		{ModuleName: "crashguard", Available: true, Mode: curMode},
	}
	if c.xdpCol != nil {
		xs := c.xdpCol.Stats()
		mods = append(mods, storage.ModuleHealth{
			ModuleName: "xdp", Available: true, Mode: curMode,
			Processed: xs.Processed, KernelDrops: xs.KernelDrops, QueueDrops: xs.UserspaceDrops,
		})
	} else {
		mods = append(mods, storage.ModuleHealth{ModuleName: "xdp", Available: false, Mode: "standby"})
	}
	return mods
}

func resolveAPIToken(flagVal string) (token string, generated bool) {
	if t := strings.TrimSpace(flagVal); t != "" {
		return t, false
	}
	if t := strings.TrimSpace(os.Getenv("KS_API_TOKEN")); t != "" {
		return t, false
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		log.Fatalf("generate API token failed: %v", err)
	}
	return hex.EncodeToString(buf), true
}

func main() {
	showAll := flag.Bool("show-all", false, "Show all raw events including noisy background activity")
	modeFlag := flag.String("mode", "observe", "Policy enforcement mode: observe | alert | enforce (default: observe)")
	apiAddr := flag.String("api-addr", "127.0.0.1:8080", "HTTP REST API & Web UI listen address")
	apiTokenFlag := flag.String("api-token", "", "Bearer token protecting POST endpoints (defaults to KS_API_TOKEN or auto-generated)")
	xdpIface := flag.String("xdp-iface", "ks-xdp0", "Interface to attach XDP filter (skipped gracefully if absent)")
	xdpPPS := flag.Uint("xdp-pps", 25, "XDP per-source-IP packets-per-second rate threshold")
	xdpBlockIP := flag.String("xdp-block-ip", "", "Optional IPv4 address to add to XDP denylist")
	xdpBlockICMP := flag.Bool("xdp-block-icmp", false, "Filter ICMP protocol packets via XDP")
	memLimitMB := flag.Uint64("mem-limit-mb", 400, "CrashGuard per-process RSS memory threshold in MB")
	cpuLimitPct := flag.Float64("cpu-limit-pct", 90.0, "CrashGuard per-process CPU spike threshold in percent")
	logEvents := flag.Bool("log-events", false, "print every event to stdout/journal (very verbose; alerts and stats are always printed)")
	guardSustain := flag.Int("crashguard-sustain", 5, "CrashGuard: consecutive 1s samples above a limit before acting")
	guardCPUSustain := flag.Int("crashguard-cpu-sustain", 30, "CrashGuard: consecutive 1s samples above the CPU limit before acting (memory uses -crashguard-sustain)")
	guardAllow := flag.String("crashguard-allow", "", "CrashGuard: extra comma-separated process names that are never frozen")
	desktopNotify := flag.Bool("desktop-notify", true, "Send Linux desktop popup notifications on high/critical alerts")
	notifyUser := flag.String("notify-user", "", "Desktop username for popup notifications (auto-detected if empty)")
	flag.Parse()

	desiredMode, err := policy.ParseMode(*modeFlag)
	if err != nil {
		log.Fatalf("invalid -mode flag: %v", err)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("rlimit.RemoveMemlock failed: %v", err)
	}

	apiToken, wasGenerated := resolveAPIToken(*apiTokenFlag)
	if err := os.WriteFile(runtimeTokenPath, []byte(apiToken+"\n"), 0o600); err != nil {
		log.Printf("[WARN] could not write %s: %v", runtimeTokenPath, err)
	}
	defer func() { _ = os.Remove(runtimeTokenPath) }()

	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown-host"
	}
	kernelVer := readKernelVersion()

	dsn := strings.TrimSpace(os.Getenv("KS_DB_DSN"))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var repo storage.Repository
	var pgRepo *storage.PostgresRepo
	// err declared above
	if dsn == "" {
		log.Printf("[WARN] KS_DB_DSN is not set — running in MEMORY-ONLY mode (events/alerts/audit are lost on restart). Run: sudo kernelshield-setup")
		err = errors.New("no database configured")
	} else {
		pgRepo, err = storage.NewPostgresRepo(ctx, dsn)
	}
	if err != nil {
		if dsn != "" {
			log.Printf("[WARN] PostgreSQL unavailable (%v) — continuing in memory-only mode. Run: sudo kernelshield-doctor", err)
		}
	} else {
		repo = pgRepo
		defer repo.Close()

		_ = repo.UpsertHost(ctx, storage.HostInfo{
			HostID:        hostname,
			Hostname:      hostname,
			OSName:        readOSName(),
			KernelVersion: kernelVer,
			Arch:          runtime.GOARCH,
		})
	}

	// Started while PostgreSQL was down? Do not stay memory-only forever: when the database
	// returns, stop gracefully and let systemd (Restart=always) start us with persistence.
	if repo == nil && dsn != "" {
		go storage.WatchUntilAvailable(ctx, 30*time.Second,
			func(c context.Context) error {
				r, perr := storage.NewPostgresRepo(c, dsn)
				if perr != nil {
					return perr
				}
				return r.Close()
			},
			func() {
				log.Printf("[INFO] PostgreSQL is available again - restarting to enable persistence")
				stop()
			})
	}

	procCol, err := collector.NewProcessCollector(hostname)
	if err != nil {
		log.Fatalf("init process collector failed: %v", err)
	}
	defer procCol.Close()

	fsCol, err := collector.NewFSCollector(hostname)
	if err != nil {
		log.Fatalf("init fs collector failed: %v", err)
	}
	defer fsCol.Close()

	netCol, err := collector.NewNetCollector(hostname)
	if err != nil {
		log.Fatalf("init net collector failed: %v", err)
	}
	defer netCol.Close()

	lsmCol, err := collector.NewLSMCollector(hostname)
	if err != nil {
		log.Fatalf("init lsm collector failed: %v", err)
	}
	defer lsmCol.Close()

	// The demo sandbox (/tmp/ks_protected) is a convenience for the red-team scripts. If it cannot
	// be created or is suspicious, run without it instead of crash-looping the whole agent.
	if sandboxDir, serr := policy.EnsureDefaultTestSandbox(); serr != nil {
		log.Printf("[WARN] demo sandbox disabled: %v", serr)
	} else if perr := lsmCol.PolicyMgr.ProtectPath(sandboxDir); perr != nil {
		log.Printf("[WARN] could not protect demo sandbox %s: %v", sandboxDir, perr)
	}
	if err := lsmCol.PolicyMgr.BlockExecutableName("ks_blocked_bin"); err != nil {
		log.Fatalf("register blocked test binary failed: %v", err)
	}
	if err := lsmCol.PolicyMgr.SetMode(desiredMode); err != nil {
		log.Fatalf("set LSM policy mode failed: %v", err)
	}

	var xdpCol *collector.XDPCollector
	var icmpFlag uint32
	if *xdpBlockICMP {
		icmpFlag = 1
	}
	if *xdpIface != "" {
		xc, xErr := collector.NewXDPCollector(hostname, *xdpIface, desiredMode, uint32(*xdpPPS), *xdpBlockICMP)
		if xErr != nil {
			log.Printf("[INFO] XDP mitigator inactive on %q (%v)", *xdpIface, xErr)
		} else {
			xdpCol = xc
			defer xdpCol.Close()
			if *xdpBlockIP != "" {
				if bErr := xdpCol.BlockIPv4(*xdpBlockIP); bErr != nil {
					log.Printf("[WARN] XDP block-ip %q skipped: %v", *xdpBlockIP, bErr)
				}
			}
			log.Printf("[INFO] XDP mitigator attached to %s (mode=%s, attach=%s, pps_limit=%d)",
				xdpCol.InterfaceName(), desiredMode, xdpCol.AttachMode(), *xdpPPS)
		}
	}

	crashGuard := guard.NewResourceGuard(hostname, guard.Config{
		MemLimitMB:    *memLimitMB,
		CPULimitPct:   *cpuLimitPct,
		Sustain:       *guardSustain,
		CPUSustain:    *guardCPUSustain,
		ExtraAllow:    strings.Split(*guardAllow, ","),
		EnforceFreeze: desiredMode == policy.ModeEnforce,
	})

	desktopNotifier := notify.NewNotifier(*desktopNotify, *notifyUser)

	ctrl := &agentController{
		hostID:     hostname,
		kernelVer:  kernelVer,
		repo:       repo,
		procCol:    procCol,
		fsCol:      fsCol,
		netCol:     netCol,
		lsmCol:     lsmCol,
		xdpCol:     xdpCol,
		xdpPPS:     uint32(*xdpPPS),
		xdpICMP:    icmpFlag,
		crashGuard: crashGuard,
	}

	apiSrv := api.NewServer(*apiAddr, repo, ctrl, apiToken)
	apiSrv.AllowHosts(strings.Split(os.Getenv("KS_ALLOWED_HOSTS"), ",")...)
	go func() {
		if wasGenerated {
			log.Printf("[WEB-UI] SOC Dashboard on http://%s | API token was auto-generated and saved root-only in %s (never logged). Show it with: sudo kernelshield-token", *apiAddr, runtimeTokenPath)
		} else {
			log.Printf("[WEB-UI] SOC Dashboard on http://%s | Bearer Token Auth: ENABLED", *apiAddr)
		}
		if err := apiSrv.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[WEB-UI-ERR] HTTP server error: %v", err)
		}
	}()
	defer func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = apiSrv.Shutdown(shCtx)
		cancel()
	}()

	corrEngine := engine.NewCorrelationEngine()

	eventCh := make(chan schema.SecurityEvent, eventQueueSize)
	collectors := []collector.Collector{procCol, fsCol, netCol, lsmCol}
	if xdpCol != nil {
		collectors = append(collectors, xdpCol)
	}

	var wg sync.WaitGroup
	for _, c := range collectors {
		wg.Add(1)
		go func(col collector.Collector) {
			defer wg.Done()
			if err := col.Start(ctx, eventCh); err != nil {
				log.Printf("[%s] collector error: %v", col.Name(), err)
			}
		}(c)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, ev := range crashGuard.Sample() {
					select {
					case eventCh <- ev:
					default:
					}
				}
			}
		}
	}()

	go func() {
		wg.Wait()
		close(eventCh)
	}()

	log.Printf("KernelShield active | Host: %s | Mode: %s | Dashboard: http://%s | DesktopPopups: %v",
		hostname, strings.ToUpper(string(desiredMode)), *apiAddr, *desktopNotify)
	fmt.Printf("%-11s %-18s %-7s %-5s %-15s %s\n", "MODULE", "TYPE", "PID", "UID", "PROCESS", "DETAIL")
	fmt.Println("----------------------------------------------------------------------------------------")

	statsTicker := time.NewTicker(15 * time.Second)
	defer statsTicker.Stop()

	flushTicker := time.NewTicker(1 * time.Second)
	defer flushTicker.Stop()

	retentionTicker := time.NewTicker(5 * time.Minute)
	defer retentionTicker.Stop()

	var alertCount uint64
	var dbErrors uint64
	batch := make([]schema.SecurityEvent, 0, dbBatchMax)

	flushBatch := func() {
		if repo == nil || len(batch) == 0 {
			batch = batch[:0]
			return
		}
		fCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := repo.InsertEventsBatch(fCtx, batch); err != nil {
			dbErrors++
			log.Printf("[DB-ERR] event batch insert failed: %v", err)
		}
		batch = batch[:0]
	}

	syncHealth := func() {
		if repo == nil {
			return
		}
		hCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, m := range ctrl.LiveModules() {
			_ = repo.UpsertModuleStatus(hCtx, m)
		}
	}

	syncHealth()

	for {
		select {
		case ev, ok := <-eventCh:
			if !ok {
				flushBatch()
				syncHealth()
				printStats("Shutdown complete", repo, procCol, fsCol, netCol, lsmCol, xdpCol, alertCount, corrEngine.SuppressedAlerts(), dbErrors)
				return
			}

			alerts := corrEngine.ProcessEvent(ev)
			for _, a := range alerts {
				alertCount++
				apiSrv.PushLiveAlert(a)
				desktopNotifier.NotifyAlert(a)
				fmt.Printf("[ALERT][%s][score=%d][%s] %s — %s\n",
					a.Severity, a.RiskScore, a.RuleID, a.RuleName, a.Description)
				if repo != nil {
					aCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					if err := repo.InsertAlertWithAudit(aCtx, a); err != nil {
						dbErrors++
						log.Printf("[DB-ERR] alert persist failed: %v", err)
					}
					cancel()
				}

				if a.RuleID == "CORR-003" {
					enforced, qErr := lsmCol.PolicyMgr.QuarantinePID(a.Event.PID, a.Event.ProcessName, a.RuleID)
					if qErr != nil {
						log.Printf("[RESPONSE-SKIP] %v", qErr)
					} else if enforced {
						fmt.Printf("[ENFORCE][QUARANTINE] Kernel write-blocked & frozen (SIGSTOP) PID=%d (%s)\n",
							a.Event.PID, a.Event.ProcessName)
						desktopNotifier.NotifyEnforcement(
							fmt.Sprintf("quarantine-%d", a.Event.PID),
							"KernelShield Ransomware Quarantined",
							fmt.Sprintf("Write-blocked & froze %s (PID %d) in kernel.", a.Event.ProcessName, a.Event.PID),
						)
						apiSrv.PushLiveAudit("response_engine", "pid_quarantined", "process", fmt.Sprintf("%d", a.Event.PID), "enforced", nil)
						if repo != nil {
							qCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
							_ = repo.RecordAudit(qCtx, storage.AuditEntry{
								Actor:      "response_engine",
								Action:     "pid_quarantined",
								TargetType: "process",
								TargetID:   fmt.Sprintf("%d", a.Event.PID),
								Outcome:    "enforced",
								Details:    map[string]any{"process": a.Event.ProcessName, "rule_id": a.RuleID},
							})
							cancel()
						}
					}
				}

				if a.RuleID == "SYS-002" {
					frozen, fErr := crashGuard.FreezeRunawayPID(a.Event.PID, a.Event.ProcessName, a.Description)
					if fErr != nil {
						log.Printf("[CRASHGUARD-SKIP] %v", fErr)
					} else if frozen {
						fmt.Printf("[ENFORCE][CRASHGUARD] Froze runaway process (SIGSTOP) PID=%d (%s)\n",
							a.Event.PID, a.Event.ProcessName)
						desktopNotifier.NotifyEnforcement(
							fmt.Sprintf("freeze-%d", a.Event.PID),
							"KernelShield CrashGuard Triggered",
							fmt.Sprintf("Froze runaway process %s (PID %d) to prevent system freeze.", a.Event.ProcessName, a.Event.PID),
						)
						apiSrv.PushLiveAudit("crash_guard", "runaway_pid_frozen", "process", fmt.Sprintf("%d", a.Event.PID), "enforced", nil)
						if repo != nil {
							cCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
							_ = repo.RecordAudit(cCtx, storage.AuditEntry{
								Actor:      "crash_guard",
								Action:     "runaway_pid_frozen",
								TargetType: "process",
								TargetID:   fmt.Sprintf("%d", a.Event.PID),
								Outcome:    "enforced",
								Details:    map[string]any{"process": a.Event.ProcessName, "reason": a.Description},
							})
							cancel()
						}
					}
				}
			}

			isNoisy := (ev.Module == "process" && (ev.EventType != "process_exec" || corrEngine.ProcDet.IsNoisy(ev))) ||
				(ev.Module == "filesystem" && !corrEngine.FSDet.IsProtectedPath(ev.Attributes["path"]) && len(alerts) == 0) ||
				(ev.Module == "network" && corrEngine.NetDet.IsNoisy(ev) && len(alerts) == 0)

			if !isNoisy || len(alerts) > 0 {
				apiSrv.PushLiveEvent(ev)
				batch = append(batch, ev)
				if len(batch) >= dbBatchMax {
					flushBatch()
				}
			}

			if !*showAll && isNoisy {
				continue
			}

			detail := ev.Executable
			switch ev.Module {
			case "filesystem":
				detail = ev.Attributes["path"]
				if np := ev.Attributes["new_path"]; np != "" {
					detail = fmt.Sprintf("%s -> %s", detail, np)
				}
			case "network":
				detail = fmt.Sprintf("%s -> %s:%s", ev.Attributes["family"], ev.Attributes["dst_ip"], ev.Attributes["dst_port"])
			case "lsm":
				detail = fmt.Sprintf("[%s] target=%s (ino=%s)", ev.Attributes["decision"], ev.Attributes["target"], ev.Attributes["inode"])
			case "xdp":
				detail = fmt.Sprintf("[%s] %s %s -> %s (reason=%s, pps=%s)",
					ev.Attributes["decision"], ev.Attributes["protocol"], ev.Attributes["src_ip"], ev.Attributes["dst_ip"],
					ev.Attributes["reason"], ev.Attributes["pps_observed"])
			case "crashguard":
				detail = ev.Attributes["reason"]
				if detail == "" {
					detail = fmt.Sprintf("resource=%s some_avg10=%s", ev.Attributes["resource"], ev.Attributes["some_avg10"])
				}
			}

			// Enforcement-related events are always logged; the firehose of process/fs/net events is opt-in.
			if *logEvents || ev.Module == "lsm" || ev.Module == "xdp" || ev.Module == "crashguard" {
				fmt.Printf("%-11s %-18s %-7d %-5d %-15s %s\n",
					ev.Module, ev.EventType, ev.PID, ev.UID, ev.ProcessName, detail)
			}

		case <-flushTicker.C:
			flushBatch()

		case <-retentionTicker.C:
			if repo != nil {
				rCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if pruned, err := repo.EnforceRetention(rCtx, maxEventAge, maxEventRows); err == nil && pruned > 0 {
					log.Printf("[RETENTION] pruned %d old events", pruned)
				}
				cancel()
			}

		case <-statsTicker.C:
			flushBatch()
			syncHealth()
			printStats("[STATS]", repo, procCol, fsCol, netCol, lsmCol, xdpCol, alertCount, corrEngine.SuppressedAlerts(), dbErrors)
		}
	}
}

func readOSName() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return "Linux"
}

func readKernelVersion() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func printStats(prefix string, repo storage.Repository, procCol, fsCol, netCol, lsmCol collector.Collector, xdpCol *collector.XDPCollector, alerts, suppressed, dbErrs uint64) {
	ps := procCol.Stats()
	fs := fsCol.Stats()
	ns := netCol.Stats()
	ls := lsmCol.Stats()
	xdpSummary := "xdp=off"
	if xdpCol != nil {
		xs := xdpCol.DetailedStats()
		xdpSummary = fmt.Sprintf("xdp(rx=%d pass=%d drop=%d)", xs.RxTotal, xs.Passed, xs.DropDenylist+xs.DropRateLimit+xs.DropProtocol)
	}
	dbSummary := "db=disabled"
	if repo != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if c, err := repo.Counts(ctx); err == nil {
			dbSummary = fmt.Sprintf("db(events=%d alerts=%d audit=%d err=%d)", c.Events, c.Alerts, c.AuditLogs, dbErrs)
		}
		cancel()
	}
	log.Printf("%s proc=%d fs=%d net=%d lsm=%d %s alerts=%d suppressed=%d %s",
		prefix,
		ps.Processed, fs.Processed, ns.Processed, ls.Processed,
		xdpSummary, alerts, suppressed, dbSummary,
	)
}
