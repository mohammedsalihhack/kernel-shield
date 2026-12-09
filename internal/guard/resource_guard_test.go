package guard

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestParsePSIContent(t *testing.T) {
	sample := "some avg10=14.25 avg60=6.10 avg300=1.05 total=987654\nfull avg10=5.50 avg60=2.00 avg300=0.40 total=123456\n"
	m, err := ParsePSIContent(sample)
	if err != nil {
		t.Fatalf("ParsePSIContent failed: %v", err)
	}
	if m.SomeAvg10 != 14.25 || m.FullAvg10 != 5.50 || m.TotalUs != 987654 {
		t.Fatalf("unexpected PSI parse result: %+v", m)
	}
}

func TestPSIMemoryPressureDetection(t *testing.T) {
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "cpu"), []byte("some avg10=0.10 avg60=0.05 avg300=0.01 total=10\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "memory"), []byte("some avg10=18.00 avg60=5.00 avg300=1.00 total=20\nfull avg10=6.00 avg60=1.00 avg300=0.20 total=5\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "io"), []byte("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"), 0o644)

	rg := NewResourceGuard("kali", Config{
		PSIBaseDir:   tmp,
		ProcBaseDir:  filepath.Join(tmp, "nonexistent_proc"),
		PSIMemThresh: 10.0,
	})

	events := rg.Sample()
	if len(events) != 1 || events[0].EventType != "psi_memory_pressure" {
		t.Fatalf("expected psi_memory_pressure event, got %+v", events)
	}
}

func TestFreezeSafetyGuardrails(t *testing.T) {
	rg := NewResourceGuard("kali", Config{EnforceFreeze: true})
	if _, err := rg.FreezeRunawayPID(1, "systemd", "test"); err == nil {
		t.Fatal("expected error freezing systemd PID 1")
	}
	if _, err := rg.FreezeRunawayPID(5555, "postgres", "test"); err == nil {
		t.Fatal("expected error freezing allowlisted postgres")
	}
}

// ---- hardening tests (sustained window, trusted-exe allowlist, PID identity) ----

func writeFakeProc(t *testing.T, root string, pid int, comm string, rssMB uint64, start uint64) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := make([]string, 50)
	for i := range f {
		f[i] = "0"
	}
	f[0] = "S"
	f[19] = strconv.FormatUint(start, 10) // field 22 starttime
	stat := strconv.Itoa(pid) + " (" + comm + ") " + strings.Join(f, " ")
	_ = os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644)
	pages := rssMB * 1024 * 1024 / uint64(os.Getpagesize())
	_ = os.WriteFile(filepath.Join(dir, "statm"), []byte("1000 "+strconv.FormatUint(pages, 10)+" 0 0 0 0 0\n"), 0o644)
}

func TestParseProcStatStart(t *testing.T) {
	root := t.TempDir()
	writeFakeProc(t, root, 321, "my (weird) name", 1, 987654)
	b, _ := os.ReadFile(filepath.Join(root, "321", "stat"))
	if v, ok := parseProcStatStart(string(b)); !ok || v != 987654 {
		t.Fatalf("starttime = %d ok=%v, want 987654", v, ok)
	}
	if _, ok := parseProcStatStart("garbage"); ok {
		t.Fatal("garbage must not parse")
	}
}

func TestSustainedWindowBeforeAlert(t *testing.T) {
	root := t.TempDir()
	writeFakeProc(t, root, 4242, "hog", 500, 1000)
	rg := NewResourceGuard("h", Config{ProcBaseDir: root, PSIBaseDir: filepath.Join(root, "x"), MemLimitMB: 400, Sustain: 3})
	for i := 1; i <= 2; i++ {
		if ev := rg.scanProcesses(time.Now()); len(ev) != 0 {
			t.Fatalf("sample %d produced %d events, want 0 (not sustained yet)", i, len(ev))
		}
	}
	if ev := rg.scanProcesses(time.Now()); len(ev) != 1 || ev[0].PID != 4242 {
		t.Fatalf("3rd sustained sample: got %+v, want 1 event for PID 4242", ev)
	}
	// a spike that ends resets the counter
	writeFakeProc(t, root, 4242, "hog", 10, 1000)
	rg.scanProcesses(time.Now())
	writeFakeProc(t, root, 4242, "hog", 500, 1000)
	if ev := rg.scanProcesses(time.Now()); len(ev) != 0 {
		t.Fatal("counter must reset after the process dropped below the limit")
	}
}

func TestAllowlistNeedsTrustedExecutable(t *testing.T) {
	root := t.TempDir()
	writeFakeProc(t, root, 5001, "firefox", 900, 1) // real browser
	writeFakeProc(t, root, 5002, "firefox", 900, 1) // impostor
	_ = os.Symlink("/usr/lib/firefox/firefox", filepath.Join(root, "5001", "exe"))
	_ = os.Symlink("/tmp/.hidden/firefox", filepath.Join(root, "5002", "exe"))
	rg := NewResourceGuard("h", Config{ProcBaseDir: root, PSIBaseDir: filepath.Join(root, "x"), MemLimitMB: 400, Sustain: 1})
	ev := rg.scanProcesses(time.Now())
	if len(ev) != 1 || ev[0].PID != 5002 {
		t.Fatalf("want only the impostor (5002) reported, got %+v", ev)
	}
	if !rg.isTrusted(5001, "firefox") || rg.isTrusted(5002, "firefox") {
		t.Fatal("isTrusted must depend on the executable location, not only the name")
	}
}

func TestExtraAllowFromConfig(t *testing.T) {
	rg := NewResourceGuard("h", Config{ExtraAllow: []string{" myapp ", ""}})
	if !rg.allowlisted["myapp"] {
		t.Fatal("ExtraAllow entry missing")
	}
}

func TestFreezeRefusesWhenPIDIdentityChanged(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start sleep:", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	pid := uint32(cmd.Process.Pid)

	rg := NewResourceGuard("h", Config{EnforceFreeze: true})
	if _, err := unix.PidfdOpen(int(pid), 0); errors.Is(err, unix.ENOSYS) {
		t.Skip("pidfd_open not supported on this kernel")
	}
	cur, ok := rg.readStartTime(pid)
	if !ok {
		t.Fatal("cannot read start time")
	}

	// 1) recorded identity does not match -> must refuse and NOT stop the process
	rg.startTimes[pid] = cur + 1
	if froze, err := rg.FreezeRunawayPID(pid, "sleep", "t"); froze || err == nil {
		t.Fatalf("expected refusal on identity mismatch, got froze=%v err=%v", froze, err)
	}
	if state := procState(t, pid); state == 'T' {
		t.Fatal("process was stopped despite identity mismatch")
	}

	// 2) matching identity -> frozen, then released
	rg.startTimes[pid] = cur
	if froze, err := rg.FreezeRunawayPID(pid, "sleep", "t"); !froze || err != nil {
		t.Fatalf("expected freeze, got froze=%v err=%v", froze, err)
	}
	time.Sleep(100 * time.Millisecond)
	if state := procState(t, pid); state != 'T' {
		t.Fatalf("process state = %c, want T (stopped)", state)
	}
	if err := rg.UnfreezePID(pid); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if state := procState(t, pid); state == 'T' {
		t.Fatal("process still stopped after UnfreezePID")
	}
}

func procState(t *testing.T, pid uint32) byte {
	t.Helper()
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.LastIndexByte(string(b), ')')
	return string(b)[i+2]
}

func writeFakeProcCPU(t *testing.T, root string, pid int, comm string, utime uint64) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	_ = os.MkdirAll(dir, 0o755)
	f := make([]string, 50)
	for i := range f {
		f[i] = "0"
	}
	f[0] = "S"
	f[11] = strconv.FormatUint(utime, 10) // field 14 utime
	f[19] = "777"
	_ = os.WriteFile(filepath.Join(dir, "stat"), []byte(strconv.Itoa(pid)+" ("+comm+") "+strings.Join(f, " ")), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "statm"), []byte("1000 100 0 0 0 0 0\n"), 0o644) // tiny RSS
}

// A busy single thread (compiler, compressor) must not alert after a few seconds; a long one must.
func TestCPUNeedsLongerWindowThanMemory(t *testing.T) {
	root := t.TempDir()
	rg := NewResourceGuard("h", Config{ProcBaseDir: root, PSIBaseDir: filepath.Join(root, "x"),
		MemLimitMB: 4000, CPULimitPct: 90, Sustain: 5, CPUSustain: 10})
	now := time.Now()
	var fired int
	for i := 0; i <= 12; i++ {
		writeFakeProcCPU(t, root, 6000, "hotloop", uint64(i*100)) // 100 ticks/s == 100% of one core
		if ev := rg.scanProcesses(now.Add(time.Duration(i) * time.Second)); len(ev) > 0 {
			fired++
			if i < 10 {
				t.Fatalf("CPU alert after only %d samples (window is 10)", i)
			}
		}
	}
	if fired == 0 {
		t.Fatal("a process pinned at 100%% CPU for 12s must eventually alert")
	}
}

func TestBuildAndCompressionToolsAreAllowlistedWhenInSystemDirs(t *testing.T) {
	root := t.TempDir()
	rg := NewResourceGuard("h", Config{ProcBaseDir: root, PSIBaseDir: filepath.Join(root, "x"),
		MemLimitMB: 4000, CPULimitPct: 90, Sustain: 1, CPUSustain: 1})
	now := time.Now()
	for i := 0; i < 4; i++ {
		writeFakeProcCPU(t, root, 6100, "dpkg-deb", uint64(i*100))
		_ = os.Remove(filepath.Join(root, "6100", "exe"))
		_ = os.Symlink("/usr/bin/dpkg-deb", filepath.Join(root, "6100", "exe"))
		if ev := rg.scanProcesses(now.Add(time.Duration(i) * time.Second)); len(ev) != 0 {
			t.Fatalf("dpkg-deb from /usr/bin must be exempt, got %+v", ev)
		}
	}
}
