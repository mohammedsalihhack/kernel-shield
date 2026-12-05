package guard

import (
	"os"
	"path/filepath"
	"testing"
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
