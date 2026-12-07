package policy

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/salih/kernel-shield/internal/schema"
)

func TestRawLSMEventSize(t *testing.T) {
	got := binary.Size(schema.RawLSMEvent{})
	if got != 112 {
		t.Fatalf("RawLSMEvent size = %d bytes, want 112 bytes", got)
	}
}

func TestDecodeRawLSMEvent(t *testing.T) {
	want := schema.RawLSMEvent{
		TimestampNs: 444444,
		PID:         8181,
		UID:         1000,
		HookType:    schema.LSMHookFileOpen,
		Action:      schema.LSMActionBlocked,
		Ino:         991122,
	}
	copy(want.Comm[:], "python3")
	copy(want.Target[:], "secret.txt")

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, want); err != nil {
		t.Fatalf("binary.Write failed: %v", err)
	}

	got, err := schema.DecodeRawLSMEvent(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeRawLSMEvent failed: %v", err)
	}
	if got.Action != schema.LSMActionBlocked || schema.CString(got.Target[:]) != "secret.txt" {
		t.Fatalf("decoded mismatch: %+v", got)
	}
}

func TestPolicySafetyGuardrails(t *testing.T) {
	pm, err := NewManager(nil)
	if err != nil {
		t.Fatalf("NewManager(nil) failed: %v", err)
	}
	if pm.GetMode() != ModeObserve {
		t.Fatalf("default mode = %s, want observe", pm.GetMode())
	}
	if err := pm.BlockExecutableName("bash"); err == nil {
		t.Fatal("expected error blocking critical binary 'bash', got nil")
	}
	if err := pm.ProtectPath("/usr/bin"); err == nil {
		t.Fatal("expected error protecting system directory '/usr/bin', got nil")
	}
	if _, err := pm.QuarantinePID(1, "systemd", "test"); err == nil {
		t.Fatal("expected error quarantining PID 1, got nil")
	}
	if _, err := pm.QuarantinePID(5000, "zsh", "test"); err == nil {
		t.Fatal("expected error quarantining allowlisted 'zsh', got nil")
	}
}

func TestQuarantineAndRollbackLifecycle(t *testing.T) {
	pm, _ := NewManager(nil)

	// In Observe mode, quarantine must NOT enforce
	enforced, err := pm.QuarantinePID(99999, "sim_ransom", "CORR-003")
	if err != nil || enforced {
		t.Fatalf("expected enforced=false in observe mode, got enforced=%v err=%v", enforced, err)
	}

	// Switch to Enforce mode -> quarantine succeeds and is reversible
	if err := pm.SetMode(ModeEnforce); err != nil {
		t.Fatalf("SetMode failed: %v", err)
	}
	enforced, err = pm.QuarantinePID(99999, "sim_ransom", "CORR-003")
	if err != nil || !enforced || pm.QuarantinedCount() != 1 {
		t.Fatalf("expected active quarantine, got enforced=%v count=%d err=%v", enforced, pm.QuarantinedCount(), err)
	}
	if err := pm.UnquarantinePID(99999); err != nil || pm.QuarantinedCount() != 0 {
		t.Fatalf("expected rollback to clear quarantine, count=%d err=%v", pm.QuarantinedCount(), err)
	}
}

func TestProtectPathRejectsRelativeAndNUL(t *testing.T) {
	m, _ := NewManager(nil)
	for _, p := range []string{"relative/dir", "../etc", "", "/tmp/x\x00y"} {
		if err := m.ValidatePolicy(Policy{PolicyID: "t", Module: "filesystem", Mode: ModeEnforce, Scope: p}); err == nil {
			t.Errorf("path %q must be rejected", p)
		}
	}
	if err := m.ValidatePolicy(Policy{PolicyID: "t", Module: "filesystem", Mode: ModeEnforce, Scope: "/tmp/ks_protected"}); err != nil {
		t.Errorf("valid path rejected: %v", err)
	}
}

func TestSandboxDirRejectsTamperedDirectories(t *testing.T) {
	uid := uint32(os.Getuid())
	base := t.TempDir()

	good := filepath.Join(base, "good")
	if _, err := ensureSandboxDir(good, uid); err != nil {
		t.Fatalf("fresh directory must be accepted: %v", err)
	}
	// group/world-writable -> refuse
	bad := filepath.Join(base, "open")
	if err := os.Mkdir(bad, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(bad, 0o777)
	if _, err := ensureSandboxDir(bad, uid); err == nil {
		t.Error("world-writable directory must be refused")
	}
	// symlink to somewhere else -> refuse
	target := filepath.Join(base, "target")
	_ = os.Mkdir(target, 0o755)
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureSandboxDir(link, uid); err == nil {
		t.Error("symlink must be refused")
	}
	// wrong owner -> refuse
	if _, err := ensureSandboxDir(good, uid+1); err == nil {
		t.Error("directory owned by someone else must be refused")
	}
}
