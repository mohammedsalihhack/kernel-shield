package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/salih/kernel-shield/internal/ebpf/lsmguard"
)

type Mode string

const (
	ModeObserve Mode = "observe"
	ModeAlert   Mode = "alert"
	ModeEnforce Mode = "enforce"
)

type Policy struct {
	PolicyID string `json:"policy_id"`
	Version  int    `json:"version"`
	Module   string `json:"module"`
	Mode     Mode   `json:"mode"`
	Scope    string `json:"scope"`
	Action   string `json:"action"`
	Enabled  bool   `json:"enabled"`
	Creator  string `json:"creator"`
}

type PolicyManager interface {
	SetMode(mode Mode) error
	GetMode() Mode
	ProtectPath(path string) error
	BlockExecutableName(name string) error
	QuarantinePID(pid uint32, procName, reason string) (bool, error)
	UnquarantinePID(pid uint32) error
	ValidatePolicy(p Policy) error
}

var forbiddenBlockedBinaries = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true,
	"systemd": true, "init": true, "sudo": true, "su": true,
	"sshd": true, "postgres": true, "agent": true, "login": true,
	"dpkg": true, "apt": true, "apt-get": true, "go": true, "clang": true,
}

var forbiddenProtectedPrefixes = []string{
	"/bin", "/sbin", "/usr", "/lib", "/lib64", "/boot", "/proc", "/sys", "/dev",
}

type Manager struct {
	mu              sync.RWMutex
	mode            Mode
	objs            *lsmguard.LsmguardObjects
	protectedPaths  map[string]lsmguard.LsmguardKsInodeKey
	blockedExecs    map[string]bool
	quarantinedPIDs map[uint32]string
}

func NewManager(objs *lsmguard.LsmguardObjects) (*Manager, error) {
	m := &Manager{
		mode:            ModeObserve,
		objs:            objs,
		protectedPaths:  make(map[string]lsmguard.LsmguardKsInodeKey),
		blockedExecs:    make(map[string]bool),
		quarantinedPIDs: make(map[uint32]string),
	}
	if err := m.SetMode(ModeObserve); err != nil {
		return nil, err
	}
	return m, nil
}

func ParseMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "observe":
		return ModeObserve, nil
	case "alert":
		return ModeAlert, nil
	case "enforce":
		return ModeEnforce, nil
	default:
		return "", fmt.Errorf("invalid policy mode %q (allowed: observe, alert, enforce)", raw)
	}
}

func modeToUint32(m Mode) uint32 {
	switch m {
	case ModeAlert:
		return 1
	case ModeEnforce:
		return 2
	default:
		return 0
	}
}

func (m *Manager) ValidatePolicy(p Policy) error {
	if p.PolicyID == "" || p.Module == "" || p.Scope == "" {
		return fmt.Errorf("policy_id, module, and scope are required")
	}
	if _, err := ParseMode(string(p.Mode)); err != nil {
		return err
	}
	if p.Module == "filesystem" {
		if !filepath.IsAbs(p.Scope) || strings.ContainsRune(p.Scope, 0) {
			return fmt.Errorf("protected path must be an absolute path without NUL bytes")
		}
		clean := filepath.Clean(p.Scope)
		if clean == "/" || clean == "/etc" || clean == "/home" {
			return fmt.Errorf("refusing overly broad protected scope %q", clean)
		}
		for _, pfx := range forbiddenProtectedPrefixes {
			if clean == pfx || strings.HasPrefix(clean, pfx+"/") {
				return fmt.Errorf("refusing OS system directory %q in LSM scope", clean)
			}
		}
	}
	if p.Module == "process" {
		if forbiddenBlockedBinaries[p.Scope] {
			return fmt.Errorf("refusing to block critical system binary %q", p.Scope)
		}
	}
	return nil
}

func (m *Manager) SetMode(mode Mode) error {
	if _, err := ParseMode(string(mode)); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.objs != nil {
		var key uint32 = 0
		val := modeToUint32(mode)
		if err := m.objs.KsLsmConfig.Update(key, val, 0); err != nil {
			return fmt.Errorf("update ks_lsm_config BPF map: %w", err)
		}
	}
	m.mode = mode
	return nil
}

func (m *Manager) GetMode() Mode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mode
}

func (m *Manager) ProtectPath(path string) error {
	clean := filepath.Clean(path)
	if err := m.ValidatePolicy(Policy{
		PolicyID: "path-check",
		Module:   "filesystem",
		Mode:     ModeEnforce,
		Scope:    clean,
	}); err != nil {
		return err
	}

	var st unix.Stat_t
	if err := unix.Stat(clean, &st); err != nil {
		return fmt.Errorf("stat %q failed: %w", clean, err)
	}

	major := uint32(unix.Major(uint64(st.Dev)))
	minor := uint32(unix.Minor(uint64(st.Dev)))
	kernelDev := (major << 20) | minor

	key := lsmguard.LsmguardKsInodeKey{
		Dev: kernelDev,
		Ino: st.Ino,
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.objs != nil {
		var val uint32 = 1
		if err := m.objs.KsProtectedInodes.Update(key, val, 0); err != nil {
			return fmt.Errorf("update ks_protected_inodes map: %w", err)
		}
	}
	m.protectedPaths[clean] = key
	return nil
}

func (m *Manager) BlockExecutableName(name string) error {
	if err := m.ValidatePolicy(Policy{
		PolicyID: "exec-check",
		Module:   "process",
		Mode:     ModeEnforce,
		Scope:    name,
	}); err != nil {
		return err
	}
	if len(name) == 0 || len(name) >= 16 {
		return fmt.Errorf("executable name %q must be 1..15 bytes", name)
	}

	var key [16]int8
	for i := 0; i < len(name); i++ {
		key[i] = int8(name[i])
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.objs != nil {
		var val uint32 = 1
		if err := m.objs.KsBlockedExecs.Update(key, val, 0); err != nil {
			return fmt.Errorf("update ks_blocked_execs map: %w", err)
		}
	}
	m.blockedExecs[name] = true
	return nil
}

func (m *Manager) QuarantinePID(pid uint32, procName, reason string) (bool, error) {
	if pid <= 100 || pid == uint32(os.Getpid()) {
		return false, fmt.Errorf("refusing to quarantine protected PID %d", pid)
	}
	if forbiddenBlockedBinaries[procName] {
		return false, fmt.Errorf("refusing to quarantine allowlisted binary %q (PID=%d)", procName, pid)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, already := m.quarantinedPIDs[pid]; already {
		return false, nil
	}
	if m.mode != ModeEnforce {
		return false, nil
	}

	if m.objs != nil {
		var val uint32 = 1
		if err := m.objs.KsQuarantinedPids.Update(pid, val, 0); err != nil {
			return false, fmt.Errorf("update ks_quarantined_pids map for PID %d: %w", pid, err)
		}
		_ = syscall.Kill(int(pid), syscall.SIGSTOP)
	}

	m.quarantinedPIDs[pid] = reason
	return true, nil
}

func (m *Manager) UnquarantinePID(pid uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.quarantinedPIDs, pid)
	if m.objs != nil {
		_ = m.objs.KsQuarantinedPids.Delete(pid)
		_ = syscall.Kill(int(pid), syscall.SIGCONT)
	}
	return nil
}

func (m *Manager) QuarantinedCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.quarantinedPIDs)
}

func (m *Manager) ListProtectedPaths() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.protectedPaths))
	for p := range m.protectedPaths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (m *Manager) ListBlockedExecs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.blockedExecs))
	for name := range m.blockedExecs {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (m *Manager) ListQuarantinedPIDs() map[uint32]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[uint32]string, len(m.quarantinedPIDs))
	for k, v := range m.quarantinedPIDs {
		out[k] = v
	}
	return out
}

func EnsureDefaultTestSandbox() (string, error) {
	return ensureSandboxDir("/tmp/ks_protected", 0)
}

func ensureSandboxDir(dir string, owner uint32) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	// /tmp is world-writable: refuse a pre-created symlink, a directory owned by someone else,
	// or a group/world-writable one (otherwise a local user could make us "protect" a target
	// of their choosing).
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || !ok || st.Uid != owner || fi.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("%s exists but is not an expected-owner, non-writable directory (possible tampering)", dir)
	}
	return dir, nil
}
