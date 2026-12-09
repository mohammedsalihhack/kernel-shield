package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/salih/kernel-shield/internal/policy"
	"github.com/salih/kernel-shield/internal/storage"
)

type mockController struct {
	mode policy.Mode
	pm   *policy.Manager
}

func newMockController() *mockController {
	pm, _ := policy.NewManager(nil)
	return &mockController{mode: policy.ModeObserve, pm: pm}
}

func (m *mockController) HostID() string        { return "kali-test" }
func (m *mockController) KernelVersion() string { return "7.1.5+kali-amd64" }
func (m *mockController) CurrentMode() policy.Mode {
	return m.mode
}
func (m *mockController) SetGlobalMode(_ context.Context, mode policy.Mode, _ string) error {
	m.mode = mode
	return m.pm.SetMode(mode)
}
func (m *mockController) ProtectPath(_ context.Context, path, _ string) error {
	return m.pm.ValidatePolicy(policy.Policy{PolicyID: "t", Module: "filesystem", Mode: policy.ModeEnforce, Scope: path})
}
func (m *mockController) BlockExec(_ context.Context, name, _ string) error {
	return m.pm.BlockExecutableName(name)
}
func (m *mockController) ReleasePID(_ context.Context, _ uint32, _ string) error { return nil }
func (m *mockController) LiveModules() []storage.ModuleHealth {
	return []storage.ModuleHealth{{ModuleName: "process", Available: true, Mode: "observe", Processed: 42}}
}
func (m *mockController) ProtectedPaths() []string          { return []string{"/tmp/ks_protected"} }
func (m *mockController) BlockedExecs() []string            { return []string{"ks_blocked_bin"} }
func (m *mockController) ContainedPIDs() []ContainedPIDInfo { return nil }

const testToken = "ks-unit-test-token-123"

func do(srv *Server, method, path, body, token, host string, hdr map[string]string) *httptest.ResponseRecorder {
	var rd *bytes.Buffer
	if body != "" {
		rd = bytes.NewBufferString(body)
	} else {
		rd = bytes.NewBuffer(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	if host == "" {
		host = "127.0.0.1:8080"
	}
	req.Host = host
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestAllReadEndpointsRequireAuth(t *testing.T) {
	srv := NewServer("127.0.0.1:8080", nil, newMockController(), testToken)
	for _, p := range []string{"/api/v1/overview", "/api/v1/alerts", "/api/v1/events", "/api/v1/audit", "/api/v1/policies"} {
		if rec := do(srv, http.MethodGet, p, "", "", "", nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without token = %d, want 401", p, rec.Code)
		}
		if rec := do(srv, http.MethodGet, p, "", "wrong", "", nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s wrong token = %d, want 401", p, rec.Code)
		}
		if rec := do(srv, http.MethodGet, p, "", testToken, "", nil); rec.Code != http.StatusOK {
			t.Errorf("GET %s valid token = %d, want 200", p, rec.Code)
		}
	}
}

func TestHealthIsPublicAndMinimal(t *testing.T) {
	srv := NewServer("127.0.0.1:8080", nil, newMockController(), testToken)
	rec := do(srv, http.MethodGet, "/api/v1/health", "", "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("health = %d", rec.Code)
	}
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	for _, leak := range []string{"host_id", "mode", "db_connected", "kernel_version"} {
		if _, ok := m[leak]; ok {
			t.Errorf("public health leaks %q", leak)
		}
	}
}

func TestEmptyTokenFailsClosed(t *testing.T) {
	srv := NewServer("127.0.0.1:8080", nil, newMockController(), "")
	if rec := do(srv, http.MethodPost, "/api/v1/mode", `{"mode":"enforce"}`, "", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST with empty server token = %d, want 503 (must not fail open)", rec.Code)
	}
	if rec := do(srv, http.MethodGet, "/api/v1/alerts", "", "", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET with empty server token = %d, want 503", rec.Code)
	}
}

func TestHostHeaderAndOriginGuards(t *testing.T) {
	srv := NewServer("127.0.0.1:8080", nil, newMockController(), testToken)
	if rec := do(srv, http.MethodGet, "/api/v1/alerts", "", testToken, "evil.example.com", nil); rec.Code != http.StatusForbidden {
		t.Errorf("rebinding Host = %d, want 403", rec.Code)
	}
	if rec := do(srv, http.MethodPost, "/api/v1/mode", `{"mode":"observe"}`, testToken, "", map[string]string{"Origin": "http://evil.example.com"}); rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin POST = %d, want 403", rec.Code)
	}
	if rec := do(srv, http.MethodPost, "/api/v1/mode", `{"mode":"observe"}`, testToken, "", map[string]string{"Origin": "http://127.0.0.1:8080"}); rec.Code != http.StatusOK {
		t.Errorf("same-origin POST = %d, want 200", rec.Code)
	}
	srv.AllowHosts("ks.internal")
	if rec := do(srv, http.MethodGet, "/api/v1/alerts", "", testToken, "ks.internal", nil); rec.Code != http.StatusOK {
		t.Errorf("explicitly allowed Host = %d, want 200", rec.Code)
	}
}

func TestSecurityHeadersAndStaticUI(t *testing.T) {
	srv := NewServer("127.0.0.1:8080", nil, newMockController(), testToken)
	for _, p := range []string{"/", "/api/v1/health"} {
		rec := do(srv, http.MethodGet, p, "", "", "", nil)
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
			t.Errorf("%s CSP = %q", p, csp)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s missing hardening headers", p)
		}
	}
	if rec := do(srv, http.MethodGet, "/api/v1/health", "", "", "", nil); rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("API responses must be Cache-Control: no-store")
	}
	idx := do(srv, http.MethodGet, "/", "", "", "", nil).Body.String()
	// CSP forbids inline scripts, so index.html must not contain any.
	for _, line := range strings.Split(idx, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "<script>") || (strings.HasPrefix(l, "<script") && !strings.Contains(l, "src=")) {
			t.Fatalf("inline <script> found in index.html (blocked by CSP): %q", l)
		}
	}
	if !strings.Contains(idx, `src="/app.js"`) {
		t.Fatal("index.html must load /app.js")
	}
}

func TestFailedAuthAuditIsRateLimited(t *testing.T) {
	srv := NewServer("127.0.0.1:8080", nil, newMockController(), testToken)
	for i := 0; i < 200; i++ {
		do(srv, http.MethodGet, "/api/v1/alerts", "", "bad", "", nil)
	}
	srv.mu.RLock()
	n := len(srv.memAudits)
	srv.mu.RUnlock()
	if n > 10 {
		t.Fatalf("failed logins produced %d audit records, want <= 10 per minute", n)
	}
	if srv.authLimiter.dropped.Load() == 0 {
		t.Fatal("limiter should have dropped excess records")
	}
}

func TestAPIBearerAuthAndPolicyGuardrails(t *testing.T) {
	ctrl := newMockController()
	srv := NewServer("127.0.0.1:8080", nil, ctrl, testToken)

	if rec := do(srv, http.MethodPost, "/api/v1/mode", `{"mode":"enforce"}`, "", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST = %d, want 401", rec.Code)
	}
	if rec := do(srv, http.MethodPost, "/api/v1/mode", `{"mode":"enforce"}`, "wrong-token", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-token POST = %d, want 401", rec.Code)
	}
	rec := do(srv, http.MethodPost, "/api/v1/mode", `{"mode":"enforce"}`, testToken, "", nil)
	if rec.Code != http.StatusOK || ctrl.CurrentMode() != policy.ModeEnforce {
		t.Fatalf("authenticated mode switch failed: code=%d mode=%s", rec.Code, ctrl.CurrentMode())
	}
	rec = do(srv, http.MethodPost, "/api/v1/policies/block-exec", `{"name":"bash"}`, testToken, "", nil)
	if rec.Code != http.StatusBadRequest {
		var resp map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		t.Fatalf("expected 400 rejecting 'bash', got %d (%s)", rec.Code, fmt.Sprint(resp))
	}
}
