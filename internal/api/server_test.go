package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

func TestAPIBearerAuthAndPolicyGuardrails(t *testing.T) {
	const testToken = "ks-unit-test-token-123"
	ctrl := newMockController()
	srv := NewServer("127.0.0.1:0", nil, ctrl, testToken)

	// 1. GET /api/v1/overview works without token
	req := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("overview status = %d, want 200", rec.Code)
	}

	// 2. POST /api/v1/mode without Bearer token must return 401 Unauthorized
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/mode", bytes.NewBufferString(`{"mode":"enforce"}`))
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST status = %d, want 401", unauthRec.Code)
	}

	// 3. POST /api/v1/mode with wrong Bearer token must return 401 Unauthorized
	wrongReq := httptest.NewRequest(http.MethodPost, "/api/v1/mode", bytes.NewBufferString(`{"mode":"enforce"}`))
	wrongReq.Header.Set("Authorization", "Bearer wrong-token")
	wrongRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wrongRec, wrongReq)
	if wrongRec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-token POST status = %d, want 401", wrongRec.Code)
	}

	// 4. POST /api/v1/mode with valid Bearer token succeeds (200 OK)
	authReq := httptest.NewRequest(http.MethodPost, "/api/v1/mode", bytes.NewBufferString(`{"mode":"enforce"}`))
	authReq.Header.Set("Authorization", "Bearer "+testToken)
	authRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusOK || ctrl.CurrentMode() != policy.ModeEnforce {
		t.Fatalf("authenticated mode switch failed: code=%d mode=%s", authRec.Code, ctrl.CurrentMode())
	}

	// 5. POST /api/v1/policies/block-exec with critical binary "bash" must be rejected (400)
	guardReq := httptest.NewRequest(http.MethodPost, "/api/v1/policies/block-exec", bytes.NewBufferString(`{"name":"bash"}`))
	guardReq.Header.Set("Authorization", "Bearer "+testToken)
	guardRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(guardRec, guardReq)
	if guardRec.Code != http.StatusBadRequest {
		var resp map[string]any
		_ = json.Unmarshal(guardRec.Body.Bytes(), &resp)
		t.Fatalf("expected 400 rejecting 'bash', got %d (%s)", guardRec.Code, fmt.Sprint(resp))
	}
}
