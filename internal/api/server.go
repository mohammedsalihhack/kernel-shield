package api

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/salih/kernel-shield/internal/policy"
	"github.com/salih/kernel-shield/internal/schema"
	"github.com/salih/kernel-shield/internal/storage"
)

//go:embed web
var webAssets embed.FS

type RuntimeController interface {
	HostID() string
	KernelVersion() string
	CurrentMode() policy.Mode
	SetGlobalMode(ctx context.Context, mode policy.Mode, actor string) error
	ProtectPath(ctx context.Context, path, actor string) error
	BlockExec(ctx context.Context, name, actor string) error
	ReleasePID(ctx context.Context, pid uint32, actor string) error
	LiveModules() []storage.ModuleHealth
	ProtectedPaths() []string
	BlockedExecs() []string
	ContainedPIDs() []ContainedPIDInfo
}

type ContainedPIDInfo struct {
	PID    uint32 `json:"pid"`
	Source string `json:"source"`
	Reason string `json:"reason"`
}

type Server struct {
	repo       storage.Repository
	ctrl       RuntimeController
	authToken  string
	httpServer *http.Server

	mu          sync.RWMutex
	memAlerts   []storage.AlertRecord
	memEvents   []storage.EventRecord
	memAudits   []storage.AuditRecord
	memAlertSeq atomic.Int64
	memEventSeq atomic.Int64
	memAuditSeq atomic.Int64
}

func NewServer(addr string, repo storage.Repository, ctrl RuntimeController, authToken string) *Server {
	s := &Server{
		repo:      repo,
		ctrl:      ctrl,
		authToken: strings.TrimSpace(authToken),
	}

	mux := http.NewServeMux()
	// Read-only telemetry endpoints
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/overview", s.handleOverview)
	mux.HandleFunc("GET /api/v1/alerts", s.handleGetAlerts)
	mux.HandleFunc("GET /api/v1/events", s.handleGetEvents)
	mux.HandleFunc("GET /api/v1/audit", s.handleGetAudit)
	mux.HandleFunc("GET /api/v1/policies", s.handleGetPolicies)

	// State-changing control endpoints protected by Bearer token authentication
	mux.HandleFunc("POST /api/v1/alerts/{id}/ack", s.requireBearerAuth(s.handleAckAlert))
	mux.HandleFunc("POST /api/v1/mode", s.requireBearerAuth(s.handleSetMode))
	mux.HandleFunc("POST /api/v1/policies/protect-path", s.requireBearerAuth(s.handleProtectPath))
	mux.HandleFunc("POST /api/v1/policies/block-exec", s.requireBearerAuth(s.handleBlockExec))
	mux.HandleFunc("POST /api/v1/quarantine/release", s.requireBearerAuth(s.handleReleasePID))

	subFS, _ := fs.Sub(webAssets, "web")
	fileServer := http.FileServer(http.FS(subFS))
	mux.Handle("GET /", s.withSecurityHeaders(fileServer))

	s.httpServer = &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s
}

func (s *Server) requireBearerAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.authToken == "" {
			next(w, r)
			return
		}

		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		const prefix = "Bearer "
		if !strings.HasPrefix(authHeader, prefix) {
			s.recordUnauthorized(r, "missing_bearer_header")
			w.Header().Set("WWW-Authenticate", `Bearer realm="KernelShield"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "unauthorized: Authorization Bearer token required",
			})
			return
		}

		provided := strings.TrimSpace(strings.TrimPrefix(authHeader, prefix))
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.authToken)) != 1 {
			s.recordUnauthorized(r, "invalid_bearer_token")
			w.Header().Set("WWW-Authenticate", `Bearer realm="KernelShield"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "unauthorized: invalid Bearer token",
			})
			return
		}

		next(w, r)
	}
}

func (s *Server) recordUnauthorized(r *http.Request, reason string) {
	details := map[string]any{
		"path":        r.URL.Path,
		"remote_addr": r.RemoteAddr,
		"reason":      reason,
	}
	s.PushLiveAudit("unauthenticated_client", "api_auth_rejected", "http_endpoint", r.URL.Path, "denied", details)
	if s.repo != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.repo.RecordAudit(ctx, storage.AuditEntry{
			Actor:      "unauthenticated_client",
			Action:     "api_auth_rejected",
			TargetType: "http_endpoint",
			TargetID:   r.URL.Path,
			Outcome:    "denied",
			Details:    details,
		})
		cancel()
	}
}

func (s *Server) Start() error {
	return s.httpServer.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) Handler() http.Handler {
	return s.httpServer.Handler
}

func (s *Server) PushLiveAlert(a schema.Alert) {
	id := s.memAlertSeq.Add(1)
	rec := storage.AlertRecord{
		ID:          id,
		CreatedAt:   time.Now().UTC(),
		HostID:      a.Event.HostID,
		RuleID:      a.RuleID,
		RuleName:    a.RuleName,
		Severity:    a.Severity,
		RiskScore:   a.RiskScore,
		Description: a.Description,
		Module:      a.Event.Module,
		PID:         a.Event.PID,
		UID:         a.Event.UID,
		ProcessName: a.Event.ProcessName,
		Status:      "open",
	}
	s.mu.Lock()
	s.memAlerts = append([]storage.AlertRecord{rec}, s.memAlerts...)
	if len(s.memAlerts) > 100 {
		s.memAlerts = s.memAlerts[:100]
	}
	s.mu.Unlock()
}

func (s *Server) PushLiveEvent(ev schema.SecurityEvent) {
	id := s.memEventSeq.Add(1)
	rec := storage.EventRecord{
		ID:          id,
		OccurredAt:  ev.Timestamp,
		Module:      ev.Module,
		EventType:   ev.EventType,
		PID:         ev.PID,
		UID:         ev.UID,
		ProcessName: ev.ProcessName,
		Executable:  ev.Executable,
		Severity:    ev.Severity,
		Attributes:  ev.Attributes,
	}
	s.mu.Lock()
	s.memEvents = append([]storage.EventRecord{rec}, s.memEvents...)
	if len(s.memEvents) > 100 {
		s.memEvents = s.memEvents[:100]
	}
	s.mu.Unlock()
}

func (s *Server) PushLiveAudit(actor, action, targetType, targetID, outcome string, details map[string]any) {
	id := s.memAuditSeq.Add(1)
	rec := storage.AuditRecord{
		ID:         id,
		CreatedAt:  time.Now().UTC(),
		Actor:      actor,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Outcome:    outcome,
		Details:    details,
	}
	s.mu.Lock()
	s.memAudits = append([]storage.AuditRecord{rec}, s.memAudits...)
	if len(s.memAudits) > 100 {
		s.memAudits = s.memAudits[:100]
	}
	s.mu.Unlock()
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"host_id":       s.ctrl.HostID(),
		"mode":          s.ctrl.CurrentMode(),
		"db_connected":  s.repo != nil,
		"auth_required": s.authToken != "",
		"timestamp":     time.Now().UTC(),
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	var counts storage.TableCounts
	if s.repo != nil {
		if c, err := s.repo.Counts(ctx); err == nil {
			counts = c
		}
	} else {
		s.mu.RLock()
		counts = storage.TableCounts{
			Events:    int64(len(s.memEvents)),
			Alerts:    int64(len(s.memAlerts)),
			AuditLogs: int64(len(s.memAudits)),
			Policies:  3,
		}
		s.mu.RUnlock()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"host_id":         s.ctrl.HostID(),
		"kernel_version":  s.ctrl.KernelVersion(),
		"mode":            s.ctrl.CurrentMode(),
		"db_connected":    s.repo != nil,
		"auth_required":   s.authToken != "",
		"counts":          counts,
		"modules":         s.ctrl.LiveModules(),
		"protected_paths": s.ctrl.ProtectedPaths(),
		"blocked_execs":   s.ctrl.BlockedExecs(),
		"contained_pids":  s.ctrl.ContainedPIDs(),
	})
}

func (s *Server) handleGetAlerts(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if s.repo != nil {
		if list, err := s.repo.ListAlerts(ctx, 60); err == nil {
			if list == nil {
				list = []storage.AlertRecord{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"alerts": list})
			return
		}
	}

	s.mu.RLock()
	copyList := append([]storage.AlertRecord(nil), s.memAlerts...)
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"alerts": copyList})
}

func (s *Server) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid alert id"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if s.repo != nil {
		if err := s.repo.AcknowledgeAlert(ctx, id, "soc_analyst"); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
	}

	s.mu.Lock()
	for i := range s.memAlerts {
		if s.memAlerts[i].ID == id {
			s.memAlerts[i].Status = "acknowledged"
		}
	}
	s.mu.Unlock()
	s.PushLiveAudit("soc_analyst", "alert_acknowledged", "alert", idStr, "success", nil)

	writeJSON(w, http.StatusOK, map[string]any{"status": "acknowledged", "id": id})
}

func (s *Server) handleGetEvents(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if s.repo != nil {
		if list, err := s.repo.ListRecentEvents(ctx, 60); err == nil {
			if list == nil {
				list = []storage.EventRecord{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"events": list})
			return
		}
	}

	s.mu.RLock()
	copyList := append([]storage.EventRecord(nil), s.memEvents...)
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"events": copyList})
}

func (s *Server) handleGetAudit(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if s.repo != nil {
		if list, err := s.repo.ListAuditLogs(ctx, 60); err == nil {
			if list == nil {
				list = []storage.AuditRecord{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"audit_logs": list})
			return
		}
	}

	s.mu.RLock()
	copyList := append([]storage.AuditRecord(nil), s.memAudits...)
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": copyList})
}

func (s *Server) handleGetPolicies(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	var policies []storage.PolicyRecord
	if s.repo != nil {
		if list, err := s.repo.ListPolicies(ctx); err == nil {
			policies = list
		}
	}
	if policies == nil {
		policies = []storage.PolicyRecord{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"mode":            s.ctrl.CurrentMode(),
		"policies":        policies,
		"protected_paths": s.ctrl.ProtectedPaths(),
		"blocked_execs":   s.ctrl.BlockedExecs(),
	})
}

func (s *Server) handleSetMode(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}

	parsed, err := policy.ParseMode(req.Mode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if err := s.ctrl.SetGlobalMode(ctx, parsed, "soc_admin"); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.PushLiveAudit("soc_admin", "policy_mode_changed", "policy", "global", "success", map[string]any{"mode": string(parsed)})

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "updated",
		"mode":    parsed,
		"message": fmt.Sprintf("Kernel enforcement mode switched to %s", strings.ToUpper(string(parsed))),
	})
}

func (s *Server) handleProtectPath(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path is required"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if err := s.ctrl.ProtectPath(ctx, strings.TrimSpace(req.Path), "soc_admin"); err != nil {
		s.PushLiveAudit("soc_admin", "protect_path_rejected", "filesystem", req.Path, "denied", map[string]any{"reason": err.Error()})
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.PushLiveAudit("soc_admin", "protect_path_added", "filesystem", req.Path, "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "protected", "path": req.Path})
}

func (s *Server) handleBlockExec(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "executable name is required"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if err := s.ctrl.BlockExec(ctx, strings.TrimSpace(req.Name), "soc_admin"); err != nil {
		s.PushLiveAudit("soc_admin", "block_exec_rejected", "process", req.Name, "denied", map[string]any{"reason": err.Error()})
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.PushLiveAudit("soc_admin", "block_exec_added", "process", req.Name, "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "blocked", "name": req.Name})
}

func (s *Server) handleReleasePID(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req struct {
		PID uint32 `json:"pid"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PID == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid pid is required"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if err := s.ctrl.ReleasePID(ctx, req.PID, "soc_admin"); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.PushLiveAudit("soc_admin", "pid_released", "process", fmt.Sprintf("%d", req.PID), "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "released", "pid": req.PID})
}
