package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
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

	allowedHosts map[string]bool // lower-case host names accepted in the Host header
	authLimiter  *auditLimiter   // bounds audit records produced by failed logins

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
	// Only a minimal liveness probe is public. Everything else needs the Bearer token:
	// events, alerts, audit logs and policies reveal what the host runs and what is monitored.
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/overview", s.requireBearerAuth(s.handleOverview))
	mux.HandleFunc("GET /api/v1/alerts", s.requireBearerAuth(s.handleGetAlerts))
	mux.HandleFunc("GET /api/v1/events", s.requireBearerAuth(s.handleGetEvents))
	mux.HandleFunc("GET /api/v1/audit", s.requireBearerAuth(s.handleGetAudit))
	mux.HandleFunc("GET /api/v1/policies", s.requireBearerAuth(s.handleGetPolicies))

	// State-changing control endpoints
	mux.HandleFunc("POST /api/v1/alerts/{id}/ack", s.requireBearerAuth(s.handleAckAlert))
	mux.HandleFunc("POST /api/v1/mode", s.requireBearerAuth(s.handleSetMode))
	mux.HandleFunc("POST /api/v1/policies/protect-path", s.requireBearerAuth(s.handleProtectPath))
	mux.HandleFunc("POST /api/v1/policies/block-exec", s.requireBearerAuth(s.handleBlockExec))
	mux.HandleFunc("POST /api/v1/quarantine/release", s.requireBearerAuth(s.handleReleasePID))

	subFS, _ := fs.Sub(webAssets, "web")
	mux.Handle("GET /", http.FileServer(http.FS(subFS)))

	s.allowedHosts = map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
	if h, _, err := net.SplitHostPort(addr); err == nil && h != "" && h != "0.0.0.0" && h != "::" {
		s.allowedHosts[strings.ToLower(strings.Trim(h, "[]"))] = true
	}
	s.authLimiter = newAuditLimiter(10, time.Minute)

	s.httpServer = &http.Server{
		Addr:              addr,
		Handler:           s.guard(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		MaxHeaderBytes:    16 * 1024,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s
}

// AllowHosts adds extra Host header values (e.g. a reverse-proxy name) to the allow-list.
func (s *Server) AllowHosts(hosts ...string) {
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			s.allowedHosts[h] = true
		}
	}
}

// guard wraps every request: Host allow-list (DNS-rebinding defence), same-origin check for
// state-changing methods, and security headers on ALL responses (API and static files).
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			host = strings.ToLower(strings.Trim(h, "[]"))
		} else {
			host = strings.Trim(host, "[]")
		}
		if !s.allowedHosts[host] {
			http.Error(w, "forbidden: unexpected Host header", http.StatusForbidden)
			return
		}

		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		hd.Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			hd.Set("Cache-Control", "no-store")
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireBearerAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Fail CLOSED: an empty token must never mean "no authentication".
		if s.authToken == "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "server misconfigured: no API token is set",
			})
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
		// Compare fixed-length digests so the token length is not leaked by the comparison.
		a, b := sha256.Sum256([]byte(provided)), sha256.Sum256([]byte(s.authToken))
		if subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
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

// auditLimiter caps how many failed-login records an unauthenticated client can create,
// so it cannot flood the audit table or the in-memory ring.
type auditLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	start   time.Time
	count   int
	dropped atomic.Int64
}

func newAuditLimiter(max int, window time.Duration) *auditLimiter {
	return &auditLimiter{max: max, window: window}
}

func (l *auditLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.start) >= l.window {
		l.start, l.count = now, 0
	}
	if l.count >= l.max {
		l.dropped.Add(1)
		return false
	}
	l.count++
	return true
}

func (s *Server) recordUnauthorized(r *http.Request, reason string) {
	if !s.authLimiter.allow(time.Now()) {
		return
	}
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

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// handleHealth is public and deliberately minimal: no host name, mode or DB details.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"auth_required": true,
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
