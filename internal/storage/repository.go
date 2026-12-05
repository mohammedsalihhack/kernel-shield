package storage

import (
	"context"
	"time"

	"github.com/salih/kernel-shield/internal/schema"
)

type HostInfo struct {
	HostID        string    `json:"host_id"`
	Hostname      string    `json:"hostname"`
	OSName        string    `json:"os_name"`
	KernelVersion string    `json:"kernel_version"`
	Arch          string    `json:"arch"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

type ModuleHealth struct {
	ModuleName  string    `json:"module_name"`
	Available   bool      `json:"available"`
	Mode        string    `json:"mode"`
	Processed   uint64    `json:"processed"`
	KernelDrops uint64    `json:"kernel_drops"`
	QueueDrops  uint64    `json:"queue_drops"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type AuditEntry struct {
	Actor      string
	Action     string
	TargetType string
	TargetID   string
	Outcome    string
	Details    map[string]any
}

type AlertRecord struct {
	ID          int64     `json:"id"`
	CreatedAt   time.Time `json:"created_at"`
	HostID      string    `json:"host_id"`
	RuleID      string    `json:"rule_id"`
	RuleName    string    `json:"rule_name"`
	Severity    string    `json:"severity"`
	RiskScore   int       `json:"risk_score"`
	Description string    `json:"description"`
	Module      string    `json:"module"`
	PID         uint32    `json:"pid"`
	UID         uint32    `json:"uid"`
	ProcessName string    `json:"process_name"`
	Status      string    `json:"status"`
}

type EventRecord struct {
	ID          int64             `json:"id"`
	OccurredAt  time.Time         `json:"occurred_at"`
	Module      string            `json:"module"`
	EventType   string            `json:"event_type"`
	PID         uint32            `json:"pid"`
	UID         uint32            `json:"uid"`
	ProcessName string            `json:"process_name"`
	Executable  string            `json:"executable"`
	Severity    string            `json:"severity"`
	Attributes  map[string]string `json:"attributes"`
}

type AuditRecord struct {
	ID         int64          `json:"id"`
	CreatedAt  time.Time      `json:"created_at"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	TargetType string         `json:"target_type"`
	TargetID   string         `json:"target_id"`
	Outcome    string         `json:"outcome"`
	Details    map[string]any `json:"details"`
}

type PolicyRecord struct {
	PolicyID  string    `json:"policy_id"`
	Version   int       `json:"version"`
	Module    string    `json:"module"`
	Mode      string    `json:"mode"`
	Scope     string    `json:"scope"`
	Action    string    `json:"action"`
	Enabled   bool      `json:"enabled"`
	Creator   string    `json:"creator"`
	UpdatedAt time.Time `json:"updated_at"`
}

type TableCounts struct {
	Events    int64 `json:"events"`
	Alerts    int64 `json:"alerts"`
	AuditLogs int64 `json:"audit_logs"`
	Policies  int64 `json:"policies"`
}

type AuditLogger interface {
	RecordAudit(ctx context.Context, entry AuditEntry) error
}

type Repository interface {
	AuditLogger
	UpsertHost(ctx context.Context, host HostInfo) error
	ListHosts(ctx context.Context) ([]HostInfo, error)
	InsertEventsBatch(ctx context.Context, events []schema.SecurityEvent) error
	ListRecentEvents(ctx context.Context, limit int) ([]EventRecord, error)
	InsertAlertWithAudit(ctx context.Context, alert schema.Alert) error
	ListAlerts(ctx context.Context, limit int) ([]AlertRecord, error)
	AcknowledgeAlert(ctx context.Context, id int64, actor string) error
	UpsertModuleStatus(ctx context.Context, status ModuleHealth) error
	ListModuleStatus(ctx context.Context) ([]ModuleHealth, error)
	ListAuditLogs(ctx context.Context, limit int) ([]AuditRecord, error)
	ListPolicies(ctx context.Context) ([]PolicyRecord, error)
	UpdatePoliciesMode(ctx context.Context, mode, actor string) error
	EnforceRetention(ctx context.Context, maxAge time.Duration, maxRows int64) (int64, error)
	Counts(ctx context.Context) (TableCounts, error)
	Close() error
}
