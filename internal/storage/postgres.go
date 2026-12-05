package storage

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/salih/kernel-shield/internal/schema"
)

//go:embed migrations/001_init.sql
var initMigrationSQL string

type PostgresRepo struct {
	db *sql.DB
}

func NewPostgresRepo(ctx context.Context, dsn string) (*PostgresRepo, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("sql.Open failed: %w", err)
	}

	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(15 * time.Minute)

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("postgres ping failed: %w", err)
	}

	repo := &PostgresRepo{db: db}
	if err := repo.verifySchema(pingCtx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return repo, nil
}

func (r *PostgresRepo) verifySchema(ctx context.Context) error {
	var count int
	err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = 'public'
		  AND table_name IN ('hosts','events','alerts','policies','audit_logs','module_status','users')
	`).Scan(&count)
	if err != nil {
		return fmt.Errorf("schema check failed: %w", err)
	}
	if count == 7 {
		return nil
	}
	if _, err := r.db.ExecContext(ctx, initMigrationSQL); err != nil {
		return fmt.Errorf("schema missing (%d/7 tables) and auto-migration failed: %w", count, err)
	}
	return nil
}

func (r *PostgresRepo) UpsertHost(ctx context.Context, host HostInfo) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO hosts (host_id, hostname, os_name, kernel_version, arch, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, NOW())
		ON CONFLICT (host_id) DO UPDATE SET
			hostname = EXCLUDED.hostname,
			os_name = EXCLUDED.os_name,
			kernel_version = EXCLUDED.kernel_version,
			arch = EXCLUDED.arch,
			last_seen_at = NOW()
	`, host.HostID, host.Hostname, host.OSName, host.KernelVersion, host.Arch)
	return err
}

func (r *PostgresRepo) ListHosts(ctx context.Context) ([]HostInfo, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT host_id, hostname, os_name, kernel_version, arch, last_seen_at
		FROM hosts ORDER BY last_seen_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []HostInfo
	for rows.Next() {
		var h HostInfo
		if err := rows.Scan(&h.HostID, &h.Hostname, &h.OSName, &h.KernelVersion, &h.Arch, &h.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (r *PostgresRepo) InsertEventsBatch(ctx context.Context, events []schema.SecurityEvent) error {
	if len(events) == 0 {
		return nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO events (
			schema_version, event_seq, occurred_at, kernel_time_ns, host_id,
			module, event_type, pid, ppid, uid, gid,
			process_name, parent_name, executable, exit_code, severity, attributes
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17::jsonb)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, ev := range events {
		attrsJSON, err := json.Marshal(ev.Attributes)
		if err != nil || ev.Attributes == nil {
			attrsJSON = []byte("{}")
		}
		if _, err := stmt.ExecContext(ctx,
			ev.SchemaVersion, int64(ev.EventID), ev.Timestamp, int64(ev.KernelTimeNs), ev.HostID,
			ev.Module, ev.EventType, int(ev.PID), int(ev.PPID), int(ev.UID), int(ev.GID),
			ev.ProcessName, ev.ParentName, ev.Executable, int(ev.ExitCode), ev.Severity, string(attrsJSON),
		); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (r *PostgresRepo) ListRecentEvents(ctx context.Context, limit int) ([]EventRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, occurred_at, module, event_type, pid, uid, process_name, executable, severity, attributes
		FROM events ORDER BY id DESC LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []EventRecord
	for rows.Next() {
		var e EventRecord
		var pid, uid int
		var attrsRaw []byte
		if err := rows.Scan(&e.ID, &e.OccurredAt, &e.Module, &e.EventType, &pid, &uid, &e.ProcessName, &e.Executable, &e.Severity, &attrsRaw); err != nil {
			return nil, err
		}
		e.PID = uint32(pid)
		e.UID = uint32(uid)
		_ = json.Unmarshal(attrsRaw, &e.Attributes)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (r *PostgresRepo) InsertAlertWithAudit(ctx context.Context, alert schema.Alert) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	evJSON, err := json.Marshal(alert.Event)
	if err != nil {
		evJSON = []byte("{}")
	}

	var alertID int64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO alerts (
			host_id, rule_id, rule_name, severity, risk_score,
			description, module, pid, uid, process_name, event_data
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb)
		RETURNING id
	`,
		alert.Event.HostID, alert.RuleID, alert.RuleName, alert.Severity, alert.RiskScore,
		alert.Description, alert.Event.Module, int(alert.Event.PID), int(alert.Event.UID),
		alert.Event.ProcessName, string(evJSON),
	).Scan(&alertID)
	if err != nil {
		return err
	}

	auditDetails, _ := json.Marshal(map[string]any{
		"rule_id":    alert.RuleID,
		"severity":   alert.Severity,
		"risk_score": alert.RiskScore,
		"pid":        alert.Event.PID,
		"process":    alert.Event.ProcessName,
	})

	_, err = tx.ExecContext(ctx, `
		INSERT INTO audit_logs (actor, action, target_type, target_id, outcome, details)
		VALUES ('detection_engine', 'alert_generated', 'alert', $1, 'recorded', $2::jsonb)
	`, fmt.Sprintf("%d", alertID), string(auditDetails))
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (r *PostgresRepo) ListAlerts(ctx context.Context, limit int) ([]AlertRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, created_at, host_id, rule_id, rule_name, severity, risk_score, description, module, pid, uid, process_name, status
		FROM alerts ORDER BY id DESC LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AlertRecord
	for rows.Next() {
		var a AlertRecord
		var pid, uid int
		if err := rows.Scan(&a.ID, &a.CreatedAt, &a.HostID, &a.RuleID, &a.RuleName, &a.Severity, &a.RiskScore, &a.Description, &a.Module, &pid, &uid, &a.ProcessName, &a.Status); err != nil {
			return nil, err
		}
		a.PID = uint32(pid)
		a.UID = uint32(uid)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (r *PostgresRepo) AcknowledgeAlert(ctx context.Context, id int64, actor string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `UPDATE alerts SET status = 'acknowledged' WHERE id = $1`, id)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return fmt.Errorf("alert id %d not found", id)
	}

	detailsJSON, _ := json.Marshal(map[string]any{"alert_id": id, "status": "acknowledged"})
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (actor, action, target_type, target_id, outcome, details)
		VALUES ($1, 'alert_acknowledged', 'alert', $2, 'success', $3::jsonb)
	`, actor, fmt.Sprintf("%d", id), string(detailsJSON)); err != nil {
		return err
	}

	return tx.Commit()
}

func (r *PostgresRepo) RecordAudit(ctx context.Context, entry AuditEntry) error {
	detailsJSON, err := json.Marshal(entry.Details)
	if err != nil || entry.Details == nil {
		detailsJSON = []byte("{}")
	}
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO audit_logs (actor, action, target_type, target_id, outcome, details)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb)
	`, entry.Actor, entry.Action, entry.TargetType, entry.TargetID, entry.Outcome, string(detailsJSON))
	return err
}

func (r *PostgresRepo) ListAuditLogs(ctx context.Context, limit int) ([]AuditRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, created_at, actor, action, target_type, target_id, outcome, details
		FROM audit_logs ORDER BY id DESC LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditRecord
	for rows.Next() {
		var a AuditRecord
		var raw []byte
		if err := rows.Scan(&a.ID, &a.CreatedAt, &a.Actor, &a.Action, &a.TargetType, &a.TargetID, &a.Outcome, &raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &a.Details)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (r *PostgresRepo) UpsertModuleStatus(ctx context.Context, s ModuleHealth) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO module_status (module_name, available, mode, processed, kernel_drops, queue_drops, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, NOW())
		ON CONFLICT (module_name) DO UPDATE SET
			available = EXCLUDED.available,
			mode = EXCLUDED.mode,
			processed = EXCLUDED.processed,
			kernel_drops = EXCLUDED.kernel_drops,
			queue_drops = EXCLUDED.queue_drops,
			updated_at = NOW()
	`, s.ModuleName, s.Available, s.Mode, int64(s.Processed), int64(s.KernelDrops), int64(s.QueueDrops))
	return err
}

func (r *PostgresRepo) ListModuleStatus(ctx context.Context) ([]ModuleHealth, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT module_name, available, mode, processed, kernel_drops, queue_drops, updated_at
		FROM module_status ORDER BY module_name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ModuleHealth
	for rows.Next() {
		var m ModuleHealth
		var proc, kdrop, qdrop int64
		if err := rows.Scan(&m.ModuleName, &m.Available, &m.Mode, &proc, &kdrop, &qdrop, &m.UpdatedAt); err != nil {
			return nil, err
		}
		m.Processed = uint64(proc)
		m.KernelDrops = uint64(kdrop)
		m.QueueDrops = uint64(qdrop)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *PostgresRepo) ListPolicies(ctx context.Context) ([]PolicyRecord, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT policy_id, version, module, mode, scope, action, enabled, creator, updated_at
		FROM policies ORDER BY policy_id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PolicyRecord
	for rows.Next() {
		var p PolicyRecord
		if err := rows.Scan(&p.PolicyID, &p.Version, &p.Module, &p.Mode, &p.Scope, &p.Action, &p.Enabled, &p.Creator, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (r *PostgresRepo) UpdatePoliciesMode(ctx context.Context, mode, actor string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE policies SET mode = $1, version = version + 1, updated_at = NOW()
	`, mode); err != nil {
		return err
	}

	detailsJSON, _ := json.Marshal(map[string]any{"new_mode": mode})
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (actor, action, target_type, target_id, outcome, details)
		VALUES ($1, 'policy_mode_changed', 'policy', 'all_policies', 'success', $2::jsonb)
	`, actor, string(detailsJSON)); err != nil {
		return err
	}

	return tx.Commit()
}

func (r *PostgresRepo) EnforceRetention(ctx context.Context, maxAge time.Duration, maxRows int64) (int64, error) {
	cutoff := time.Now().UTC().Add(-maxAge)
	res1, err := r.db.ExecContext(ctx, `DELETE FROM events WHERE occurred_at < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	deleted1, _ := res1.RowsAffected()

	var deleted2 int64
	if maxRows > 0 {
		res2, err := r.db.ExecContext(ctx, `
			DELETE FROM events
			WHERE id < COALESCE((SELECT id FROM events ORDER BY id DESC OFFSET $1 LIMIT 1), 0)
		`, maxRows)
		if err != nil {
			return deleted1, err
		}
		deleted2, _ = res2.RowsAffected()
	}
	return deleted1 + deleted2, nil
}

func (r *PostgresRepo) Counts(ctx context.Context) (TableCounts, error) {
	var c TableCounts
	err := r.db.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM events),
			(SELECT COUNT(*) FROM alerts),
			(SELECT COUNT(*) FROM audit_logs),
			(SELECT COUNT(*) FROM policies)
	`).Scan(&c.Events, &c.Alerts, &c.AuditLogs, &c.Policies)
	return c, err
}

func (r *PostgresRepo) Close() error {
	if r.db != nil {
		return r.db.Close()
	}
	return nil
}
