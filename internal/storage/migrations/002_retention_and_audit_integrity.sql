-- 002: retention support + protection of audit trail integrity.
-- Per-statement privileges are applied by kernelshield-setup (grants are not migrations).
CREATE INDEX IF NOT EXISTS idx_events_host_time ON events (host_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status, created_at DESC);
COMMENT ON TABLE audit_logs IS 'Append-only for the application role (no UPDATE/DELETE grant).';
