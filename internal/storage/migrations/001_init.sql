-- KernelShield Initial Schema (7 Core Tables)

CREATE TABLE IF NOT EXISTS hosts (
    host_id        TEXT PRIMARY KEY,
    hostname       TEXT NOT NULL,
    os_name        TEXT NOT NULL,
    kernel_version TEXT NOT NULL,
    arch           TEXT NOT NULL,
    last_seen_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS events (
    id             BIGSERIAL PRIMARY KEY,
    schema_version TEXT NOT NULL,
    event_seq      BIGINT NOT NULL,
    occurred_at    TIMESTAMPTZ NOT NULL,
    kernel_time_ns BIGINT NOT NULL,
    host_id        TEXT NOT NULL REFERENCES hosts(host_id) ON DELETE CASCADE,
    module         TEXT NOT NULL,
    event_type     TEXT NOT NULL,
    pid            INTEGER NOT NULL,
    ppid           INTEGER NOT NULL DEFAULT 0,
    uid            INTEGER NOT NULL,
    gid            INTEGER NOT NULL DEFAULT 0,
    process_name   TEXT NOT NULL,
    parent_name    TEXT NOT NULL DEFAULT '',
    executable     TEXT NOT NULL DEFAULT '',
    exit_code      INTEGER NOT NULL DEFAULT 0,
    severity       TEXT NOT NULL,
    attributes     JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_events_occurred_at ON events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_module_type ON events (module, event_type);
CREATE INDEX IF NOT EXISTS idx_events_pid ON events (pid);
CREATE INDEX IF NOT EXISTS idx_events_attributes_gin ON events USING GIN (attributes);

CREATE TABLE IF NOT EXISTS alerts (
    id           BIGSERIAL PRIMARY KEY,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    host_id      TEXT NOT NULL REFERENCES hosts(host_id) ON DELETE CASCADE,
    rule_id      TEXT NOT NULL,
    rule_name    TEXT NOT NULL,
    severity     TEXT NOT NULL,
    risk_score   INTEGER NOT NULL,
    description  TEXT NOT NULL,
    module       TEXT NOT NULL,
    pid          INTEGER NOT NULL,
    uid          INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'open',
    event_data   JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);

CREATE TABLE IF NOT EXISTS policies (
    policy_id   TEXT PRIMARY KEY,
    version     INTEGER NOT NULL DEFAULT 1,
    module      TEXT NOT NULL,
    mode        TEXT NOT NULL CHECK (mode IN ('observe', 'alert', 'enforce')),
    scope       TEXT NOT NULL,
    action      TEXT NOT NULL,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    creator     TEXT NOT NULL,
    expires_at  TIMESTAMPTZ NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id   TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    details     JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC);

CREATE TABLE IF NOT EXISTS module_status (
    module_name   TEXT PRIMARY KEY,
    available     BOOLEAN NOT NULL,
    mode          TEXT NOT NULL,
    processed     BIGINT NOT NULL DEFAULT 0,
    kernel_drops  BIGINT NOT NULL DEFAULT 0,
    queue_drops   BIGINT NOT NULL DEFAULT 0,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    id            BIGSERIAL PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed default Observe-only policies (Mandatory safe default)
INSERT INTO policies (policy_id, version, module, mode, scope, action, enabled, creator)
VALUES
    ('POL-PROC-DEFAULT', 1, 'process', 'observe', 'all_processes', 'audit', TRUE, 'system'),
    ('POL-FS-DEFAULT',   1, 'filesystem', 'observe', '/tmp/ks_protected', 'audit', TRUE, 'system'),
    ('POL-NET-DEFAULT',  1, 'network', 'observe', 'outbound_connect', 'audit', TRUE, 'system')
ON CONFLICT (policy_id) DO NOTHING;
