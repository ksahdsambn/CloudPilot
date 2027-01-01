-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

-- =============================================================================
-- MIGRATION 0011: Append-Only Audit, Cloud API Logs, Login Logs, Backups, Retention, Overview Pre-Aggregates (LOG-01, OPS-02, PERF-01)
-- =============================================================================

CREATE TABLE audit_logs (
    id                          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    external_id                 uuid NOT NULL DEFAULT gen_random_uuid(),
    occurred_at                 timestamptz NOT NULL DEFAULT now(),
    actor_user_id               uuid REFERENCES users(id),
    beneficiary_user_id         uuid REFERENCES users(id),
    auth_identity_type          text NOT NULL CHECK (auth_identity_type IN ('session', 'api_token', 'cli', 'scheduler', 'system')),
    source_ip                   inet,
    entry_point                 text NOT NULL CHECK (entry_point IN ('ui', 'api_token', 'scheduler', 'worker', 'cli')),
    cloud_account_id            uuid REFERENCES cloud_accounts(id),
    region                      text,
    instance_id                 uuid REFERENCES instances(id),
    resource_generation         bigint,
    action                      text NOT NULL,
    policy_id                   uuid,
    threshold_evidence          jsonb,
    before_state                jsonb,
    after_state                 jsonb,
    request_id                  text,
    aws_request_id              text,
    job_id                      uuid REFERENCES jobs(id),
    attempt_count               integer NOT NULL DEFAULT 1 CHECK (attempt_count >= 1),
    duration_ms                 integer CHECK (duration_ms IS NULL OR duration_ms >= 0),
    outcome                     text NOT NULL CHECK (outcome IN ('intent', 'succeeded', 'failed', 'denied', 'cancelled', 'unknown_outcome')),
    error_code                  text
);

-- Tailored for PERF-01 1,000,000 audit rows:
CREATE INDEX idx_audit_logs_timeline ON audit_logs (occurred_at DESC, id DESC);
CREATE INDEX idx_audit_logs_beneficiary ON audit_logs (beneficiary_user_id, occurred_at DESC, id DESC) WHERE beneficiary_user_id IS NOT NULL;
CREATE INDEX idx_audit_logs_actor ON audit_logs (actor_user_id, occurred_at DESC, id DESC) WHERE actor_user_id IS NOT NULL;
CREATE INDEX idx_audit_logs_instance ON audit_logs (instance_id, occurred_at DESC, id DESC) WHERE instance_id IS NOT NULL;
CREATE INDEX idx_audit_logs_request_id ON audit_logs (request_id) WHERE request_id IS NOT NULL;
CREATE INDEX idx_audit_logs_aws_req_id ON audit_logs (aws_request_id) WHERE aws_request_id IS NOT NULL;

CREATE TRIGGER trg_audit_logs_append_only
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION fn_enforce_append_only_audit();

CREATE TABLE cloud_api_logs (
    id                          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at                 timestamptz NOT NULL DEFAULT now(),
    request_id                  text,
    job_id                      uuid REFERENCES jobs(id),
    cloud_account_id            uuid REFERENCES cloud_accounts(id),
    region                      text,
    service_name                text NOT NULL,
    operation                   text NOT NULL,
    aws_request_id              text,
    http_status                 integer,
    duration_ms                 integer NOT NULL CHECK (duration_ms >= 0),
    throttled                   boolean NOT NULL DEFAULT false,
    outcome                     text NOT NULL CHECK (outcome IN ('succeeded', 'throttled', 'transient_error', 'permission_denied', 'client_error', 'timeout_unknown')),
    error_code                  text
);

CREATE INDEX idx_cloud_api_logs_timeline ON cloud_api_logs (occurred_at DESC, id DESC);
CREATE INDEX idx_cloud_api_logs_account ON cloud_api_logs (cloud_account_id, occurred_at DESC);

CREATE TRIGGER trg_cloud_api_logs_append_only
    BEFORE UPDATE OR DELETE ON cloud_api_logs
    FOR EACH ROW EXECUTE FUNCTION fn_enforce_append_only_audit();

CREATE TABLE login_audit_logs (
    id                          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at                 timestamptz NOT NULL DEFAULT now(),
    user_id                     uuid REFERENCES users(id),
    username_attempted          text NOT NULL DEFAULT '',
    source_ip                   inet,
    user_agent                  text NOT NULL DEFAULT '',
    auth_method                 text NOT NULL CHECK (auth_method IN ('password', 'totp', 'passkey', 'recovery_code', 'bootstrap', 'invite')),
    outcome                     text NOT NULL CHECK (outcome IN ('succeeded', 'failed', 'rate_limited', 'mfa_required')),
    failure_reason              text
);

CREATE INDEX idx_login_audit_timeline ON login_audit_logs (occurred_at DESC, id DESC);
CREATE INDEX idx_login_audit_user ON login_audit_logs (user_id, occurred_at DESC, id DESC) WHERE user_id IS NOT NULL;

CREATE TRIGGER trg_login_audit_logs_append_only
    BEFORE UPDATE OR DELETE ON login_audit_logs
    FOR EACH ROW EXECUTE FUNCTION fn_enforce_append_only_audit();

CREATE TABLE backup_records (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    backup_type                 text NOT NULL CHECK (backup_type IN ('manual', 'scheduled', 'pre_upgrade')),
    storage_target              text NOT NULL,
    manifest_sha256             bytea NOT NULL,
    encryption_key_version      integer NOT NULL CHECK (encryption_key_version >= 1),
    size_bytes                  bigint NOT NULL CHECK (size_bytes >= 0),
    pg_snapshot_id              text,
    status                      text NOT NULL CHECK (status IN ('creating', 'ready', 'verified', 'failed', 'expired')),
    started_at                  timestamptz NOT NULL DEFAULT now(),
    completed_at                timestamptz,
    verified_at                 timestamptz,
    expires_at                  timestamptz NOT NULL,
    triggered_by_user_id        uuid REFERENCES users(id),
    error_message               text
);

CREATE INDEX idx_backup_records_created ON backup_records (started_at DESC);

CREATE TABLE system_reconciliation_state (
    singleton_id                smallint PRIMARY KEY DEFAULT 1 CHECK (singleton_id = 1),
    mutations_paused            boolean NOT NULL DEFAULT false,
    pause_reason                text,
    last_restore_at             timestamptz,
    last_reconciled_at          timestamptz,
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO system_reconciliation_state (singleton_id, mutations_paused)
VALUES (1, false)
ON CONFLICT (singleton_id) DO NOTHING;

CREATE TABLE data_retention_policies (
    dataset_name                text PRIMARY KEY CHECK (dataset_name IN (
        'traffic_metric_buckets_300s', 'traffic_rollups_hourly', 'traffic_rollups_daily',
        'audit_logs', 'cloud_api_logs', 'login_audit_logs', 'jobs', 'notification_outbox', 'backup_records'
    )),
    retain_days                 integer NOT NULL CHECK (retain_days >= 1),
    require_billing_archive     boolean NOT NULL DEFAULT false,
    last_archived_before        timestamptz,
    last_pruned_at              timestamptz,
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO data_retention_policies (dataset_name, retain_days, require_billing_archive) VALUES
    ('traffic_metric_buckets_300s', 45, true),
    ('traffic_rollups_hourly', 365, true),
    ('traffic_rollups_daily', 1095, false),
    ('audit_logs', 365, false),
    ('cloud_api_logs', 90, false),
    ('login_audit_logs', 180, false),
    ('jobs', 90, false),
    ('notification_outbox', 90, false),
    ('backup_records', 30, false)
ON CONFLICT (dataset_name) DO NOTHING;

CREATE TABLE billing_period_archives (
    billing_period_month        date PRIMARY KEY CHECK (EXTRACT(DAY FROM billing_period_month) = 1),
    archive_status              text NOT NULL CHECK (archive_status IN ('open', 'closing', 'archived_verified')),
    archive_checksum_sha256     bytea,
    archived_at                 timestamptz,
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

-- PERF-01 Pre-Aggregated Overview Read Models (eliminates full-table scans on 15% overview traffic).
CREATE TABLE overview_user_aggregates (
    tenant_user_id              uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    total_instances             integer NOT NULL DEFAULT 0,
    running_instances           integer NOT NULL DEFAULT 0,
    stopped_instances           integer NOT NULL DEFAULT 0,
    protected_instances         integer NOT NULL DEFAULT 0,
    breaker_locked_instances    integer NOT NULL DEFAULT 0,
    pending_destructions        integer NOT NULL DEFAULT 0,
    active_alerts               integer NOT NULL DEFAULT 0,
    active_jobs                 integer NOT NULL DEFAULT 0,
    failed_jobs_24h             integer NOT NULL DEFAULT 0,
    billing_period_month        date NOT NULL DEFAULT (date_trunc('month', (now() AT TIME ZONE 'UTC'))::date),
    month_bytes_in              bigint NOT NULL DEFAULT 0,
    month_bytes_out             bigint NOT NULL DEFAULT 0,
    month_estimated_cost        numeric(20,6) NOT NULL DEFAULT 0,
    cost_currency               char(3) NOT NULL DEFAULT 'USD',
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE overview_global_aggregates (
    singleton_id                smallint PRIMARY KEY DEFAULT 1 CHECK (singleton_id = 1),
    total_accounts              integer NOT NULL DEFAULT 0,
    enabled_accounts            integer NOT NULL DEFAULT 0,
    unassigned_instances        integer NOT NULL DEFAULT 0,
    total_instances             integer NOT NULL DEFAULT 0,
    running_instances           integer NOT NULL DEFAULT 0,
    stopped_instances           integer NOT NULL DEFAULT 0,
    breaker_locked_instances    integer NOT NULL DEFAULT 0,
    pending_destructions        integer NOT NULL DEFAULT 0,
    active_alerts               integer NOT NULL DEFAULT 0,
    active_jobs                 integer NOT NULL DEFAULT 0,
    unknown_outcome_jobs        integer NOT NULL DEFAULT 0,
    billing_period_month        date NOT NULL DEFAULT (date_trunc('month', (now() AT TIME ZONE 'UTC'))::date),
    month_bytes_in              bigint NOT NULL DEFAULT 0,
    month_bytes_out             bigint NOT NULL DEFAULT 0,
    month_estimated_cost        numeric(20,6) NOT NULL DEFAULT 0,
    cost_currency               char(3) NOT NULL DEFAULT 'USD',
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO overview_global_aggregates (singleton_id) VALUES (1) ON CONFLICT (singleton_id) DO NOTHING;
