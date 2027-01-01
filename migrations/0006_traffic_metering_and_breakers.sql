-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

-- =============================================================================
-- MIGRATION 0006: Traffic Metering (300s Paired Buckets, Rollups, Shared Pool Ledger, Policies, Breakers, Destruction Countdowns)
-- =============================================================================

-- UTC half-open 300s fact buckets [bucket_start, bucket_end). NULL bytes = missing (never 0).
CREATE TABLE traffic_metric_buckets_300s (
    id                          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    instance_id                 uuid NOT NULL,
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    resource_generation         bigint NOT NULL,
    billing_period_month        date NOT NULL,
    bucket_start                timestamptz NOT NULL,
    bucket_end                  timestamptz NOT NULL,
    bytes_in                    bigint CHECK (bytes_in IS NULL OR bytes_in >= 0),
    bytes_out                   bigint CHECK (bytes_out IS NULL OR bytes_out >= 0),
    bytes_total                 bigint GENERATED ALWAYS AS (
        CASE WHEN bytes_in IS NOT NULL AND bytes_out IS NOT NULL THEN bytes_in + bytes_out ELSE NULL END
    ) STORED,
    both_directions_valid       boolean GENERATED ALWAYS AS (bytes_in IS NOT NULL AND bytes_out IS NOT NULL) STORED,
    data_quality                text NOT NULL DEFAULT 'valid' CHECK (data_quality IN ('valid', 'delayed', 'partial', 'missing', 'negative_anomaly', 'stale', 'pending_verification', 'unverified_split')),
    source                      text NOT NULL DEFAULT 'lightsail_5m' CHECK (source IN ('lightsail_5m', 'lightsail_coarse_backfill')),
    revision                    integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
    collected_at                timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT chk_bucket_300s_width CHECK (bucket_end = bucket_start + interval '5 minutes'),
    CONSTRAINT chk_bucket_300s_utc_month CHECK (
        EXTRACT(DAY FROM billing_period_month) = 1
        AND (bucket_start AT TIME ZONE 'UTC') >= billing_period_month::timestamp
        AND (bucket_start AT TIME ZONE 'UTC') < (billing_period_month + interval '1 month')::timestamp
    ),
    CONSTRAINT fk_bucket_300s_instance FOREIGN KEY (instance_id, resource_generation)
        REFERENCES instances(id, resource_generation),
    CONSTRAINT uq_bucket_300s_key UNIQUE (instance_id, resource_generation, billing_period_month, bucket_start)
);

CREATE INDEX idx_buckets_300s_instance_range
    ON traffic_metric_buckets_300s (instance_id, resource_generation, bucket_start DESC);
CREATE INDEX idx_buckets_300s_tenant_month
    ON traffic_metric_buckets_300s (tenant_user_id, billing_period_month, bucket_start DESC)
    WHERE tenant_user_id IS NOT NULL;
CREATE INDEX idx_buckets_300s_account_month
    ON traffic_metric_buckets_300s (cloud_account_id, billing_period_month, bucket_start);

-- Cross-ownership / rebuild spanning bucket quarantine ledger (never attributed to two users).
CREATE TABLE traffic_pending_verification_ledger (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    instance_id                 uuid NOT NULL REFERENCES instances(id),
    resource_generation         bigint NOT NULL,
    billing_period_month        date NOT NULL,
    bucket_start                timestamptz NOT NULL,
    bucket_end                  timestamptz NOT NULL,
    bytes_in                    bigint,
    bytes_out                   bigint,
    candidate_user_ids          uuid[] NOT NULL DEFAULT '{}',
    reason                      text NOT NULL,
    resolution_status           text NOT NULL DEFAULT 'pending' CHECK (resolution_status IN ('pending', 'attributed', 'unattributed_pool_only')),
    resolved_user_id            uuid REFERENCES users(id),
    resolved_at                 timestamptz,
    created_at                  timestamptz NOT NULL DEFAULT now()
);

-- Non-overlapping hourly summaries for 30-day charts (PERF-01).
CREATE TABLE traffic_rollups_hourly (
    id                          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    instance_id                 uuid NOT NULL,
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    resource_generation         bigint NOT NULL,
    billing_period_month        date NOT NULL,
    bucket_start                timestamptz NOT NULL,
    bytes_in                    bigint NOT NULL DEFAULT 0 CHECK (bytes_in >= 0),
    bytes_out                   bigint NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
    bytes_total                 bigint GENERATED ALWAYS AS (bytes_in + bytes_out) STORED,
    expected_buckets            smallint NOT NULL DEFAULT 12 CHECK (expected_buckets > 0),
    valid_buckets               smallint NOT NULL DEFAULT 0 CHECK (valid_buckets >= 0),
    missing_buckets             smallint NOT NULL DEFAULT 0 CHECK (missing_buckets >= 0),
    coverage_source             text NOT NULL DEFAULT '300s_agg' CHECK (coverage_source IN ('300s_agg', 'coarse_backfill', 'mixed')),
    revision                    integer NOT NULL DEFAULT 1,
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_rollup_hourly_instance FOREIGN KEY (instance_id, resource_generation)
        REFERENCES instances(id, resource_generation),
    CONSTRAINT uq_rollup_hourly_key UNIQUE (instance_id, resource_generation, billing_period_month, bucket_start)
);

CREATE INDEX idx_rollup_hourly_inst_range
    ON traffic_rollups_hourly (instance_id, resource_generation, bucket_start DESC);
CREATE INDEX idx_rollup_hourly_tenant_range
    ON traffic_rollups_hourly (tenant_user_id, bucket_start DESC)
    WHERE tenant_user_id IS NOT NULL;

CREATE TABLE traffic_rollups_daily (
    id                          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    instance_id                 uuid NOT NULL,
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    resource_generation         bigint NOT NULL,
    billing_period_month        date NOT NULL,
    bucket_date                 date NOT NULL,
    bytes_in                    bigint NOT NULL DEFAULT 0 CHECK (bytes_in >= 0),
    bytes_out                   bigint NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
    bytes_total                 bigint GENERATED ALWAYS AS (bytes_in + bytes_out) STORED,
    valid_hours                 smallint NOT NULL DEFAULT 0,
    missing_hours               smallint NOT NULL DEFAULT 0,
    coverage_source             text NOT NULL DEFAULT 'hourly_agg' CHECK (coverage_source IN ('hourly_agg', 'coarse_backfill', 'mixed')),
    revision                    integer NOT NULL DEFAULT 1,
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_rollup_daily_instance FOREIGN KEY (instance_id, resource_generation)
        REFERENCES instances(id, resource_generation),
    CONSTRAINT uq_rollup_daily_key UNIQUE (instance_id, resource_generation, billing_period_month, bucket_date)
);

CREATE TABLE traffic_rollups_monthly (
    id                          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    instance_id                 uuid NOT NULL,
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    resource_generation         bigint NOT NULL,
    billing_period_month        date NOT NULL CHECK (EXTRACT(DAY FROM billing_period_month) = 1),
    bytes_in                    bigint NOT NULL DEFAULT 0 CHECK (bytes_in >= 0),
    bytes_out                   bigint NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
    bytes_total                 bigint GENERATED ALWAYS AS (bytes_in + bytes_out) STORED,
    control_quota_bytes         bigint,
    completeness_pct_bps        integer NOT NULL DEFAULT 0 CHECK (completeness_pct_bps BETWEEN 0 AND 10000),
    has_gaps                    boolean NOT NULL DEFAULT false,
    last_bucket_end             timestamptz,
    revision                    integer NOT NULL DEFAULT 1,
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_rollup_monthly_instance FOREIGN KEY (instance_id, resource_generation)
        REFERENCES instances(id, resource_generation),
    CONSTRAINT uq_rollup_monthly_key UNIQUE (instance_id, resource_generation, billing_period_month)
);

CREATE INDEX idx_rollup_monthly_tenant ON traffic_rollups_monthly (tenant_user_id, billing_period_month DESC) WHERE tenant_user_id IS NOT NULL;

-- AWS Shared Pool Billing-Period Historical Ledger (NET-02: survives deletes/rebuilds/cross-user).
CREATE TABLE traffic_shared_pool_ledger (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    region                      text NOT NULL,
    equivalence_group_key       text NOT NULL REFERENCES bundle_equivalence_groups(group_key),
    billing_period_month        date NOT NULL CHECK (EXTRACT(DAY FROM billing_period_month) = 1),
    pool_limit_bytes            bigint CHECK (pool_limit_bytes IS NULL OR pool_limit_bytes >= 0),
    is_quota_known              boolean NOT NULL DEFAULT true,
    active_instance_count       integer NOT NULL DEFAULT 0,
    deleted_instance_count      integer NOT NULL DEFAULT 0,
    consumed_in_bytes           bigint NOT NULL DEFAULT 0 CHECK (consumed_in_bytes >= 0),
    consumed_out_bytes          bigint NOT NULL DEFAULT 0 CHECK (consumed_out_bytes >= 0),
    consumed_total_bytes        bigint GENERATED ALWAYS AS (consumed_in_bytes + consumed_out_bytes) STORED,
    billable_overage_out_bytes  bigint NOT NULL DEFAULT 0 CHECK (billable_overage_out_bytes >= 0),
    unverified_bytes            bigint NOT NULL DEFAULT 0 CHECK (unverified_bytes >= 0),
    revision                    bigint NOT NULL DEFAULT 1,
    last_reconciled_at          timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (cloud_account_id, region, equivalence_group_key, billing_period_month)
);

-- Multi-scope traffic rules ('instance', 'user', 'shared_pool') + multi-tier thresholds + pool auto-destroy grants.
CREATE TABLE traffic_rules (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    scope_type                  text NOT NULL CHECK (scope_type IN ('instance', 'user', 'shared_pool')),
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid REFERENCES cloud_accounts(id),
    instance_id                 uuid,
    region                      text,
    equivalence_group_key       text REFERENCES bundle_equivalence_groups(group_key),
    control_limit_bytes         bigint CHECK (control_limit_bytes IS NULL OR control_limit_bytes >= 0),
    admin_ceiling_bytes         bigint CHECK (admin_ceiling_bytes IS NULL OR admin_ceiling_bytes >= 0),
    reserve_bytes               bigint NOT NULL DEFAULT 0 CHECK (reserve_bytes >= 0),
    accelerate_collection       boolean NOT NULL DEFAULT false,
    block_create_on_exceed      boolean NOT NULL DEFAULT false,
    max_affected_instances      integer CHECK (max_affected_instances IS NULL OR max_affected_instances > 0),
    selection_order             text CHECK (selection_order IS NULL OR selection_order IN ('highest_usage', 'lowest_usage', 'newest_first', 'oldest_first')),
    excluded_instance_ids       uuid[] NOT NULL DEFAULT '{}',
    countdown_minutes           integer NOT NULL DEFAULT 30 CHECK (countdown_minutes >= 1),
    snapshot_before_destroy     boolean NOT NULL DEFAULT false,
    post_stop_destroy_delay_sec integer CHECK (post_stop_destroy_delay_sec IS NULL OR post_stop_destroy_delay_sec >= 0),
    consecutive_required        smallint NOT NULL DEFAULT 3 CHECK (consecutive_required >= 1),
    stale_after_seconds         integer NOT NULL DEFAULT 900 CHECK (stale_after_seconds >= 300),
    enabled                     boolean NOT NULL DEFAULT true,
    policy_version              bigint NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
    updated_by_user_id          uuid REFERENCES users(id),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT chk_traffic_rule_scope CHECK (
        (scope_type = 'instance' AND instance_id IS NOT NULL AND tenant_user_id IS NOT NULL AND cloud_account_id IS NOT NULL) OR
        (scope_type = 'user' AND tenant_user_id IS NOT NULL AND instance_id IS NULL) OR
        (scope_type = 'shared_pool' AND cloud_account_id IS NOT NULL AND region IS NOT NULL AND equivalence_group_key IS NOT NULL AND instance_id IS NULL)
    ),
    CONSTRAINT fk_traffic_rule_instance FOREIGN KEY (instance_id, tenant_user_id, cloud_account_id)
        REFERENCES instances(id, tenant_user_id, cloud_account_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX uq_traffic_rules_instance ON traffic_rules (instance_id) WHERE scope_type = 'instance';
CREATE UNIQUE INDEX uq_traffic_rules_user ON traffic_rules (tenant_user_id) WHERE scope_type = 'user';
CREATE UNIQUE INDEX uq_traffic_rules_shared_pool ON traffic_rules (cloud_account_id, region, equivalence_group_key) WHERE scope_type = 'shared_pool';

CREATE TRIGGER trg_traffic_rules_touch_updated_at
    BEFORE UPDATE ON traffic_rules
    FOR EACH ROW EXECUTE FUNCTION fn_touch_updated_at();

CREATE TABLE traffic_rule_tiers (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    traffic_rule_id             uuid NOT NULL REFERENCES traffic_rules(id) ON DELETE CASCADE,
    tier_order                  smallint NOT NULL CHECK (tier_order >= 1),
    threshold_kind              text NOT NULL CHECK (threshold_kind IN ('percent_bps', 'absolute_bytes')),
    threshold_value             bigint NOT NULL CHECK (threshold_value > 0),
    action_mode                 text NOT NULL DEFAULT 'notify_only' CHECK (action_mode IN (
        'notify_only', 'stop', 'destroy_notify', 'snapshot_then_destroy', 'stop_then_delay_destroy'
    )),
    enabled                     boolean NOT NULL DEFAULT true,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT chk_tier_percent_bps CHECK (threshold_kind <> 'percent_bps' OR threshold_value <= 10000),
    UNIQUE (traffic_rule_id, tier_order)
);

-- Explicit per-instance authorization for shared-pool auto-destruction (default OFF).
CREATE TABLE traffic_pool_auto_destroy_grants (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    traffic_rule_id             uuid NOT NULL REFERENCES traffic_rules(id) ON DELETE CASCADE,
    instance_id                 uuid NOT NULL,
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    resource_generation         bigint NOT NULL,
    authorized                  boolean NOT NULL DEFAULT false,
    authorized_by_user_id       uuid NOT NULL REFERENCES users(id),
    authorized_at               timestamptz NOT NULL DEFAULT now(),
    revoked_at                  timestamptz,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_tpadg_instance FOREIGN KEY (instance_id, tenant_user_id, cloud_account_id)
        REFERENCES instances(id, tenant_user_id, cloud_account_id) ON DELETE CASCADE,
    CONSTRAINT fk_tpadg_instance_gen FOREIGN KEY (instance_id, tenant_user_id, resource_generation)
        REFERENCES instances(id, tenant_user_id, resource_generation),
    UNIQUE (traffic_rule_id, instance_id, resource_generation)
);

CREATE TABLE traffic_threshold_events (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scope_type                  text NOT NULL CHECK (scope_type IN ('instance', 'user', 'shared_pool', 'account')),
    scope_id                    text NOT NULL,
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid REFERENCES cloud_accounts(id),
    billing_period_month        date NOT NULL CHECK (EXTRACT(DAY FROM billing_period_month) = 1),
    rule_level                  text NOT NULL CHECK (rule_level IN ('warn', 'critical', 'breaker_trip', 'post_stop_destroy', 'stale_halt')),
    event_generation            bigint NOT NULL DEFAULT 1,
    policy_version              bigint NOT NULL DEFAULT 1,
    measured_bytes              bigint,
    limit_bytes                 bigint,
    evidence_json               jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (scope_type, scope_id, billing_period_month, rule_level, event_generation)
);

CREATE TABLE circuit_breaker_locks (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scope_type                  text NOT NULL CHECK (scope_type IN ('instance', 'shared_pool', 'user_monthly')),
    instance_id                 uuid,
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    resource_generation         bigint,
    billing_period_month        date NOT NULL CHECK (EXTRACT(DAY FROM billing_period_month) = 1),
    lock_status                 text NOT NULL DEFAULT 'clear' CHECK (lock_status IN (
        'clear', 'active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring', 'released'
    )),
    consecutive_confirmations   smallint NOT NULL DEFAULT 0 CHECK (consecutive_confirmations >= 0),
    last_confirmed_bucket_end   timestamptz,
    evidence_sealed             jsonb NOT NULL DEFAULT '{}'::jsonb,
    tripped_at                  timestamptz,
    released_at                 timestamptz,
    released_by_user_id         uuid REFERENCES users(id),
    release_reason              text,
    version                     bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_cbl_instance FOREIGN KEY (instance_id, tenant_user_id, resource_generation)
        REFERENCES instances(id, tenant_user_id, resource_generation)
);

CREATE UNIQUE INDEX uq_breaker_active_instance
    ON circuit_breaker_locks (instance_id, billing_period_month)
    WHERE instance_id IS NOT NULL AND lock_status IN ('active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring');

-- Tier-3 Manual Stop & Maintenance Locks (JOB-02, JOB-03, ID-02).
CREATE TABLE maintenance_locks (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    instance_id                 uuid NOT NULL,
    lock_type                   text NOT NULL CHECK (lock_type IN ('manual_stop', 'maintenance')),
    reason                      text NOT NULL DEFAULT '',
    expires_at                  timestamptz,
    released_at                 timestamptz,
    created_by                  uuid NOT NULL REFERENCES users(id),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_maint_lock_instance FOREIGN KEY (instance_id, tenant_user_id, cloud_account_id)
        REFERENCES instances(id, tenant_user_id, cloud_account_id) ON DELETE CASCADE
);

CREATE INDEX idx_maintenance_locks_active
    ON maintenance_locks (instance_id, lock_type)
    WHERE released_at IS NULL;

CREATE TRIGGER trg_maintenance_locks_touch_updated_at
    BEFORE UPDATE ON maintenance_locks
    FOR EACH ROW EXECUTE FUNCTION fn_touch_updated_at();

CREATE TABLE destruction_countdowns (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    instance_id                 uuid NOT NULL,
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    resource_generation         bigint NOT NULL,
    trigger_path                text NOT NULL CHECK (trigger_path IN ('traffic_threshold', 'post_stop_delay', 'pure_expiry')),
    policy_id                   uuid,
    policy_version              bigint NOT NULL DEFAULT 1,
    schedule_version            bigint NOT NULL DEFAULT 1,
    status                      text NOT NULL DEFAULT 'pending_pre_notice' CHECK (status IN (
        'pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying', 'snapshotting_prereq',
        'committing', 'deleting_cloud', 'cleaning_up_dependents', 'completed', 'cancelled',
        'snapshot_failed_aborted', 'waiting_manual_verification', 'unknown_outcome_reconciling'
    )),
    notice_accepted             boolean NOT NULL DEFAULT false,
    notice_receipt_id           text,
    notice_sent_at              timestamptz,
    notice_accepted_at          timestamptz,
    snapshot_before_destroy     boolean NOT NULL DEFAULT false,
    evidence_sealed_at          timestamptz,
    evidence_payload            jsonb NOT NULL DEFAULT '{}'::jsonb,
    countdown_started_at        timestamptz,
    scheduled_destroy_at        timestamptz,
    final_verified_at           timestamptz,
    cancelled_at                timestamptz,
    cancelled_by_user_id        uuid REFERENCES users(id),
    cancel_reason               text,
    version                     bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_dc_instance FOREIGN KEY (instance_id, tenant_user_id, resource_generation)
        REFERENCES instances(id, tenant_user_id, resource_generation)
);

CREATE UNIQUE INDEX uq_destruction_active_instance
    ON destruction_countdowns (instance_id, resource_generation)
    WHERE status IN (
        'pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying', 'snapshotting_prereq',
        'committing', 'deleting_cloud', 'cleaning_up_dependents',
        'waiting_manual_verification', 'unknown_outcome_reconciling'
    );
CREATE INDEX idx_destruction_due
    ON destruction_countdowns (scheduled_destroy_at ASC)
    WHERE status = 'countdown_waiting';
