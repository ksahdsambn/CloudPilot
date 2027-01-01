-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

-- =============================================================================
-- MIGRATION 0007: Persistent Job Queue, Idempotency Keys, Resource Mutexes, Schedules, IP Rotation (JOB-01..JOB-03)
-- =============================================================================

CREATE TABLE job_batches (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL REFERENCES users(id),
    actor_user_id               uuid NOT NULL REFERENCES users(id),
    action_type                 text NOT NULL,
    total_items                 integer NOT NULL CHECK (total_items > 0),
    succeeded_items             integer NOT NULL DEFAULT 0,
    failed_items                integer NOT NULL DEFAULT 0,
    cancelled_items             integer NOT NULL DEFAULT 0,
    status                      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'partial_success', 'succeeded', 'failed', 'cancelled')),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE jobs (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    batch_id                    uuid REFERENCES job_batches(id),
    tenant_user_id              uuid REFERENCES users(id),
    actor_user_id               uuid REFERENCES users(id),
    cloud_account_id            uuid REFERENCES cloud_accounts(id),
    instance_id                 uuid REFERENCES instances(id),
    target_resource_generation  bigint,
    policy_version              bigint,
    action_type                 text NOT NULL,
    trigger_source              text NOT NULL CHECK (trigger_source IN ('api', 'ui', 'schedule', 'traffic_policy', 'cost_policy', 'system_sync', 'cli')),
    dedupe_key                  text,
    status                      text NOT NULL DEFAULT 'queued' CHECK (status IN (
        'queued', 'running', 'waiting_cloud', 'waiting_verification', 'retrying', 'succeeded', 'failed', 'cancelled', 'unknown_outcome'
    )),
    priority_lane               smallint NOT NULL DEFAULT 2 CHECK (priority_lane BETWEEN 0 AND 3),
    priority                    integer NOT NULL DEFAULT 100,
    execution_version           bigint NOT NULL DEFAULT 0 CHECK (execution_version >= 0),
    lease_owner                 text,
    lease_expires_at            timestamptz,
    heartbeat_at                timestamptz,
    step_name                   text,
    action_intent_written       boolean NOT NULL DEFAULT false,
    action_intent_id            text,
    attempt_count               integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts                integer NOT NULL DEFAULT 4 CHECK (max_attempts >= 1),
    next_run_at                 timestamptz NOT NULL DEFAULT now(),
    deadline_at                 timestamptz,
    input_ref                   jsonb NOT NULL DEFAULT '{}'::jsonb,
    checkpoint                  jsonb NOT NULL DEFAULT '{}'::jsonb,
    cloud_operation_id          text,
    aws_request_id              text,
    cloud_result                jsonb,
    last_error_code             text,
    last_error_message          text,
    request_id                  text,
    started_at                  timestamptz,
    finished_at                 timestamptz,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_jobs_worker_dequeue
    ON jobs (priority_lane ASC, priority DESC, next_run_at ASC, created_at ASC)
    WHERE status IN ('queued', 'retrying');
CREATE INDEX idx_jobs_lease_expiry
    ON jobs (lease_expires_at ASC)
    WHERE status IN ('running', 'waiting_cloud');
CREATE INDEX idx_jobs_tenant_recent
    ON jobs (tenant_user_id, created_at DESC, id DESC)
    WHERE tenant_user_id IS NOT NULL;
CREATE INDEX idx_jobs_instance_recent
    ON jobs (instance_id, created_at DESC)
    WHERE instance_id IS NOT NULL;
CREATE UNIQUE INDEX uq_jobs_active_dedupe
    ON jobs (dedupe_key)
    WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running', 'waiting_cloud', 'waiting_verification', 'retrying');

CREATE TABLE resource_mutex_locks (
    resource_type               text NOT NULL CHECK (resource_type IN ('instance', 'static_ip', 'dns_binding', 'cloud_account_sync', 'backup_restore')),
    resource_id                 uuid NOT NULL,
    job_id                      uuid NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    execution_version           bigint NOT NULL,
    locked_at                   timestamptz NOT NULL DEFAULT now(),
    lease_expires_at            timestamptz NOT NULL,
    PRIMARY KEY (resource_type, resource_id)
);

CREATE TABLE idempotency_keys (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_user_id               uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action_type                 text NOT NULL,
    idempotency_key             text NOT NULL,
    request_digest              bytea NOT NULL,
    status                      text NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress', 'terminal')),
    http_status                 integer,
    response_body               jsonb,
    job_id                      uuid REFERENCES jobs(id),
    batch_id                    uuid REFERENCES job_batches(id),
    terminal_at                 timestamptz,
    expires_at                  timestamptz NOT NULL,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (actor_user_id, action_type, idempotency_key),
    CONSTRAINT chk_idem_24h_post_terminal CHECK (terminal_at IS NULL OR expires_at >= terminal_at + interval '24 hours')
);

CREATE INDEX idx_idempotency_expires ON idempotency_keys (expires_at);

CREATE TABLE automation_schedules (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    instance_id                 uuid NOT NULL,
    resource_generation         bigint NOT NULL,
    name                        text NOT NULL,
    schedule_type               text NOT NULL CHECK (schedule_type IN (
        'one_shot', 'daily', 'weekly', 'cron', 'after_create', 'after_runtime', 'expires_at'
    )),
    action_type                 text NOT NULL CHECK (action_type IN ('start', 'stop', 'reboot', 'rotate_ip', 'snapshot', 'notify', 'expire_stop', 'expire_destroy')),
    cron_expr                   text,
    iana_timezone               text NOT NULL DEFAULT 'UTC',
    run_at_utc                  timestamptz,
    duration_seconds            bigint CHECK (duration_seconds IS NULL OR duration_seconds > 0),
    accumulated_running_seconds bigint NOT NULL DEFAULT 0 CHECK (accumulated_running_seconds >= 0),
    expires_at                  timestamptz,
    misfire_window_seconds      integer NOT NULL DEFAULT 600 CHECK (misfire_window_seconds >= 0),
    notify_before_seconds       integer CHECK (notify_before_seconds IS NULL OR notify_before_seconds >= 0),
    is_paused                   boolean NOT NULL DEFAULT false,
    schedule_version            bigint NOT NULL DEFAULT 1 CHECK (schedule_version >= 1),
    next_run_at                 timestamptz,
    last_run_at                 timestamptz,
    last_result_status          text,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    deleted_at                  timestamptz,
    CONSTRAINT fk_sched_instance FOREIGN KEY (instance_id, tenant_user_id, resource_generation)
        REFERENCES instances(id, tenant_user_id, resource_generation)
);

CREATE INDEX idx_automation_schedules_due
    ON automation_schedules (next_run_at ASC)
    WHERE deleted_at IS NULL AND is_paused = false AND next_run_at IS NOT NULL;

CREATE TABLE ip_rotation_policies (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    instance_id                 uuid NOT NULL,
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    resource_generation         bigint NOT NULL,
    is_enabled                  boolean NOT NULL DEFAULT false,
    interval_mode               text NOT NULL CHECK (interval_mode IN ('every_n_hours', 'daily', 'weekly', 'cron')),
    interval_hours              integer CHECK (interval_hours IS NULL OR interval_hours > 0),
    time_of_day                 time,
    day_of_week                 smallint CHECK (day_of_week IS NULL OR day_of_week BETWEEN 0 AND 6),
    cron_expr                   text,
    iana_timezone               text NOT NULL DEFAULT 'UTC',
    maintenance_window_start    time,
    maintenance_window_end      time,
    cooldown_seconds            integer NOT NULL DEFAULT 600 CHECK (cooldown_seconds >= 0),
    daily_limit                 integer NOT NULL DEFAULT 5 CHECK (daily_limit >= 1),
    policy_version              bigint NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
    next_run_at                 timestamptz,
    last_rotated_at             timestamptz,
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_ip_rot_instance FOREIGN KEY (instance_id, tenant_user_id, resource_generation)
        REFERENCES instances(id, tenant_user_id, resource_generation),
    UNIQUE (instance_id)
);

CREATE TABLE ip_rotation_batches (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL REFERENCES users(id),
    actor_user_id               uuid NOT NULL REFERENCES users(id),
    status                      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'partial_success', 'succeeded', 'failed', 'cancelled')),
    total_items                 integer NOT NULL CHECK (total_items > 0),
    current_sequence_no         integer NOT NULL DEFAULT 0,
    cooldown_between_items_sec  integer NOT NULL DEFAULT 0 CHECK (cooldown_between_items_sec >= 0),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_ip_rot_batch_id_owner UNIQUE (id, tenant_user_id)
);

CREATE TABLE ip_rotation_batch_items (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    batch_id                    uuid NOT NULL,
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    instance_id                 uuid NOT NULL,
    resource_generation         bigint NOT NULL,
    sequence_no                 integer NOT NULL CHECK (sequence_no >= 1),
    job_id                      uuid REFERENCES jobs(id),
    status                      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'skipped', 'cancelled')),
    started_at                  timestamptz,
    finished_at                 timestamptz,
    error_message               text,
    CONSTRAINT fk_ip_rot_bi_batch FOREIGN KEY (batch_id, tenant_user_id)
        REFERENCES ip_rotation_batches(id, tenant_user_id) ON DELETE CASCADE,
    CONSTRAINT fk_ip_rot_bi_inst FOREIGN KEY (instance_id, tenant_user_id, resource_generation)
        REFERENCES instances(id, tenant_user_id, resource_generation),
    UNIQUE (batch_id, sequence_no),
    UNIQUE (batch_id, instance_id)
);

CREATE TABLE ip_rotation_runs (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id                      uuid NOT NULL REFERENCES jobs(id),
    instance_id                 uuid NOT NULL,
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    resource_generation         bigint NOT NULL,
    actor_user_id               uuid REFERENCES users(id),
    trigger_reason              text NOT NULL,
    phase                       text NOT NULL CHECK (phase IN ('precheck', 'stopping', 'stopped', 'starting', 'running', 'dns_sync', 'completed', 'paused_for_lock', 'failed')),
    old_power_state             text NOT NULL,
    old_public_ipv4             inet,
    new_public_ipv4             inet,
    ip_changed                  boolean,
    dns_sync_status             text,
    started_at                  timestamptz NOT NULL DEFAULT now(),
    finished_at                 timestamptz,
    error_message               text,
    CONSTRAINT fk_ip_run_instance FOREIGN KEY (instance_id, tenant_user_id, resource_generation)
        REFERENCES instances(id, tenant_user_id, resource_generation)
);
