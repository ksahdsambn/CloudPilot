-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

-- =============================================================================
-- MIGRATION 0005: Compute Instances, Ownership History, Templates, Companion Resources (ID-02, VM-01..VM-04)
-- =============================================================================

CREATE TABLE instances (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    tenant_user_id              uuid REFERENCES users(id),
    aws_account_id              text NOT NULL CHECK (aws_account_id ~ '^[0-9]{12}$'),
    region                      text NOT NULL,
    availability_zone           text NOT NULL DEFAULT '',
    cloud_name                  text NOT NULL,
    display_alias               text NOT NULL,
    arn                         text,
    resource_generation         bigint NOT NULL DEFAULT 1 CHECK (resource_generation >= 1),
    cloud_created_at            timestamptz,
    platform                    text NOT NULL CHECK (platform IN ('linux', 'windows')),
    blueprint_id                text NOT NULL,
    bundle_id                   text NOT NULL,
    equivalence_group_key       text REFERENCES bundle_equivalence_groups(group_key),
    power_state                 text NOT NULL DEFAULT 'pending' CHECK (power_state IN ('pending', 'running', 'stopping', 'stopped', 'rebooting', 'deleting', 'deleted', 'unmonitored', 'unknown')),
    lifecycle_state             text NOT NULL DEFAULT 'creating' CHECK (lifecycle_state IN ('creating', 'active', 'unmonitored', 'suspected_missing', 'deleting', 'deleted', 'transferring')),
    ownership_status            text NOT NULL DEFAULT 'assigned' CHECK (ownership_status IN ('assigned', 'unassigned', 'transferred_out')),
    ip_address_type             text NOT NULL DEFAULT 'dualstack' CHECK (ip_address_type IN ('dualstack', 'ipv4', 'ipv6')),
    public_ipv4                 inet,
    private_ipv4                inet,
    ipv6_addresses              inet[] NOT NULL DEFAULT '{}',
    is_static_ip                boolean NOT NULL DEFAULT false,
    static_ip_name              text,
    destroy_protected           boolean NOT NULL DEFAULT true,
    monitoring_excluded         boolean NOT NULL DEFAULT false,
    auto_destroy_authorized     boolean NOT NULL DEFAULT false,
    manual_lock                 boolean NOT NULL DEFAULT false,
    manual_lock_reason          text,
    manual_lock_expires_at      timestamptz,
    circuit_breaker_locked      boolean NOT NULL DEFAULT false,
    tags                        jsonb NOT NULL DEFAULT '{}'::jsonb,
    version                     bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    last_synced_at              timestamptz,
    suspected_missing_since     timestamptz,
    deleted_at                  timestamptz,
    tombstone_reason            text,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT chk_instance_ownership_nulls CHECK (
        (ownership_status = 'unassigned' AND tenant_user_id IS NULL) OR
        (ownership_status <> 'unassigned' AND tenant_user_id IS NOT NULL)
    ),
    CONSTRAINT fk_instances_owner_grant FOREIGN KEY (tenant_user_id, cloud_account_id)
        REFERENCES user_account_grants(tenant_user_id, cloud_account_id),
    CONSTRAINT uq_instances_id_owner_account UNIQUE (id, tenant_user_id, cloud_account_id),
    CONSTRAINT uq_instances_id_owner_gen UNIQUE (id, tenant_user_id, resource_generation),
    CONSTRAINT uq_instances_id_gen UNIQUE (id, resource_generation)
);

-- Active instances in same account+region have unique cloud_name; tombstones allow rebuild with new generation.
CREATE UNIQUE INDEX uq_instances_active_cloud_name
    ON instances (cloud_account_id, region, cloud_name)
    WHERE deleted_at IS NULL;

-- PERF-01 paginated list & overview lookup indexes:
CREATE INDEX idx_instances_tenant_list
    ON instances (tenant_user_id, created_at DESC, id DESC)
    WHERE deleted_at IS NULL;
CREATE INDEX idx_instances_admin_list
    ON instances (created_at DESC, id DESC)
    WHERE deleted_at IS NULL;
CREATE INDEX idx_instances_account_region_sync
    ON instances (cloud_account_id, region, lifecycle_state)
    WHERE deleted_at IS NULL;
CREATE INDEX idx_instances_unassigned
    ON instances (cloud_account_id, region, created_at DESC)
    WHERE ownership_status = 'unassigned' AND deleted_at IS NULL;
CREATE INDEX idx_instances_public_ipv4
    ON instances (public_ipv4)
    WHERE public_ipv4 IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX idx_instances_arn
    ON instances (arn)
    WHERE arn IS NOT NULL;

CREATE TRIGGER trg_instances_touch_updated_at
    BEFORE UPDATE ON instances
    FOR EACH ROW EXECUTE FUNCTION fn_touch_updated_at();

CREATE TABLE instance_ownership_history (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    instance_id                 uuid NOT NULL REFERENCES instances(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    resource_generation         bigint NOT NULL,
    from_user_id                uuid REFERENCES users(id),
    to_user_id                  uuid REFERENCES users(id),
    transition_type             text NOT NULL CHECK (transition_type IN ('created', 'claimed', 'clean_rebuild', 'in_place_retain', 'revoked_frozen', 'deleted_tombstone')),
    isolation_verified          boolean NOT NULL DEFAULT false,
    actor_user_id               uuid REFERENCES users(id),
    reason                      text NOT NULL DEFAULT '',
    valid_from                  timestamptz NOT NULL DEFAULT now(),
    valid_to                    timestamptz,
    created_at                  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_ownership_hist_instance ON instance_ownership_history (instance_id, valid_from DESC);
CREATE INDEX idx_ownership_hist_users ON instance_ownership_history (to_user_id, from_user_id, valid_from DESC);

CREATE TABLE instance_ip_history (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    instance_id                 uuid NOT NULL,
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    resource_generation         bigint NOT NULL,
    job_id                      uuid,
    actor_user_id               uuid REFERENCES users(id),
    old_public_ipv4             inet,
    new_public_ipv4             inet,
    old_ipv6_addresses          inet[] NOT NULL DEFAULT '{}',
    new_ipv6_addresses          inet[] NOT NULL DEFAULT '{}',
    change_reason               text NOT NULL,
    ip_changed                  boolean NOT NULL,
    observed_at                 timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_ip_hist_instance FOREIGN KEY (instance_id, tenant_user_id, cloud_account_id)
        REFERENCES instances(id, tenant_user_id, cloud_account_id)
);

CREATE INDEX idx_instance_ip_history_inst ON instance_ip_history (instance_id, observed_at DESC);

CREATE TABLE instance_templates (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL REFERENCES users(id),
    cloud_account_id            uuid REFERENCES cloud_accounts(id),
    name                        text NOT NULL,
    description                 text NOT NULL DEFAULT '',
    is_admin_shared             boolean NOT NULL DEFAULT false,
    region                      text NOT NULL,
    platform                    text NOT NULL CHECK (platform IN ('linux', 'windows')),
    blueprint_id                text NOT NULL,
    bundle_id                   text NOT NULL,
    network_type                text NOT NULL DEFAULT 'dualstack' CHECK (network_type IN ('dualstack', 'ipv4', 'ipv6')),
    config_json                 jsonb NOT NULL DEFAULT '{}'::jsonb,
    encrypted_startup_script    bytea,
    script_key_version          integer,
    script_nonce                bytea,
    script_sha256               bytea,
    version                     bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    deleted_at                  timestamptz
);

CREATE INDEX idx_instance_templates_owner ON instance_templates (tenant_user_id, updated_at DESC) WHERE deleted_at IS NULL;

CREATE TABLE ssh_keys (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    region                      text NOT NULL,
    key_name                    text NOT NULL,
    cloud_key_name              text NOT NULL,
    fingerprint                 text NOT NULL,
    public_key                  text NOT NULL,
    encrypted_one_time_privkey  bytea,
    privkey_key_version         integer,
    privkey_nonce               bytea,
    privkey_downloaded_at       timestamptz,
    is_default                  boolean NOT NULL DEFAULT false,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    deleted_at                  timestamptz,
    CONSTRAINT fk_ssh_keys_grant FOREIGN KEY (tenant_user_id, cloud_account_id)
        REFERENCES user_account_grants(tenant_user_id, cloud_account_id)
);

CREATE UNIQUE INDEX uq_ssh_keys_active_name ON ssh_keys (cloud_account_id, region, cloud_key_name) WHERE deleted_at IS NULL;
CREATE INDEX idx_ssh_keys_tenant_region ON ssh_keys (tenant_user_id, cloud_account_id, region) WHERE deleted_at IS NULL;

CREATE TABLE static_ips (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    region                      text NOT NULL,
    cloud_name                  text NOT NULL,
    arn                         text,
    ip_address                  inet NOT NULL,
    attached_instance_id        uuid,
    is_idle                     boolean NOT NULL DEFAULT true,
    lifecycle_state             text NOT NULL DEFAULT 'active' CHECK (lifecycle_state IN ('active', 'migrating', 'releasing', 'released')),
    last_synced_at              timestamptz,
    deleted_at                  timestamptz,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_static_ip_grant FOREIGN KEY (tenant_user_id, cloud_account_id)
        REFERENCES user_account_grants(tenant_user_id, cloud_account_id),
    CONSTRAINT fk_static_ip_instance FOREIGN KEY (attached_instance_id, tenant_user_id, cloud_account_id)
        REFERENCES instances(id, tenant_user_id, cloud_account_id)
);

CREATE UNIQUE INDEX uq_static_ips_active_name ON static_ips (cloud_account_id, region, cloud_name) WHERE deleted_at IS NULL;
CREATE INDEX idx_static_ips_tenant ON static_ips (tenant_user_id, region) WHERE deleted_at IS NULL;

CREATE TABLE firewall_templates (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_user_id              uuid REFERENCES users(id),
    name                        text NOT NULL,
    is_system_preset            boolean NOT NULL DEFAULT false,
    is_host_firewall_template   boolean NOT NULL DEFAULT false,
    rules_json                  jsonb NOT NULL,
    description                 text NOT NULL DEFAULT '',
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE firewall_rules (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    instance_id                 uuid NOT NULL,
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    protocol                    text NOT NULL CHECK (protocol IN ('tcp', 'udp', 'all', 'icmp', 'icmpv6')),
    from_port                   integer NOT NULL CHECK (from_port BETWEEN -1 AND 65535),
    to_port                     integer NOT NULL CHECK (to_port BETWEEN -1 AND 65535),
    cidrs                       text[] NOT NULL DEFAULT '{}',
    cidr_list_aliases           text[] NOT NULL DEFAULT '{}',
    rule_source                 text NOT NULL DEFAULT 'panel_managed' CHECK (rule_source IN ('panel_managed', 'discovered')),
    sync_state                  text NOT NULL DEFAULT 'synced' CHECK (sync_state IN ('pending', 'synced', 'drift_detected', 'failed')),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT chk_fw_port_range CHECK (from_port <= to_port),
    CONSTRAINT fk_fw_instance FOREIGN KEY (instance_id, tenant_user_id, cloud_account_id)
        REFERENCES instances(id, tenant_user_id, cloud_account_id) ON DELETE CASCADE
);

CREATE INDEX idx_firewall_rules_instance ON firewall_rules (instance_id, tenant_user_id);

CREATE TABLE snapshots (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    region                      text NOT NULL,
    source_instance_id          uuid,
    source_resource_generation  bigint,
    cloud_name                  text NOT NULL,
    arn                         text,
    size_gb                     integer,
    state                       text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'available', 'error', 'deleting', 'deleted')),
    is_pre_destroy              boolean NOT NULL DEFAULT false,
    retention_days              integer CHECK (retention_days IS NULL OR retention_days > 0),
    expires_at                  timestamptz,
    last_synced_at              timestamptz,
    deleted_at                  timestamptz,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_snapshot_grant FOREIGN KEY (tenant_user_id, cloud_account_id)
        REFERENCES user_account_grants(tenant_user_id, cloud_account_id),
    CONSTRAINT fk_snapshot_source_instance FOREIGN KEY (source_instance_id, tenant_user_id, cloud_account_id)
        REFERENCES instances(id, tenant_user_id, cloud_account_id)
);

CREATE UNIQUE INDEX uq_snapshots_active_name ON snapshots (cloud_account_id, region, cloud_name) WHERE deleted_at IS NULL;
CREATE INDEX idx_snapshots_tenant ON snapshots (tenant_user_id, region, created_at DESC) WHERE deleted_at IS NULL;

CREATE TABLE attached_disks (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    region                      text NOT NULL,
    attached_instance_id        uuid,
    cloud_name                  text NOT NULL,
    arn                         text,
    size_gb                     integer NOT NULL CHECK (size_gb > 0),
    iops                        integer,
    state                       text NOT NULL DEFAULT 'available' CHECK (state IN ('pending', 'available', 'in_use', 'error', 'deleted')),
    is_auto_snapshot            boolean NOT NULL DEFAULT false,
    last_synced_at              timestamptz,
    deleted_at                  timestamptz,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_disk_grant FOREIGN KEY (tenant_user_id, cloud_account_id)
        REFERENCES user_account_grants(tenant_user_id, cloud_account_id),
    CONSTRAINT fk_disk_instance FOREIGN KEY (attached_instance_id, tenant_user_id, cloud_account_id)
        REFERENCES instances(id, tenant_user_id, cloud_account_id)
);

CREATE UNIQUE INDEX uq_attached_disks_active_name ON attached_disks (cloud_account_id, region, cloud_name) WHERE deleted_at IS NULL;
CREATE INDEX idx_attached_disks_tenant ON attached_disks (tenant_user_id, attached_instance_id) WHERE deleted_at IS NULL;

-- Note: For key_type = 'user_custom_key', encrypted_password_data stores ONLY the AWS RSA
-- ciphertext (passwordData) for local user decryption. For key_type = 'default_managed',
-- plaintext passwords are NEVER cached or persisted in this table (fetched on-demand with <5m re-auth).
CREATE TABLE windows_rdp_credentials (
    instance_id                 uuid PRIMARY KEY,
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    key_type                    text NOT NULL CHECK (key_type IN ('default_managed', 'user_custom_key')),
    encrypted_password_data     bytea,
    key_version                 integer,
    nonce                       bytea,
    is_plaintext_allowed        boolean NOT NULL DEFAULT false,
    ready_at                    timestamptz,
    revealed_once_at            timestamptz,
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_rdp_instance FOREIGN KEY (instance_id, tenant_user_id, cloud_account_id)
        REFERENCES instances(id, tenant_user_id, cloud_account_id) ON DELETE CASCADE
);

CREATE TABLE instance_creation_batches (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    region                      text NOT NULL,
    requested_count             integer NOT NULL CHECK (requested_count > 0),
    template_id                 uuid REFERENCES instance_templates(id),
    quota_reservation_id        uuid REFERENCES quota_reservations(id),
    status                      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'in_progress', 'partial_success', 'succeeded', 'failed', 'reconciling_unknown')),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_create_batch_grant FOREIGN KEY (tenant_user_id, cloud_account_id)
        REFERENCES user_account_grants(tenant_user_id, cloud_account_id)
);

CREATE TABLE instance_creation_plans (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    batch_id                    uuid NOT NULL REFERENCES instance_creation_batches(id) ON DELETE CASCADE,
    tenant_user_id              uuid NOT NULL REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    sequence_no                 integer NOT NULL CHECK (sequence_no >= 1),
    cloud_name                  text NOT NULL,
    display_alias               text NOT NULL,
    managed_tags                jsonb NOT NULL,
    instance_id                 uuid REFERENCES instances(id),
    cloud_operation_id          text,
    step_state                  text NOT NULL DEFAULT 'planned' CHECK (step_state IN (
        'planned', 'cloud_creating', 'cloud_created', 'network_verified', 'ssh_verified', 'dns_verified', 'monitoring_bound', 'completed', 'failed', 'unknown_outcome'
    )),
    last_error                  text,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (batch_id, sequence_no),
    UNIQUE (cloud_account_id, cloud_name)
);

CREATE TABLE snapshot_policies (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    instance_id                 uuid NOT NULL,
    cron_expr                   text NOT NULL,
    timezone                    text NOT NULL DEFAULT 'UTC',
    retain_count                integer NOT NULL CHECK (retain_count BETWEEN 1 AND 365),
    retain_days                 integer NOT NULL CHECK (retain_days BETWEEN 1 AND 3650),
    enabled                     boolean NOT NULL DEFAULT true,
    next_run_at                 timestamptz,
    last_run_at                 timestamptz,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_snap_pol_instance FOREIGN KEY (instance_id, tenant_user_id, cloud_account_id)
        REFERENCES instances(id, tenant_user_id, cloud_account_id) ON DELETE CASCADE,
    UNIQUE (instance_id)
);

CREATE INDEX idx_snapshot_policies_due
    ON snapshot_policies (next_run_at ASC)
    WHERE enabled = true AND next_run_at IS NOT NULL;

CREATE TRIGGER trg_snapshot_policies_touch_updated_at
    BEFORE UPDATE ON snapshot_policies
    FOR EACH ROW EXECUTE FUNCTION fn_touch_updated_at();
