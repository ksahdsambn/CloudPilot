-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

-- =============================================================================
-- MIGRATION 0004: User Quotas, Cloud Accounts, Credentials, Grants, Catalog
-- =============================================================================

CREATE TABLE cloud_accounts (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    aws_account_id              text NOT NULL UNIQUE CHECK (aws_account_id ~ '^[0-9]{12}$'),
    payer_account_id            text CHECK (payer_account_id IS NULL OR payer_account_id ~ '^[0-9]{12}$'),
    alias                       text NOT NULL,
    account_group               text NOT NULL DEFAULT '',
    tags                        jsonb NOT NULL DEFAULT '{}'::jsonb,
    is_enabled                  boolean NOT NULL DEFAULT true,
    sync_interval_seconds       integer NOT NULL DEFAULT 1800 CHECK (sync_interval_seconds >= 60),
    last_sync_started_at        timestamptz,
    last_sync_succeeded_at      timestamptz,
    last_full_verify_at         timestamptz,
    created_by_user_id          uuid REFERENCES users(id),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    deleted_at                  timestamptz
);

CREATE UNIQUE INDEX uq_cloud_accounts_alias_active ON cloud_accounts (lower(alias)) WHERE deleted_at IS NULL;

CREATE TRIGGER trg_cloud_accounts_touch_updated_at
    BEFORE UPDATE ON cloud_accounts
    FOR EACH ROW EXECUTE FUNCTION fn_touch_updated_at();

CREATE TABLE cloud_credential_bindings (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
    auth_mode                   text NOT NULL CHECK (auth_mode IN ('access_key', 'assume_role')),
    label                       text NOT NULL DEFAULT '',
    access_key_id_masked        text,
    role_arn                    text,
    source_credential_ref       text,
    external_id_value           text,
    session_name                text,
    session_duration_seconds    integer CHECK (session_duration_seconds IS NULL OR (session_duration_seconds BETWEEN 900 AND 3600)),
    encrypted_secret_payload    bytea,
    key_version                 integer NOT NULL CHECK (key_version >= 1),
    nonce                       bytea,
    credential_version          bigint NOT NULL DEFAULT 1 CHECK (credential_version >= 1),
    status                      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'invalid')),
    verified_caller_arn         text,
    last_verified_at            timestamptz,
    last_error_code             text,
    last_error_message          text,
    created_by_user_id          uuid REFERENCES users(id),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    deleted_at                  timestamptz
);

CREATE INDEX idx_cloud_cred_account_active ON cloud_credential_bindings (cloud_account_id, status) WHERE deleted_at IS NULL;

CREATE TABLE cloud_account_permission_checks (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
    credential_binding_id       uuid NOT NULL REFERENCES cloud_credential_bindings(id) ON DELETE CASCADE,
    capability                  text NOT NULL CHECK (capability IN (
        'discovery', 'monitoring', 'create', 'lifecycle', 'delete', 'network', 'dns', 'billing', 'auto_destroy_scoped'
    )),
    check_status                text NOT NULL CHECK (check_status IN ('verified', 'missing', 'unverified')),
    detail                      text NOT NULL DEFAULT '',
    checked_at                  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (cloud_account_id, credential_binding_id, capability)
);

CREATE TABLE cloud_region_sync_states (
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
    region                      text NOT NULL,
    availability_zones          text[] NOT NULL DEFAULT '{}',
    sync_status                 text NOT NULL DEFAULT 'idle' CHECK (sync_status IN ('idle', 'syncing', 'succeeded', 'partial', 'failed')),
    last_attempt_at             timestamptz,
    last_success_at             timestamptz,
    last_error_code             text,
    last_error_message          text,
    suspected_missing_count     integer NOT NULL DEFAULT 0 CHECK (suspected_missing_count >= 0),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (cloud_account_id, region)
);

CREATE TABLE cloud_service_quotas (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
    region                      text NOT NULL,
    quota_code                  text NOT NULL,
    quota_name                  text NOT NULL,
    limit_value                 numeric(20,4),
    used_value                  numeric(20,4),
    is_unknown                  boolean NOT NULL DEFAULT false,
    fetched_at                  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (cloud_account_id, region, quota_code)
);

CREATE TABLE bundle_equivalence_groups (
    group_key                   text PRIMARY KEY,
    description                 text NOT NULL DEFAULT '',
    vcpu_count                  integer NOT NULL CHECK (vcpu_count > 0),
    ram_mb                      integer NOT NULL CHECK (ram_mb > 0),
    disk_gb                     integer NOT NULL CHECK (disk_gb > 0),
    base_transfer_bytes         bigint NOT NULL CHECK (base_transfer_bytes >= 0)
);

CREATE TABLE lightsail_catalog_bundles (
    region                      text NOT NULL,
    bundle_id                   text NOT NULL,
    equivalence_group_key       text REFERENCES bundle_equivalence_groups(group_key),
    name                        text NOT NULL,
    cpu_count                   integer NOT NULL CHECK (cpu_count > 0),
    ram_size_gb                 numeric(10,3) NOT NULL,
    disk_size_gb                integer NOT NULL,
    monthly_transfer_bytes      bigint CHECK (monthly_transfer_bytes IS NULL OR monthly_transfer_bytes >= 0),
    regional_multiplier_bps     integer NOT NULL DEFAULT 10000 CHECK (regional_multiplier_bps > 0),
    price_amount                numeric(20,6),
    currency                    char(3) NOT NULL DEFAULT 'USD',
    price_source                text NOT NULL DEFAULT 'aws_catalog',
    supported_platforms         text[] NOT NULL DEFAULT '{}',
    is_active                   boolean NOT NULL DEFAULT true,
    effective_from              timestamptz NOT NULL DEFAULT now(),
    effective_to                timestamptz,
    fetched_at                  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (region, bundle_id)
);

CREATE TABLE lightsail_catalog_blueprints (
    region                      text NOT NULL,
    blueprint_id                text NOT NULL,
    name                        text NOT NULL,
    platform                    text NOT NULL CHECK (platform IN ('linux', 'windows')),
    blueprint_type              text NOT NULL,
    min_power                   integer NOT NULL DEFAULT 0,
    is_active                   boolean NOT NULL DEFAULT true,
    fetched_at                  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (region, blueprint_id)
);

CREATE TABLE user_account_grants (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    allowed_actions             text[] NOT NULL DEFAULT '{}',
    allowed_regions             text[],
    allowed_bundles             text[],
    allowed_blueprints          text[],
    status                      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'frozen')),
    grant_version               bigint NOT NULL DEFAULT 1 CHECK (grant_version >= 1),
    expires_at                  timestamptz,
    granted_by_user_id          uuid NOT NULL REFERENCES users(id),
    revoked_by_user_id          uuid REFERENCES users(id),
    revoked_at                  timestamptz,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_user_account_grants_pair UNIQUE (tenant_user_id, cloud_account_id)
);

CREATE INDEX idx_user_account_grants_account ON user_account_grants (cloud_account_id, status);

CREATE TABLE user_quotas (
    tenant_user_id              uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    allowed_regions             text[],
    allowed_bundles             text[],
    allowed_blueprints          text[],
    max_instances               integer NOT NULL DEFAULT 0 CHECK (max_instances >= 0),
    max_daily_creates           integer NOT NULL DEFAULT 0 CHECK (max_daily_creates >= 0),
    monthly_traffic_bytes       bigint CHECK (monthly_traffic_bytes IS NULL OR monthly_traffic_bytes >= 0),
    monthly_cost_limit          numeric(20,6) CHECK (monthly_cost_limit IS NULL OR monthly_cost_limit >= 0),
    cost_currency               char(3) NOT NULL DEFAULT 'USD',
    max_bundle_price            numeric(20,6) CHECK (max_bundle_price IS NULL OR max_bundle_price >= 0),
    max_daily_ip_rotations      integer NOT NULL DEFAULT 0 CHECK (max_daily_ip_rotations >= 0),
    max_ddns_bindings           integer NOT NULL DEFAULT 0 CHECK (max_ddns_bindings >= 0),
    can_destroy                 boolean NOT NULL DEFAULT false,
    can_auto_destroy            boolean NOT NULL DEFAULT false,
    valid_until                 timestamptz,
    version                     bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    updated_by_user_id          uuid REFERENCES users(id),
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_quota_counters (
    tenant_user_id              uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    active_instances_count      integer NOT NULL DEFAULT 0 CHECK (active_instances_count >= 0),
    reserved_instances_count    integer NOT NULL DEFAULT 0 CHECK (reserved_instances_count >= 0),
    daily_create_utc_date       date NOT NULL DEFAULT ((now() AT TIME ZONE 'UTC')::date),
    daily_creates_used          integer NOT NULL DEFAULT 0 CHECK (daily_creates_used >= 0),
    daily_creates_reserved      integer NOT NULL DEFAULT 0 CHECK (daily_creates_reserved >= 0),
    daily_ip_rot_utc_date       date NOT NULL DEFAULT ((now() AT TIME ZONE 'UTC')::date),
    daily_ip_rotations_used     integer NOT NULL DEFAULT 0 CHECK (daily_ip_rotations_used >= 0),
    daily_ip_rotations_reserved integer NOT NULL DEFAULT 0 CHECK (daily_ip_rotations_reserved >= 0),
    ddns_bindings_used          integer NOT NULL DEFAULT 0 CHECK (ddns_bindings_used >= 0),
    ddns_bindings_reserved      integer NOT NULL DEFAULT 0 CHECK (ddns_bindings_reserved >= 0),
    budget_month                date NOT NULL DEFAULT (date_trunc('month', (now() AT TIME ZONE 'UTC'))::date),
    budget_currency             char(3) NOT NULL DEFAULT 'USD',
    monthly_cost_committed      numeric(20,6) NOT NULL DEFAULT 0 CHECK (monthly_cost_committed >= 0),
    monthly_cost_reserved       numeric(20,6) NOT NULL DEFAULT 0 CHECK (monthly_cost_reserved >= 0),
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE quota_reservations (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL REFERENCES users(id),
    cloud_account_id            uuid REFERENCES cloud_accounts(id),
    idempotency_key             text NOT NULL,
    action_type                 text NOT NULL CHECK (action_type IN ('create_instance', 'restore_snapshot', 'clone_instance', 'rotate_ip', 'bind_ddns')),
    instances_delta             integer NOT NULL DEFAULT 0 CHECK (instances_delta >= 0),
    daily_creates_delta         integer NOT NULL DEFAULT 0 CHECK (daily_creates_delta >= 0),
    daily_ip_rotations_delta    integer NOT NULL DEFAULT 0 CHECK (daily_ip_rotations_delta >= 0),
    ddns_bindings_delta         integer NOT NULL DEFAULT 0 CHECK (ddns_bindings_delta >= 0),
    cost_delta                  numeric(20,6) NOT NULL DEFAULT 0 CHECK (cost_delta >= 0),
    cost_currency               char(3) NOT NULL DEFAULT 'USD',
    quota_date_utc              date NOT NULL,
    quota_month_utc             date NOT NULL,
    status                      text NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved', 'committed', 'partially_released', 'released', 'reconciling_unknown')),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    resolved_at                 timestamptz,
    UNIQUE (tenant_user_id, action_type, idempotency_key),
    CONSTRAINT fk_quota_res_grant FOREIGN KEY (tenant_user_id, cloud_account_id)
        REFERENCES user_account_grants(tenant_user_id, cloud_account_id)
);

CREATE INDEX idx_quota_reservations_status ON quota_reservations (tenant_user_id, status, created_at DESC);
