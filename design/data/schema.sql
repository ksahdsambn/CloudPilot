-- =============================================================================
-- CloudPilot Frozen PostgreSQL 17 DDL Contract (Task A04 / GA Reconciliation)
-- =============================================================================
-- Target Engine : PostgreSQL 17+
-- Time Semantics: All timestamps are UTC timestamptz; IANA TZ stored as text.
-- Traffic Units : Integer bigint bytes (>= 0); NULL means missing (never 0).
-- Money Units   : Fixed-point numeric(20,6) + ISO-4217 char(3) currency.
-- Security      : Least-privilege roles, forced RLS, default-deny when unset,
--                 composite ownership FKs, append-only audit triggers.
-- =============================================================================

-- =============================================================================
-- MIGRATION 0001: Least-Privilege Database Roles & Schema Hardening
-- =============================================================================
-- Note: In production, cp_migrator / cp_app / cp_scanner / cp_system passwords
-- are provisioned via init-secrets / external DB admin before running migrations.
-- Roles are strictly NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOBYPASSRLS.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator') THEN
        CREATE ROLE cp_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    ELSE
        ALTER ROLE cp_migrator NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_app') THEN
        CREATE ROLE cp_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    ELSE
        ALTER ROLE cp_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_scanner') THEN
        CREATE ROLE cp_scanner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    ELSE
        ALTER ROLE cp_scanner NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_system') THEN
        CREATE ROLE cp_system LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    ELSE
        ALTER ROLE cp_system NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO cp_migrator;
GRANT ALL ON SCHEMA public TO cp_migrator;
GRANT USAGE ON SCHEMA public TO cp_app, cp_scanner, cp_system;

-- All DDL objects below are owned strictly by cp_migrator (never cp_app).
SET ROLE cp_migrator;

-- =============================================================================
-- MIGRATION 0002: RLS Session Context Helpers & Audit Protection Functions
-- =============================================================================
-- Application sets per-transaction context via SET LOCAL:
--   SET LOCAL app.current_user_id = '<uuid>';
--   SET LOCAL app.current_role    = 'super_admin' | 'member' | 'readonly';
--   SET LOCAL app.system_scope    = 'auth' | 'scanner' | 'worker' | 'scheduler' | 'archiver' | 'backup';
-- Connection pools MUST execute RESET ALL on return/error/timeout.
-- When unset or empty (''), all helpers return NULL -> default-deny everywhere.

CREATE OR REPLACE FUNCTION app_current_user_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    raw_val text;
BEGIN
    raw_val := NULLIF(current_setting('app.current_user_id', true), '');
    IF raw_val IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN raw_val::uuid;
EXCEPTION
    WHEN invalid_text_representation THEN
        RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION app_current_role()
RETURNS text
LANGUAGE sql
STABLE
AS $$
    SELECT NULLIF(current_setting('app.current_role', true), '');
$$;

CREATE OR REPLACE FUNCTION app_system_scope()
RETURNS text
LANGUAGE sql
STABLE
AS $$
    SELECT NULLIF(current_setting('app.system_scope', true), '');
$$;

CREATE OR REPLACE FUNCTION app_is_super_admin()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT app_current_role() = 'super_admin'
       AND app_current_user_id() IS NOT NULL;
$$;

CREATE OR REPLACE FUNCTION app_is_tenant_reader(row_user_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT row_user_id IS NOT NULL
       AND app_current_user_id() = row_user_id
       AND app_current_role() IN ('member', 'readonly', 'super_admin');
$$;

CREATE OR REPLACE FUNCTION app_is_tenant_writer(row_user_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT row_user_id IS NOT NULL
       AND app_current_user_id() = row_user_id
       AND app_current_role() IN ('member', 'super_admin');
$$;

CREATE OR REPLACE FUNCTION app_is_auth_context()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT current_user IN ('cp_app', 'cp_system', 'cp_migrator')
       AND app_system_scope() = 'auth';
$$;

CREATE OR REPLACE FUNCTION app_is_scanner()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT current_user IN ('cp_scanner', 'cp_migrator')
       AND app_system_scope() = 'scanner';
$$;

CREATE OR REPLACE FUNCTION app_is_system_worker()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT current_user IN ('cp_system', 'cp_migrator')
       AND app_system_scope() IN ('worker', 'scheduler', 'backup');
$$;

CREATE OR REPLACE FUNCTION app_is_archiver()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT current_user IN ('cp_system', 'cp_migrator')
       AND app_system_scope() = 'archiver';
$$;

-- Append-only enforcement trigger for audit tables (LOG-01).
CREATE OR REPLACE FUNCTION fn_enforce_append_only_audit()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF current_user IN ('cp_system', 'cp_migrator')
       AND NULLIF(current_setting('app.system_scope', true), '') = 'archiver' THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit table % is append-only for role %', TG_TABLE_NAME, current_user
        USING ERRCODE = '42501';
END;
$$;

CREATE OR REPLACE FUNCTION fn_touch_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

-- =============================================================================
-- MIGRATION 0003: Identity, Bootstrap, MFA, Sessions, API Tokens, Re-Auth (ID-01, API-01)
-- =============================================================================

CREATE TABLE users (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id         uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    username            text NOT NULL,
    email               text NOT NULL,
    display_name        text NOT NULL DEFAULT '',
    role                text NOT NULL CHECK (role IN ('super_admin', 'member', 'readonly')),
    status              text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'expired')),
    password_hash       text NOT NULL,
    mfa_required        boolean NOT NULL DEFAULT false,
    mfa_enrolled        boolean NOT NULL DEFAULT false,
    token_version       bigint NOT NULL DEFAULT 1 CHECK (token_version >= 1),
    iana_timezone       text NOT NULL DEFAULT 'UTC',
    expires_at          timestamptz,
    disabled_at         timestamptz,
    disabled_reason     text,
    last_login_at       timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    deleted_at          timestamptz,
    CONSTRAINT chk_super_admin_mfa_policy CHECK (role <> 'super_admin' OR mfa_required = true)
);

CREATE UNIQUE INDEX uq_users_username_lower ON users (lower(username)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX uq_users_email_lower ON users (lower(email)) WHERE deleted_at IS NULL;
CREATE INDEX idx_users_role_status ON users (role, status) WHERE deleted_at IS NULL;

CREATE OR REPLACE FUNCTION fn_protect_last_super_admin()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    remaining_admins integer;
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.role = 'super_admin' AND OLD.status = 'active' AND OLD.deleted_at IS NULL THEN
            SELECT count(*) INTO remaining_admins
            FROM users
            WHERE id <> OLD.id
              AND role = 'super_admin'
              AND status = 'active'
              AND deleted_at IS NULL
              AND (expires_at IS NULL OR expires_at > now());
            IF remaining_admins = 0 THEN
                RAISE EXCEPTION 'cannot remove the last active super_admin' USING ERRCODE = 'P0001';
            END IF;
        END IF;
        RETURN OLD;
    END IF;

    IF OLD.role = 'super_admin' AND OLD.status = 'active' AND OLD.deleted_at IS NULL THEN
        IF NEW.role <> 'super_admin' OR NEW.status <> 'active' OR NEW.deleted_at IS NOT NULL
           OR (NEW.expires_at IS NOT NULL AND NEW.expires_at <= now()) THEN
            SELECT count(*) INTO remaining_admins
            FROM users
            WHERE id <> OLD.id
              AND role = 'super_admin'
              AND status = 'active'
              AND deleted_at IS NULL
              AND (expires_at IS NULL OR expires_at > now());
            IF remaining_admins = 0 THEN
                RAISE EXCEPTION 'cannot demote/disable/expire the last active super_admin' USING ERRCODE = 'P0001';
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_users_protect_last_super_admin
    BEFORE UPDATE OR DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION fn_protect_last_super_admin();

CREATE TRIGGER trg_users_touch_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION fn_touch_updated_at();

CREATE TABLE system_bootstrap_state (
    singleton_id        smallint PRIMARY KEY DEFAULT 1 CHECK (singleton_id = 1),
    is_initialized      boolean NOT NULL DEFAULT false,
    initialized_at      timestamptz,
    initialized_user_id uuid REFERENCES users(id),
    public_registration boolean NOT NULL DEFAULT false,
    updated_at          timestamptz NOT NULL DEFAULT now()
);

INSERT INTO system_bootstrap_state (singleton_id, is_initialized)
VALUES (1, false)
ON CONFLICT (singleton_id) DO NOTHING;

CREATE TABLE setup_tokens (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash          bytea NOT NULL UNIQUE,
    expires_at          timestamptz NOT NULL,
    consumed_at         timestamptz,
    consumed_by_user_id uuid REFERENCES users(id),
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_invites (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash          bytea NOT NULL UNIQUE,
    email               text NOT NULL,
    role                text NOT NULL CHECK (role IN ('super_admin', 'member', 'readonly')),
    iana_timezone       text NOT NULL DEFAULT 'UTC',
    user_expires_at     timestamptz,
    created_by_user_id  uuid NOT NULL REFERENCES users(id),
    claimed_by_user_id  uuid REFERENCES users(id),
    expires_at          timestamptz NOT NULL,
    consumed_at         timestamptz,
    revoked_at          timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_user_invites_email ON user_invites (lower(email));

CREATE TABLE user_password_resets (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          bytea NOT NULL UNIQUE,
    requested_ip        inet,
    expires_at          timestamptz NOT NULL,
    consumed_at         timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_mfa_totp (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             uuid NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    encrypted_secret    bytea NOT NULL,
    key_version         integer NOT NULL CHECK (key_version >= 1),
    nonce               bytea NOT NULL,
    verified_at         timestamptz,
    last_used_step      bigint,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_passkeys (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id       bytea NOT NULL UNIQUE,
    public_key_cose     bytea NOT NULL,
    sign_count          bigint NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    label               text NOT NULL DEFAULT '',
    transports          text[] NOT NULL DEFAULT '{}',
    last_used_at        timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    revoked_at          timestamptz
);

CREATE INDEX idx_user_passkeys_user ON user_passkeys (user_id) WHERE revoked_at IS NULL;

CREATE TABLE user_recovery_codes (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash           bytea NOT NULL,
    used_at             timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, code_hash)
);

CREATE TABLE user_sessions (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_token_hash  bytea NOT NULL UNIQUE,
    csrf_secret_hash    bytea NOT NULL,
    token_version       bigint NOT NULL,
    device_label        text NOT NULL DEFAULT '',
    user_agent          text NOT NULL DEFAULT '',
    ip_address          inet,
    last_reauth_at      timestamptz,
    last_seen_at        timestamptz NOT NULL DEFAULT now(),
    expires_at          timestamptz NOT NULL,
    revoked_at          timestamptz,
    revoke_reason       text,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_user_sessions_user_active ON user_sessions (user_id, expires_at DESC) WHERE revoked_at IS NULL;

CREATE TABLE api_tokens (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id         uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    user_id             uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name                text NOT NULL,
    token_prefix        text NOT NULL,
    token_hash          bytea NOT NULL UNIQUE,
    scopes              text[] NOT NULL CHECK (cardinality(scopes) >= 1),
    rate_limit_rpm      integer NOT NULL DEFAULT 120 CHECK (rate_limit_rpm > 0),
    user_token_version  bigint NOT NULL,
    last_used_at        timestamptz,
    last_used_ip        inet,
    expires_at          timestamptz NOT NULL,
    revoked_at          timestamptz,
    revoke_reason       text,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_api_tokens_user_active ON api_tokens (user_id, expires_at DESC) WHERE revoked_at IS NULL;

CREATE TABLE reauth_confirmations (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          bytea NOT NULL UNIQUE,
    action_type         text NOT NULL,
    target_scope_digest bytea NOT NULL,
    params_digest       bytea NOT NULL,
    expires_at          timestamptz NOT NULL,
    consumed_at         timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_reauth_confirmations_user ON reauth_confirmations (user_id, expires_at DESC) WHERE consumed_at IS NULL;

CREATE TABLE login_rate_limits (
    bucket_key          text PRIMARY KEY,
    failure_count       integer NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
    window_started_at   timestamptz NOT NULL DEFAULT now(),
    locked_until        timestamptz,
    updated_at          timestamptz NOT NULL DEFAULT now()
);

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

-- =============================================================================
-- MIGRATION 0008: DNS & DDNS Adapters, Zone Grants, Bindings, Managed Records (DNS-01)
-- =============================================================================

CREATE TABLE dns_providers (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    owner_user_id               uuid REFERENCES users(id),
    is_admin_managed            boolean NOT NULL DEFAULT true,
    provider_type               text NOT NULL CHECK (provider_type IN ('cloudflare', 'route53', 'alidns', 'dnspod', 'custom_webhook')),
    name                        text NOT NULL,
    config_json                 jsonb NOT NULL DEFAULT '{}'::jsonb,
    encrypted_secrets           bytea NOT NULL,
    key_version                 integer NOT NULL CHECK (key_version >= 1),
    nonce                       bytea NOT NULL,
    status                      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'error')),
    last_verified_at            timestamptz,
    last_error                  text,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    deleted_at                  timestamptz
);

CREATE TABLE dns_zone_grants (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    dns_provider_id             uuid NOT NULL REFERENCES dns_providers(id) ON DELETE CASCADE,
    tenant_user_id              uuid NOT NULL REFERENCES users(id),
    zone_name                   text NOT NULL,
    allowed_subdomain_suffixes  text[] NOT NULL DEFAULT '{}',
    max_records                 integer NOT NULL DEFAULT 10 CHECK (max_records >= 0),
    allowed_operations          text[] NOT NULL DEFAULT '{create,update,delete}',
    status                      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'frozen')),
    grant_version               bigint NOT NULL DEFAULT 1 CHECK (grant_version >= 1),
    granted_by_user_id          uuid NOT NULL REFERENCES users(id),
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (dns_provider_id, tenant_user_id, zone_name),
    CONSTRAINT uq_dns_zone_grant_owner UNIQUE (id, tenant_user_id)
);

CREATE TABLE dns_bindings (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL,
    cloud_account_id            uuid NOT NULL,
    instance_id                 uuid NOT NULL,
    resource_generation         bigint NOT NULL,
    dns_provider_id             uuid NOT NULL REFERENCES dns_providers(id),
    dns_zone_grant_id           uuid NOT NULL,
    fqdn                        text NOT NULL,
    record_mode                 text NOT NULL DEFAULT 'dualstack' CHECK (record_mode IN ('a_only', 'aaaa_only', 'dualstack')),
    ttl                         integer NOT NULL DEFAULT 120 CHECK (ttl BETWEEN 1 AND 86400),
    dns_group                   text NOT NULL DEFAULT '',
    proxied                     boolean NOT NULL DEFAULT false,
    naming_template             text,
    sync_on_events              boolean NOT NULL DEFAULT true,
    withdraw_on_stop_or_delete  boolean NOT NULL DEFAULT true,
    binding_version             bigint NOT NULL DEFAULT 1 CHECK (binding_version >= 1),
    status                      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'synced', 'partial_failure', 'conflict', 'syncing', 'withdrawn', 'error')),
    last_a_status               text CHECK (last_a_status IS NULL OR last_a_status IN ('synced', 'pending', 'failed', 'withdrawn', 'skipped')),
    last_aaaa_status            text CHECK (last_aaaa_status IS NULL OR last_aaaa_status IN ('synced', 'pending', 'failed', 'withdrawn', 'skipped')),
    last_api_readback_at        timestamptz,
    last_dns_propagated_at      timestamptz,
    conflict_diff               jsonb,
    last_error                  text,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    deleted_at                  timestamptz,
    CONSTRAINT fk_dns_binding_instance FOREIGN KEY (instance_id, tenant_user_id, resource_generation)
        REFERENCES instances(id, tenant_user_id, resource_generation),
    CONSTRAINT fk_dns_binding_grant FOREIGN KEY (dns_zone_grant_id, tenant_user_id)
        REFERENCES dns_zone_grants(id, tenant_user_id),
    CONSTRAINT uq_dns_bindings_id_owner UNIQUE (id, tenant_user_id)
);

-- Prevent cross-user hijacking of the same normalized FQDN while active.
CREATE UNIQUE INDEX uq_dns_bindings_active_fqdn
    ON dns_bindings (dns_provider_id, lower(fqdn))
    WHERE deleted_at IS NULL AND status <> 'withdrawn';
CREATE INDEX idx_dns_bindings_tenant ON dns_bindings (tenant_user_id, instance_id) WHERE deleted_at IS NULL;

CREATE TABLE dns_managed_records (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    dns_binding_id              uuid NOT NULL,
    tenant_user_id              uuid NOT NULL,
    record_type                 text NOT NULL CHECK (record_type IN ('A', 'AAAA')),
    fqdn                        text NOT NULL,
    provider_record_id          text,
    member_key                  text NOT NULL DEFAULT '',
    expected_value              inet,
    last_known_value            inet,
    is_managed                  boolean NOT NULL DEFAULT true,
    sync_state                  text NOT NULL DEFAULT 'pending' CHECK (sync_state IN ('pending', 'synced', 'conflict_external', 'withdrawn', 'failed')),
    last_readback_at            timestamptz,
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_dns_rec_binding FOREIGN KEY (dns_binding_id, tenant_user_id)
        REFERENCES dns_bindings(id, tenant_user_id) ON DELETE CASCADE,
    UNIQUE (dns_binding_id, record_type, member_key)
);

-- =============================================================================
-- MIGRATION 0009: Cost, Credits, Budgets, User Allocations (COST-01)
-- =============================================================================

CREATE TABLE cost_snapshots (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
    payer_account_id            text CHECK (payer_account_id IS NULL OR payer_account_id ~ '^[0-9]{12}$'),
    region                      text NOT NULL DEFAULT 'global',
    service_name                text NOT NULL,
    period_start                date NOT NULL,
    period_end                  date NOT NULL,
    granularity                 text NOT NULL CHECK (granularity IN ('daily', 'monthly', 'forecast')),
    amount                      numeric(20,6),
    currency                    char(3) NOT NULL DEFAULT 'USD',
    data_status                 text NOT NULL CHECK (data_status IN ('available', 'empty', 'permission_denied', 'unavailable', 'delayed')),
    cost_source                 text NOT NULL CHECK (cost_source IN ('cost_explorer', 'aws_budgets', 'lightsail_estimate')),
    fetched_at                  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (cloud_account_id, region, service_name, period_start, period_end, granularity, currency, cost_source)
);

CREATE INDEX idx_cost_snapshots_lookup ON cost_snapshots (cloud_account_id, granularity, period_start DESC);

-- Billing GetCredits deduplicated per payer_account_id + credit_source_id.
CREATE TABLE credit_balances (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id) ON DELETE CASCADE,
    payer_account_id            text NOT NULL CHECK (payer_account_id ~ '^[0-9]{12}$'),
    credit_source_id            text NOT NULL,
    credit_name                 text NOT NULL,
    balance_type                text NOT NULL CHECK (balance_type IN ('credit', 'free_tier', 'cash_balance')),
    remaining_amount            numeric(20,6),
    currency                    char(3) NOT NULL DEFAULT 'USD',
    applicable_products         text[] NOT NULL DEFAULT '{}',
    is_shared                   boolean NOT NULL DEFAULT false,
    expires_at                  timestamptz,
    data_status                 text NOT NULL CHECK (data_status IN ('available', 'empty', 'permission_denied', 'unavailable', 'delayed')),
    fetched_at                  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (payer_account_id, credit_source_id, currency)
);

CREATE TABLE cost_budgets (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    scope_type                  text NOT NULL CHECK (scope_type IN ('global', 'account', 'user')),
    tenant_user_id              uuid REFERENCES users(id),
    cloud_account_id            uuid REFERENCES cloud_accounts(id),
    billing_period_month        date NOT NULL CHECK (EXTRACT(DAY FROM billing_period_month) = 1),
    currency                    char(3) NOT NULL DEFAULT 'USD',
    monthly_limit               numeric(20,6) CHECK (monthly_limit IS NULL OR monthly_limit >= 0),
    incurred_amount             numeric(20,6),
    committed_estimate_amount   numeric(20,6) NOT NULL DEFAULT 0 CHECK (committed_estimate_amount >= 0),
    warn_threshold_bps          integer NOT NULL DEFAULT 8000 CHECK (warn_threshold_bps BETWEEN 1 AND 10000),
    pause_create_on_exceed      boolean NOT NULL DEFAULT false,
    credit_expiry_warn_days     integer NOT NULL DEFAULT 14 CHECK (credit_expiry_warn_days >= 0),
    version                     bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT chk_cost_budget_scope CHECK (
        (scope_type = 'user' AND tenant_user_id IS NOT NULL) OR
        (scope_type = 'account' AND cloud_account_id IS NOT NULL AND tenant_user_id IS NULL) OR
        (scope_type = 'global' AND tenant_user_id IS NULL AND cloud_account_id IS NULL)
    )
);

CREATE UNIQUE INDEX uq_cost_budgets_scope_month
    ON cost_budgets (scope_type, COALESCE(tenant_user_id, '00000000-0000-0000-0000-000000000000'::uuid), COALESCE(cloud_account_id, '00000000-0000-0000-0000-000000000000'::uuid), billing_period_month, currency);

CREATE TABLE user_cost_allocations (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_user_id              uuid NOT NULL REFERENCES users(id),
    cloud_account_id            uuid NOT NULL REFERENCES cloud_accounts(id),
    instance_id                 uuid REFERENCES instances(id),
    resource_generation         bigint,
    billing_period_month        date NOT NULL CHECK (EXTRACT(DAY FROM billing_period_month) = 1),
    currency                    char(3) NOT NULL DEFAULT 'USD',
    allocated_amount            numeric(20,6),
    is_estimated                boolean NOT NULL DEFAULT true,
    estimation_basis            text NOT NULL DEFAULT '',
    unallocated_note            text NOT NULL DEFAULT '',
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_user_cost_alloc_lookup ON user_cost_allocations (tenant_user_id, billing_period_month DESC);

-- =============================================================================
-- MIGRATION 0010: Notifications, Egress Allowlist & Transactional Outbox (MSG-01)
-- =============================================================================

CREATE TABLE egress_allowlist_cidrs (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cidr                        cidr NOT NULL UNIQUE,
    purpose                     text NOT NULL CHECK (purpose IN ('notification_webhook', 'notification_bark', 'notification_smtp', 'dns_webhook', 'all')),
    description                 text NOT NULL DEFAULT '',
    created_by_user_id          uuid NOT NULL REFERENCES users(id),
    created_at                  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE notification_channels (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    external_id                 uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_user_id              uuid REFERENCES users(id),
    scope                       text NOT NULL DEFAULT 'user' CHECK (scope IN ('user', 'system_fault')),
    channel_type                text NOT NULL CHECK (channel_type IN ('telegram', 'bark', 'email', 'discord', 'custom_webhook')),
    name                        text NOT NULL,
    config_json                 jsonb NOT NULL DEFAULT '{}'::jsonb,
    encrypted_secrets           bytea NOT NULL,
    key_version                 integer NOT NULL CHECK (key_version >= 1),
    nonce                       bytea NOT NULL,
    is_enabled                  boolean NOT NULL DEFAULT true,
    quiet_hours_start           time,
    quiet_hours_end             time,
    quiet_iana_timezone         text NOT NULL DEFAULT 'UTC',
    allow_urgent_override       boolean NOT NULL DEFAULT true,
    daily_digest_enabled        boolean NOT NULL DEFAULT false,
    last_test_status            text CHECK (last_test_status IS NULL OR last_test_status IN ('succeeded', 'failed')),
    last_tested_at              timestamptz,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    updated_at                  timestamptz NOT NULL DEFAULT now(),
    deleted_at                  timestamptz,
    CONSTRAINT chk_notif_scope_owner CHECK (
        (scope = 'system_fault' AND tenant_user_id IS NULL) OR
        (scope = 'user' AND tenant_user_id IS NOT NULL)
    ),
    CONSTRAINT uq_notification_channels_id_owner UNIQUE (id, tenant_user_id)
);

CREATE INDEX idx_notif_channels_tenant ON notification_channels (tenant_user_id) WHERE deleted_at IS NULL;

CREATE TABLE notification_subscriptions (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_id                  uuid NOT NULL,
    tenant_user_id              uuid NOT NULL,
    event_type                  text NOT NULL,
    min_severity                text NOT NULL DEFAULT 'info' CHECK (min_severity IN ('info', 'warning', 'high', 'critical')),
    is_enabled                  boolean NOT NULL DEFAULT true,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_notif_sub_channel FOREIGN KEY (channel_id, tenant_user_id)
        REFERENCES notification_channels(id, tenant_user_id) ON DELETE CASCADE,
    UNIQUE (channel_id, event_type)
);

CREATE TABLE notification_outbox (
    id                          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_user_id              uuid REFERENCES users(id),
    channel_id                  uuid NOT NULL REFERENCES notification_channels(id),
    event_id                    uuid NOT NULL DEFAULT gen_random_uuid(),
    event_type                  text NOT NULL,
    severity                    text NOT NULL CHECK (severity IN ('info', 'warning', 'high', 'critical')),
    dedupe_key                  text NOT NULL UNIQUE,
    payload_redacted            jsonb NOT NULL,
    status                      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sending', 'accepted', 'delivered', 'failed', 'suppressed')),
    attempt_count               integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts                integer NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
    next_attempt_at             timestamptz NOT NULL DEFAULT now(),
    provider_receipt_id         text,
    last_error                  text,
    created_at                  timestamptz NOT NULL DEFAULT now(),
    sent_at                     timestamptz
);

CREATE INDEX idx_notif_outbox_pending
    ON notification_outbox (next_attempt_at ASC, created_at ASC)
    WHERE status IN ('pending', 'sending');
CREATE INDEX idx_notif_outbox_tenant_hist
    ON notification_outbox (tenant_user_id, created_at DESC)
    WHERE tenant_user_id IS NOT NULL;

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

-- =============================================================================
-- MIGRATION 0012: Enable & Force Row-Level Security + Default-Deny Policies + Role Grants
-- =============================================================================

-- Enable + Force RLS on ALL tenant-scoped, identity, credential, billing, job, and audit tables.
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE system_bootstrap_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE system_bootstrap_state FORCE ROW LEVEL SECURITY;
ALTER TABLE setup_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE setup_tokens FORCE ROW LEVEL SECURITY;
ALTER TABLE user_invites ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_invites FORCE ROW LEVEL SECURITY;
ALTER TABLE user_password_resets ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_password_resets FORCE ROW LEVEL SECURITY;
ALTER TABLE user_mfa_totp ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_mfa_totp FORCE ROW LEVEL SECURITY;
ALTER TABLE user_passkeys ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_passkeys FORCE ROW LEVEL SECURITY;
ALTER TABLE user_recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_recovery_codes FORCE ROW LEVEL SECURITY;
ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_sessions FORCE ROW LEVEL SECURITY;
ALTER TABLE api_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY;
ALTER TABLE reauth_confirmations ENABLE ROW LEVEL SECURITY;
ALTER TABLE reauth_confirmations FORCE ROW LEVEL SECURITY;
ALTER TABLE login_rate_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE login_rate_limits FORCE ROW LEVEL SECURITY;

ALTER TABLE cloud_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE cloud_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE cloud_credential_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE cloud_credential_bindings FORCE ROW LEVEL SECURITY;
ALTER TABLE cloud_account_permission_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE cloud_account_permission_checks FORCE ROW LEVEL SECURITY;
ALTER TABLE cloud_region_sync_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE cloud_region_sync_states FORCE ROW LEVEL SECURITY;
ALTER TABLE cloud_service_quotas ENABLE ROW LEVEL SECURITY;
ALTER TABLE cloud_service_quotas FORCE ROW LEVEL SECURITY;
ALTER TABLE user_account_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_account_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE user_quotas ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_quotas FORCE ROW LEVEL SECURITY;
ALTER TABLE user_quota_counters ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_quota_counters FORCE ROW LEVEL SECURITY;
ALTER TABLE quota_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE quota_reservations FORCE ROW LEVEL SECURITY;

ALTER TABLE instances ENABLE ROW LEVEL SECURITY;
ALTER TABLE instances FORCE ROW LEVEL SECURITY;
ALTER TABLE instance_ownership_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE instance_ownership_history FORCE ROW LEVEL SECURITY;
ALTER TABLE instance_ip_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE instance_ip_history FORCE ROW LEVEL SECURITY;
ALTER TABLE instance_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE instance_templates FORCE ROW LEVEL SECURITY;
ALTER TABLE ssh_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE ssh_keys FORCE ROW LEVEL SECURITY;
ALTER TABLE static_ips ENABLE ROW LEVEL SECURITY;
ALTER TABLE static_ips FORCE ROW LEVEL SECURITY;
ALTER TABLE firewall_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE firewall_templates FORCE ROW LEVEL SECURITY;
ALTER TABLE firewall_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE firewall_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshots FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE attached_disks ENABLE ROW LEVEL SECURITY;
ALTER TABLE attached_disks FORCE ROW LEVEL SECURITY;
ALTER TABLE windows_rdp_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE windows_rdp_credentials FORCE ROW LEVEL SECURITY;
ALTER TABLE instance_creation_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE instance_creation_batches FORCE ROW LEVEL SECURITY;
ALTER TABLE instance_creation_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE instance_creation_plans FORCE ROW LEVEL SECURITY;

ALTER TABLE traffic_metric_buckets_300s ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_metric_buckets_300s FORCE ROW LEVEL SECURITY;
ALTER TABLE traffic_pending_verification_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_pending_verification_ledger FORCE ROW LEVEL SECURITY;
ALTER TABLE traffic_rollups_hourly ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_rollups_hourly FORCE ROW LEVEL SECURITY;
ALTER TABLE traffic_rollups_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_rollups_daily FORCE ROW LEVEL SECURITY;
ALTER TABLE traffic_rollups_monthly ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_rollups_monthly FORCE ROW LEVEL SECURITY;
ALTER TABLE traffic_shared_pool_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_shared_pool_ledger FORCE ROW LEVEL SECURITY;
ALTER TABLE traffic_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE traffic_rule_tiers ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_rule_tiers FORCE ROW LEVEL SECURITY;
ALTER TABLE traffic_pool_auto_destroy_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_pool_auto_destroy_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE traffic_threshold_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE traffic_threshold_events FORCE ROW LEVEL SECURITY;
ALTER TABLE circuit_breaker_locks ENABLE ROW LEVEL SECURITY;
ALTER TABLE circuit_breaker_locks FORCE ROW LEVEL SECURITY;
ALTER TABLE maintenance_locks ENABLE ROW LEVEL SECURITY;
ALTER TABLE maintenance_locks FORCE ROW LEVEL SECURITY;
ALTER TABLE destruction_countdowns ENABLE ROW LEVEL SECURITY;
ALTER TABLE destruction_countdowns FORCE ROW LEVEL SECURITY;

ALTER TABLE job_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE job_batches FORCE ROW LEVEL SECURITY;
ALTER TABLE jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE resource_mutex_locks ENABLE ROW LEVEL SECURITY;
ALTER TABLE resource_mutex_locks FORCE ROW LEVEL SECURITY;
ALTER TABLE idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency_keys FORCE ROW LEVEL SECURITY;
ALTER TABLE automation_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE automation_schedules FORCE ROW LEVEL SECURITY;
ALTER TABLE ip_rotation_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE ip_rotation_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE ip_rotation_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE ip_rotation_batches FORCE ROW LEVEL SECURITY;
ALTER TABLE ip_rotation_batch_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE ip_rotation_batch_items FORCE ROW LEVEL SECURITY;
ALTER TABLE ip_rotation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ip_rotation_runs FORCE ROW LEVEL SECURITY;

ALTER TABLE dns_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE dns_providers FORCE ROW LEVEL SECURITY;
ALTER TABLE dns_zone_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE dns_zone_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE dns_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE dns_bindings FORCE ROW LEVEL SECURITY;
ALTER TABLE dns_managed_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE dns_managed_records FORCE ROW LEVEL SECURITY;

ALTER TABLE cost_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE cost_snapshots FORCE ROW LEVEL SECURITY;
ALTER TABLE credit_balances ENABLE ROW LEVEL SECURITY;
ALTER TABLE credit_balances FORCE ROW LEVEL SECURITY;
ALTER TABLE cost_budgets ENABLE ROW LEVEL SECURITY;
ALTER TABLE cost_budgets FORCE ROW LEVEL SECURITY;
ALTER TABLE user_cost_allocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_cost_allocations FORCE ROW LEVEL SECURITY;

ALTER TABLE egress_allowlist_cidrs ENABLE ROW LEVEL SECURITY;
ALTER TABLE egress_allowlist_cidrs FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_channels FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_subscriptions FORCE ROW LEVEL SECURITY;
ALTER TABLE notification_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_outbox FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
ALTER TABLE cloud_api_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE cloud_api_logs FORCE ROW LEVEL SECURITY;
ALTER TABLE login_audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE login_audit_logs FORCE ROW LEVEL SECURITY;
ALTER TABLE backup_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE backup_records FORCE ROW LEVEL SECURITY;
ALTER TABLE system_reconciliation_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE system_reconciliation_state FORCE ROW LEVEL SECURITY;
ALTER TABLE data_retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE data_retention_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE billing_period_archives ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing_period_archives FORCE ROW LEVEL SECURITY;
ALTER TABLE overview_user_aggregates ENABLE ROW LEVEL SECURITY;
ALTER TABLE overview_user_aggregates FORCE ROW LEVEL SECURITY;
ALTER TABLE overview_global_aggregates ENABLE ROW LEVEL SECURITY;
ALTER TABLE overview_global_aggregates FORCE ROW LEVEL SECURITY;

-- ---- RLS Policies: Identity & Auth ----
CREATE POLICY p_users_select ON users FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(id) OR app_is_auth_context() OR app_is_system_worker());
CREATE POLICY p_users_insert ON users FOR INSERT
    WITH CHECK (app_is_super_admin() OR app_is_auth_context());
CREATE POLICY p_users_update ON users FOR UPDATE
    USING (app_is_super_admin() OR app_is_tenant_writer(id) OR app_is_auth_context())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(id) OR app_is_auth_context());

CREATE POLICY p_bootstrap_all ON system_bootstrap_state FOR ALL
    USING (app_is_super_admin() OR app_is_auth_context() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_auth_context());

CREATE POLICY p_setup_tokens_all ON setup_tokens FOR ALL
    USING (app_is_auth_context() OR app_is_system_worker())
    WITH CHECK (app_is_auth_context() OR app_is_system_worker());

CREATE POLICY p_user_invites_all ON user_invites FOR ALL
    USING (app_is_super_admin() OR app_is_auth_context())
    WITH CHECK (app_is_super_admin() OR app_is_auth_context());

CREATE POLICY p_password_resets_all ON user_password_resets FOR ALL
    USING (app_is_super_admin() OR app_is_auth_context())
    WITH CHECK (app_is_super_admin() OR app_is_auth_context());

CREATE POLICY p_mfa_totp_select ON user_mfa_totp FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(user_id) OR app_is_auth_context());
CREATE POLICY p_mfa_totp_write ON user_mfa_totp FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_auth_context())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_auth_context());

CREATE POLICY p_passkeys_select ON user_passkeys FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(user_id) OR app_is_auth_context());
CREATE POLICY p_passkeys_write ON user_passkeys FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_auth_context())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_auth_context());

CREATE POLICY p_recovery_codes_all ON user_recovery_codes FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_auth_context())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_auth_context());

CREATE POLICY p_sessions_select ON user_sessions FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(user_id) OR app_is_auth_context() OR app_is_system_worker());
CREATE POLICY p_sessions_write ON user_sessions FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_auth_context() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_auth_context() OR app_is_system_worker());

CREATE POLICY p_api_tokens_select ON api_tokens FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(user_id) OR app_is_auth_context());
CREATE POLICY p_api_tokens_write ON api_tokens FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_auth_context() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_auth_context() OR app_is_system_worker());

CREATE POLICY p_reauth_conf_all ON reauth_confirmations FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(user_id));

CREATE POLICY p_login_rl_all ON login_rate_limits FOR ALL
    USING (app_is_auth_context() OR app_is_super_admin() OR app_is_system_worker())
    WITH CHECK (app_is_auth_context() OR app_is_super_admin());

-- ---- RLS Policies: Cloud Accounts, Credentials, Grants, Quotas ----
CREATE POLICY p_cloud_accounts_select ON cloud_accounts FOR SELECT
    USING (
        app_is_super_admin()
        OR app_is_scanner()
        OR app_is_system_worker()
        OR (
            app_current_role() IN ('member', 'readonly')
            AND app_current_user_id() IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM user_account_grants g
                WHERE g.cloud_account_id = cloud_accounts.id
                  AND g.tenant_user_id = app_current_user_id()
                  AND g.status = 'active'
                  AND (g.expires_at IS NULL OR g.expires_at > now())
            )
        )
    );
CREATE POLICY p_cloud_accounts_write ON cloud_accounts FOR ALL
    USING (app_is_super_admin() OR app_is_scanner())
    WITH CHECK (app_is_super_admin());

-- Credentials are strictly invisible to normal/readonly users!
CREATE POLICY p_cloud_cred_all ON cloud_credential_bindings FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin());

CREATE POLICY p_cloud_perm_all ON cloud_account_permission_checks FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_scanner());

CREATE POLICY p_region_sync_select ON cloud_region_sync_states FOR SELECT
    USING (
        app_is_super_admin() OR app_is_scanner() OR app_is_system_worker()
        OR EXISTS (
            SELECT 1 FROM user_account_grants g
            WHERE g.cloud_account_id = cloud_region_sync_states.cloud_account_id
              AND g.tenant_user_id = app_current_user_id()
              AND g.status = 'active'
        )
    );
CREATE POLICY p_region_sync_write ON cloud_region_sync_states FOR ALL
    USING (app_is_super_admin() OR app_is_scanner())
    WITH CHECK (app_is_super_admin() OR app_is_scanner());

CREATE POLICY p_service_quotas_select ON cloud_service_quotas FOR SELECT
    USING (
        app_is_super_admin() OR app_is_scanner() OR app_is_system_worker()
        OR EXISTS (
            SELECT 1 FROM user_account_grants g
            WHERE g.cloud_account_id = cloud_service_quotas.cloud_account_id
              AND g.tenant_user_id = app_current_user_id()
              AND g.status = 'active'
        )
    );
CREATE POLICY p_service_quotas_write ON cloud_service_quotas FOR ALL
    USING (app_is_super_admin() OR app_is_scanner())
    WITH CHECK (app_is_super_admin() OR app_is_scanner());

CREATE POLICY p_grants_select ON user_account_grants FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker() OR app_is_scanner());
CREATE POLICY p_grants_write ON user_account_grants FOR ALL
    USING (app_is_super_admin())
    WITH CHECK (app_is_super_admin());

CREATE POLICY p_quotas_select ON user_quotas FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_quotas_write ON user_quotas FOR ALL
    USING (app_is_super_admin())
    WITH CHECK (app_is_super_admin());

CREATE POLICY p_quota_counters_select ON user_quota_counters FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_quota_counters_write ON user_quota_counters FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_quota_res_select ON quota_reservations FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_quota_res_write ON quota_reservations FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

-- ---- RLS Policies: Compute & Companion Resources ----
CREATE POLICY p_instances_select ON instances FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_instances_insert ON instances FOR INSERT
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_instances_update ON instances FOR UPDATE
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_instances_delete ON instances FOR DELETE
    USING (app_is_super_admin());

CREATE POLICY p_ownership_hist_select ON instance_ownership_history FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(to_user_id) OR app_is_tenant_reader(from_user_id) OR app_is_system_worker());
CREATE POLICY p_ownership_hist_write ON instance_ownership_history FOR ALL
    USING (app_is_super_admin() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_system_worker() OR app_is_tenant_writer(to_user_id));

CREATE POLICY p_ip_hist_select ON instance_ip_history FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_ip_hist_write ON instance_ip_history FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker() OR app_is_scanner())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker() OR app_is_scanner());

CREATE POLICY p_templates_select ON instance_templates FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR (is_admin_shared = true AND app_current_user_id() IS NOT NULL));
CREATE POLICY p_templates_write ON instance_templates FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id))
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id));

CREATE POLICY p_ssh_keys_select ON ssh_keys FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_ssh_keys_write ON ssh_keys FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_static_ips_select ON static_ips FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_static_ips_write ON static_ips FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_fw_templates_select ON firewall_templates FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR (is_system_preset = true AND app_current_user_id() IS NOT NULL));
CREATE POLICY p_fw_templates_write ON firewall_templates FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id))
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id));

CREATE POLICY p_fw_rules_select ON firewall_rules FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_fw_rules_write ON firewall_rules FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_snapshots_select ON snapshots FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_snapshots_write ON snapshots FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_snapshot_policies_select ON snapshot_policies FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_snapshot_policies_write ON snapshot_policies FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_disks_select ON attached_disks FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_disks_write ON attached_disks FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_rdp_select ON windows_rdp_credentials FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_rdp_write ON windows_rdp_credentials FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_create_batches_select ON instance_creation_batches FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_create_batches_write ON instance_creation_batches FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_create_plans_select ON instance_creation_plans FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_create_plans_write ON instance_creation_plans FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

-- ---- RLS Policies: Traffic Metering, Pool Ledger, Breakers, Destruction Countdowns ----
CREATE POLICY p_buckets_300s_select ON traffic_metric_buckets_300s FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_buckets_300s_write ON traffic_metric_buckets_300s FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker() OR app_is_archiver())
    WITH CHECK (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_pending_ledger_all ON traffic_pending_verification_ledger FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_rollup_h_select ON traffic_rollups_hourly FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_rollup_h_write ON traffic_rollups_hourly FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker() OR app_is_archiver())
    WITH CHECK (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_rollup_d_select ON traffic_rollups_daily FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_rollup_d_write ON traffic_rollups_daily FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker() OR app_is_archiver())
    WITH CHECK (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_rollup_m_select ON traffic_rollups_monthly FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_rollup_m_write ON traffic_rollups_monthly FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_shared_pool_select ON traffic_shared_pool_ledger FOR SELECT
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_shared_pool_write ON traffic_shared_pool_ledger FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_traffic_rules_select ON traffic_rules FOR SELECT
    USING (
        app_is_super_admin()
        OR app_is_scanner()
        OR app_is_system_worker()
        OR (scope_type IN ('instance', 'user') AND app_is_tenant_reader(tenant_user_id))
    );
CREATE POLICY p_traffic_rules_write ON traffic_rules FOR ALL
    USING (
        app_is_super_admin()
        OR app_is_system_worker()
        OR (scope_type IN ('instance', 'user') AND app_is_tenant_writer(tenant_user_id))
    )
    WITH CHECK (
        app_is_super_admin()
        OR app_is_system_worker()
        OR (scope_type IN ('instance', 'user') AND app_is_tenant_writer(tenant_user_id))
    );

CREATE POLICY p_traffic_rule_tiers_select ON traffic_rule_tiers FOR SELECT
    USING (
        app_is_super_admin()
        OR app_is_scanner()
        OR app_is_system_worker()
        OR EXISTS (
            SELECT 1 FROM traffic_rules r
            WHERE r.id = traffic_rule_tiers.traffic_rule_id
              AND r.scope_type IN ('instance', 'user')
              AND app_is_tenant_reader(r.tenant_user_id)
        )
    );
CREATE POLICY p_traffic_rule_tiers_write ON traffic_rule_tiers FOR ALL
    USING (
        app_is_super_admin()
        OR app_is_system_worker()
        OR EXISTS (
            SELECT 1 FROM traffic_rules r
            WHERE r.id = traffic_rule_tiers.traffic_rule_id
              AND r.scope_type IN ('instance', 'user')
              AND app_is_tenant_writer(r.tenant_user_id)
        )
    )
    WITH CHECK (
        app_is_super_admin()
        OR app_is_system_worker()
        OR EXISTS (
            SELECT 1 FROM traffic_rules r
            WHERE r.id = traffic_rule_tiers.traffic_rule_id
              AND r.scope_type IN ('instance', 'user')
              AND app_is_tenant_writer(r.tenant_user_id)
        )
    );

CREATE POLICY p_pool_adg_select ON traffic_pool_auto_destroy_grants FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_pool_adg_write ON traffic_pool_auto_destroy_grants FOR ALL
    USING (app_is_super_admin() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_system_worker());

CREATE POLICY p_tte_select ON traffic_threshold_events FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_tte_write ON traffic_threshold_events FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_cbl_select ON circuit_breaker_locks FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_cbl_write ON circuit_breaker_locks FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_maint_locks_select ON maintenance_locks FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_maint_locks_insert ON maintenance_locks FOR INSERT
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_maint_locks_update ON maintenance_locks FOR UPDATE
    USING (
        app_is_super_admin()
        OR app_is_system_worker()
        OR (app_is_tenant_writer(tenant_user_id) AND (lock_type = 'manual_stop' OR created_by = app_current_user_id()))
    )
    WITH CHECK (
        app_is_super_admin()
        OR app_is_system_worker()
        OR (app_is_tenant_writer(tenant_user_id) AND (lock_type = 'manual_stop' OR created_by = app_current_user_id()))
    );
CREATE POLICY p_maint_locks_delete ON maintenance_locks FOR DELETE
    USING (
        app_is_super_admin()
        OR app_is_system_worker()
        OR (app_is_tenant_writer(tenant_user_id) AND (lock_type = 'manual_stop' OR created_by = app_current_user_id()))
    );

CREATE POLICY p_dc_select ON destruction_countdowns FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_dc_write ON destruction_countdowns FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

-- ---- RLS Policies: Jobs, Mutexes, Idempotency, Schedules, IP Rotation ----
CREATE POLICY p_job_batches_select ON job_batches FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_job_batches_write ON job_batches FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_jobs_select ON jobs FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker() OR app_is_scanner());
CREATE POLICY p_jobs_write ON jobs FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker() OR app_is_scanner() OR app_is_archiver())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker() OR app_is_scanner());

CREATE POLICY p_mutex_all ON resource_mutex_locks FOR ALL
    USING (app_is_super_admin() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_system_worker());

CREATE POLICY p_idem_all ON idempotency_keys FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(actor_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(actor_user_id) OR app_is_system_worker());

CREATE POLICY p_sched_select ON automation_schedules FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_sched_write ON automation_schedules FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_ip_rot_pol_select ON ip_rotation_policies FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_ip_rot_pol_write ON ip_rotation_policies FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_ip_rot_batches_select ON ip_rotation_batches FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_ip_rot_batches_write ON ip_rotation_batches FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_ip_rot_bi_select ON ip_rotation_batch_items FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_ip_rot_bi_write ON ip_rotation_batch_items FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_ip_rot_runs_select ON ip_rotation_runs FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_ip_rot_runs_write ON ip_rotation_runs FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

-- ---- RLS Policies: DNS & DDNS ----
CREATE POLICY p_dns_providers_select ON dns_providers FOR SELECT
    USING (
        app_is_super_admin() OR app_is_system_worker()
        OR app_is_tenant_reader(owner_user_id)
        OR EXISTS (
            SELECT 1 FROM dns_zone_grants zg
            WHERE zg.dns_provider_id = dns_providers.id
              AND zg.tenant_user_id = app_current_user_id()
              AND zg.status = 'active'
        )
    );
CREATE POLICY p_dns_providers_write ON dns_providers FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(owner_user_id))
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(owner_user_id));

CREATE POLICY p_dns_grants_select ON dns_zone_grants FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_dns_grants_write ON dns_zone_grants FOR ALL
    USING (app_is_super_admin())
    WITH CHECK (app_is_super_admin());

CREATE POLICY p_dns_bindings_select ON dns_bindings FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_dns_bindings_write ON dns_bindings FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_dns_records_select ON dns_managed_records FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_dns_records_write ON dns_managed_records FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

-- ---- RLS Policies: Cost, Credits, Budgets ----
CREATE POLICY p_cost_snap_all ON cost_snapshots FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_credits_all ON credit_balances FOR ALL
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker());

CREATE POLICY p_cost_budgets_select ON cost_budgets FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_cost_budgets_write ON cost_budgets FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker());

CREATE POLICY p_user_cost_alloc_select ON user_cost_allocations FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_user_cost_alloc_write ON user_cost_allocations FOR ALL
    USING (app_is_super_admin() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_system_worker());

-- ---- RLS Policies: Notifications & Outbox ----
CREATE POLICY p_egress_allow_all ON egress_allowlist_cidrs FOR ALL
    USING (app_is_super_admin() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin());

CREATE POLICY p_notif_chan_select ON notification_channels FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_notif_chan_write ON notification_channels FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id))
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id));

CREATE POLICY p_notif_sub_select ON notification_subscriptions FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_notif_sub_write ON notification_subscriptions FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id))
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id));

CREATE POLICY p_notif_outbox_select ON notification_outbox FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker());
CREATE POLICY p_notif_outbox_insert ON notification_outbox FOR INSERT
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker() OR app_is_scanner());
CREATE POLICY p_notif_outbox_update ON notification_outbox FOR UPDATE
    USING (app_is_super_admin() OR app_is_system_worker())
    WITH CHECK (app_is_super_admin() OR app_is_system_worker());
CREATE POLICY p_notif_outbox_delete ON notification_outbox FOR DELETE
    USING (app_is_archiver());

-- ---- RLS Policies: Append-Only Audit, Cloud API, Login Logs, Backups, Overview ----
CREATE POLICY p_audit_select ON audit_logs FOR SELECT
    USING (
        app_is_super_admin()
        OR app_is_system_worker()
        OR app_is_archiver()
        OR (
            app_current_role() IN ('member', 'readonly')
            AND app_current_user_id() IS NOT NULL
            AND (
                beneficiary_user_id = app_current_user_id()
                OR (actor_user_id = app_current_user_id() AND beneficiary_user_id IS NULL)
            )
        )
    );
CREATE POLICY p_audit_insert ON audit_logs FOR INSERT
    WITH CHECK (app_current_user_id() IS NOT NULL OR app_is_auth_context() OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_audit_delete_archiver ON audit_logs FOR DELETE
    USING (app_is_archiver());

CREATE POLICY p_cloud_api_select ON cloud_api_logs FOR SELECT
    USING (app_is_super_admin() OR app_is_scanner() OR app_is_system_worker() OR app_is_archiver());
CREATE POLICY p_cloud_api_insert ON cloud_api_logs FOR INSERT
    WITH CHECK (app_current_user_id() IS NOT NULL OR app_is_scanner() OR app_is_system_worker());
CREATE POLICY p_cloud_api_delete_archiver ON cloud_api_logs FOR DELETE
    USING (app_is_archiver());

CREATE POLICY p_login_audit_select ON login_audit_logs FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(user_id) OR app_is_archiver());
CREATE POLICY p_login_audit_insert ON login_audit_logs FOR INSERT
    WITH CHECK (app_is_auth_context() OR app_current_user_id() IS NOT NULL OR app_is_system_worker());
CREATE POLICY p_login_audit_delete_archiver ON login_audit_logs FOR DELETE
    USING (app_is_archiver());

CREATE POLICY p_backup_all ON backup_records FOR ALL
    USING (app_is_super_admin() OR app_is_system_worker() OR app_is_archiver())
    WITH CHECK (app_is_super_admin() OR app_is_system_worker());

CREATE POLICY p_recon_state_all ON system_reconciliation_state FOR ALL
    USING (app_is_super_admin() OR app_is_system_worker() OR app_is_scanner())
    WITH CHECK (app_is_super_admin() OR app_is_system_worker());

CREATE POLICY p_retention_all ON data_retention_policies FOR ALL
    USING (app_is_super_admin() OR app_is_system_worker() OR app_is_archiver())
    WITH CHECK (app_is_super_admin() OR app_is_archiver());

CREATE POLICY p_archives_all ON billing_period_archives FOR ALL
    USING (app_is_super_admin() OR app_is_system_worker() OR app_is_archiver())
    WITH CHECK (app_is_super_admin() OR app_is_archiver());

CREATE POLICY p_overview_user_select ON overview_user_aggregates FOR SELECT
    USING (app_is_super_admin() OR app_is_tenant_reader(tenant_user_id) OR app_is_system_worker() OR app_is_scanner());
CREATE POLICY p_overview_user_write ON overview_user_aggregates FOR ALL
    USING (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker() OR app_is_scanner())
    WITH CHECK (app_is_super_admin() OR app_is_tenant_writer(tenant_user_id) OR app_is_system_worker() OR app_is_scanner());

CREATE POLICY p_overview_global_select ON overview_global_aggregates FOR SELECT
    USING (app_is_super_admin() OR app_is_system_worker() OR app_is_scanner());
CREATE POLICY p_overview_global_write ON overview_global_aggregates FOR ALL
    USING (app_is_super_admin() OR app_is_system_worker() OR app_is_scanner())
    WITH CHECK (app_is_super_admin() OR app_is_system_worker() OR app_is_scanner());

-- ---- Least-Privilege Object Grants ----
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, cp_app, cp_scanner, cp_system;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, cp_app, cp_scanner, cp_system;

GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO cp_app, cp_scanner, cp_system;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO cp_app, cp_scanner, cp_system;

-- Read-only catalog tables for cp_app
GRANT SELECT ON bundle_equivalence_groups, lightsail_catalog_bundles, lightsail_catalog_blueprints TO cp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON bundle_equivalence_groups, lightsail_catalog_bundles, lightsail_catalog_blueprints TO cp_scanner, cp_system;

-- cp_app operational tables (all guarded by forced RLS)
GRANT SELECT, INSERT, UPDATE, DELETE ON
    users, system_bootstrap_state, setup_tokens, user_invites, user_password_resets,
    user_mfa_totp, user_passkeys, user_recovery_codes, user_sessions, api_tokens,
    reauth_confirmations, login_rate_limits,
    cloud_accounts, cloud_credential_bindings, cloud_account_permission_checks,
    cloud_region_sync_states, cloud_service_quotas, user_account_grants,
    user_quotas, user_quota_counters, quota_reservations,
    instances, instance_ownership_history, instance_ip_history, instance_templates,
    ssh_keys, static_ips, firewall_templates, firewall_rules, snapshots, snapshot_policies,
    attached_disks, windows_rdp_credentials, instance_creation_batches, instance_creation_plans,
    traffic_metric_buckets_300s, traffic_pending_verification_ledger,
    traffic_rollups_hourly, traffic_rollups_daily, traffic_rollups_monthly,
    traffic_shared_pool_ledger, traffic_rules, traffic_rule_tiers, traffic_pool_auto_destroy_grants,
    traffic_threshold_events, circuit_breaker_locks, maintenance_locks, destruction_countdowns,
    job_batches, jobs, resource_mutex_locks, idempotency_keys,
    automation_schedules, ip_rotation_policies, ip_rotation_batches, ip_rotation_batch_items, ip_rotation_runs,
    dns_providers, dns_zone_grants, dns_bindings, dns_managed_records,
    cost_snapshots, credit_balances, cost_budgets, user_cost_allocations,
    egress_allowlist_cidrs, notification_channels, notification_subscriptions, notification_outbox,
    backup_records, system_reconciliation_state, data_retention_policies, billing_period_archives,
    overview_user_aggregates, overview_global_aggregates
TO cp_app;

-- Append-only privileges for cp_app & cp_scanner on audit tables (NO UPDATE / DELETE / TRUNCATE).
GRANT SELECT, INSERT ON audit_logs, cloud_api_logs, login_audit_logs TO cp_app;
GRANT SELECT, INSERT ON audit_logs, cloud_api_logs TO cp_scanner;

-- cp_scanner privileges (discovery & 5-minute traffic collection)
GRANT SELECT, INSERT, UPDATE ON
    cloud_accounts, cloud_account_permission_checks, cloud_region_sync_states, cloud_service_quotas,
    instances, instance_ip_history, static_ips, firewall_rules, snapshots, attached_disks,
    traffic_metric_buckets_300s, traffic_pending_verification_ledger,
    traffic_rollups_hourly, traffic_rollups_daily, traffic_rollups_monthly,
    traffic_shared_pool_ledger, traffic_threshold_events, circuit_breaker_locks,
    jobs, cost_snapshots, credit_balances, notification_outbox,
    overview_user_aggregates, overview_global_aggregates
TO cp_scanner;
GRANT SELECT ON cloud_credential_bindings, user_account_grants, snapshot_policies, traffic_rules, traffic_rule_tiers, traffic_pool_auto_destroy_grants, maintenance_locks, system_reconciliation_state TO cp_scanner;

-- cp_system privileges (worker, scheduler, outbox, backup, archiver)
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO cp_system;
REVOKE UPDATE ON audit_logs, cloud_api_logs, login_audit_logs FROM cp_system;

RESET ROLE;

RESET ROLE;
