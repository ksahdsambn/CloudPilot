-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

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
