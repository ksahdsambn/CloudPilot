-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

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
