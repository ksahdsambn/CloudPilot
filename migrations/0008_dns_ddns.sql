-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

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
