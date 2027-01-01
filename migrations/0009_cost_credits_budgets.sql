-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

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
