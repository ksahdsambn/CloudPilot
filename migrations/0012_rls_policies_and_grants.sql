-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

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
