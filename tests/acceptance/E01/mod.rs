//! Stage E acceptance task E01 integration test suite (`ID-01`, `ID-02`, `ID-03`, `AWS-01`, `AWS-02`, `COST-01-005`, `API-01-007`).

#[path = "api_scheduled_policy_reauth.rs"]
mod api_scheduled_policy_reauth_mod;
mod aws01_tests;
mod aws02_tests;
#[path = "cost_user_isolation_attribution.rs"]
mod cost_user_isolation_attribution_mod;
#[allow(dead_code)]
mod harness;
mod id01_tests;
mod id02_tests;
mod id03_tests;

#[test]
fn e01_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[tokio::test]
async fn c01_id01_bootstrap_15m_cli_gate_and_race() -> anyhow::Result<()> {
    id01_tests::id01_bootstrap_15m_cli_gate_and_race().await
}

#[tokio::test]
async fn c01_id01_registration_toggle_and_24h_invite() -> anyhow::Result<()> {
    id01_tests::id01_registration_toggle_and_24h_invite().await
}

#[tokio::test]
async fn c01_id01_argon2_token_digests_and_15m_reset() -> anyhow::Result<()> {
    id01_tests::id01_argon2_token_digests_and_15m_reset().await
}

#[tokio::test]
async fn c01_id01_superadmin_mandatory_mfa_totp_passkey() -> anyhow::Result<()> {
    id01_tests::id01_superadmin_mandatory_mfa_totp_passkey().await
}

#[tokio::test]
async fn c01_id01_cookie_csrf_ratelimit_device_logout() -> anyhow::Result<()> {
    id01_tests::id01_cookie_csrf_ratelimit_device_logout().await
}

#[tokio::test]
async fn c11_id01_5min_reauth_all_7_gates() -> anyhow::Result<()> {
    id01_tests::id01_5min_reauth_all_7_gates().await
}

#[tokio::test]
async fn c01_id01_revocation_cascade_and_last_admin_guard() -> anyhow::Result<()> {
    id01_tests::id01_revocation_cascade_and_last_admin_guard().await
}

#[tokio::test]
async fn c02_id02_3role_capability_matrix() -> anyhow::Result<()> {
    id02_tests::id02_3role_capability_matrix().await
}

#[tokio::test]
async fn c02_id02_sharing_mode_b_anti_spoof_and_proxy_create() -> anyhow::Result<()> {
    id02_tests::id02_sharing_mode_b_anti_spoof_and_proxy_create().await
}

#[tokio::test]
async fn b02_id02_force_rls_composite_fk_and_pool_reset() -> anyhow::Result<()> {
    id02_tests::id02_force_rls_composite_fk_and_pool_reset().await
}

#[tokio::test]
async fn e01_id02_ab_full_surface_isolation_and_consistent_404() -> anyhow::Result<()> {
    id02_tests::id02_ab_full_surface_isolation_and_consistent_404().await
}

#[tokio::test]
async fn e01_id02_batch_reject_whitelist_and_queued_revoke() -> anyhow::Result<()> {
    id02_tests::id02_batch_reject_whitelist_and_queued_revoke().await
}

#[tokio::test]
async fn d31_id02_resource_transfer_preview_clean_rebuild_and_block() -> anyhow::Result<()> {
    id02_tests::id02_resource_transfer_preview_clean_rebuild_and_block().await
}

#[tokio::test]
async fn d05_id02_cloud_naming_private_net_notice_and_no_cred_exposure() -> anyhow::Result<()> {
    id02_tests::id02_cloud_naming_private_net_notice_and_no_cred_exposure().await
}

#[tokio::test]
async fn c03_id03_14_dimensions_unified_quota_path() -> anyhow::Result<()> {
    id03_tests::id03_14_dimensions_unified_quota_path().await
}

#[tokio::test]
async fn c03_id03_20_concurrent_1_slot_and_unknown_retain() -> anyhow::Result<()> {
    id03_tests::id03_20_concurrent_1_slot_and_unknown_retain().await
}

#[tokio::test]
async fn c03_id03_slot_lifecycle_and_utc_day_month_reset() -> anyhow::Result<()> {
    id03_tests::id03_slot_lifecycle_and_utc_day_month_reset().await
}

#[tokio::test]
async fn d22_id03_currency_budget_dedup_and_committed_spend() -> anyhow::Result<()> {
    id03_tests::id03_currency_budget_dedup_and_committed_spend().await
}

#[tokio::test]
async fn c04_aws01_access_key_identity_and_perm_matrix() -> anyhow::Result<()> {
    aws01_tests::aws01_access_key_identity_and_perm_matrix().await
}

#[tokio::test]
async fn c04_aws01_access_key_rotation_account_match_guard() -> anyhow::Result<()> {
    aws01_tests::aws01_access_key_rotation_account_match_guard().await
}

#[tokio::test]
async fn c04_aws01_assume_role_cache_coalesce_and_no_fallback() -> anyhow::Result<()> {
    aws01_tests::aws01_assume_role_cache_coalesce_and_no_fallback().await
}

#[tokio::test]
async fn c04_aws01_cred_disable_purge_cache_and_delete_guard() -> anyhow::Result<()> {
    aws01_tests::aws01_cred_disable_purge_cache_and_delete_guard().await
}

#[tokio::test]
async fn c04_aws01_iam_docs_server_filter_and_autodestroy_gate() -> anyhow::Result<()> {
    aws01_tests::aws01_iam_docs_server_filter_and_autodestroy_gate().await
}

#[tokio::test]
async fn b05_aws01_aes256gcm_aad_rotation_and_fail_closed() -> anyhow::Result<()> {
    aws01_tests::aws01_aes256gcm_aad_rotation_and_fail_closed().await
}

#[tokio::test]
async fn c05_aws02_multiregion_paginated_sync_and_30m_reconcile() -> anyhow::Result<()> {
    aws02_tests::aws02_multiregion_paginated_sync_and_30m_reconcile().await
}

#[tokio::test]
async fn c05_aws02_unassigned_list_and_db_authoritative_tags() -> anyhow::Result<()> {
    aws02_tests::aws02_unassigned_list_and_db_authoritative_tags().await
}

#[tokio::test]
async fn c05_aws02_suspected_missing_and_region_fault_safety() -> anyhow::Result<()> {
    aws02_tests::aws02_suspected_missing_and_region_fault_safety().await
}

#[tokio::test]
async fn c05_aws02_service_quotas_dual_preflight_and_req_id() -> anyhow::Result<()> {
    aws02_tests::aws02_service_quotas_dual_preflight_and_req_id().await
}

#[tokio::test]
async fn e01_aws02_provider_limit_blocked_no_estimate_sub() -> anyhow::Result<()> {
    aws02_tests::e01_aws02_provider_limit_blocked_no_estimate_sub().await
}

#[tokio::test]
async fn cost_user_isolation_attribution() -> anyhow::Result<()> {
    cost_user_isolation_attribution_mod::cost_user_isolation_attribution().await
}

#[tokio::test]
async fn api_scheduled_policy_reauth() -> anyhow::Result<()> {
    api_scheduled_policy_reauth_mod::api_scheduled_policy_reauth().await
}
