//! Stage E acceptance task E03 (`VM-03`, `NET-01`, `NET-02`, `NET-03`) integration test suite.

mod harness;
mod net01;
mod net02;
mod net03_autodestroy;
mod net03_policies;
mod vm03;

#[tokio::test]
async fn d03_vm03_remove_monitoring_admin_only_and_preserve() -> anyhow::Result<()> {
    vm03::run_vm03_remove_monitoring_admin_only_and_preserve().await
}

#[tokio::test]
async fn d03_vm03_delete_protection_toggle_both_sides() -> anyhow::Result<()> {
    vm03::run_vm03_delete_protection_toggle_both_sides().await
}

#[tokio::test]
async fn d03_vm03_destroy_snapshot_abort_and_cleanup_retry() -> anyhow::Result<()> {
    vm03::run_vm03_destroy_snapshot_abort_and_cleanup_retry().await
}

#[tokio::test]
async fn d03_vm03_arn_check_same_name_replace_and_unknown_delete() -> anyhow::Result<()> {
    vm03::run_vm03_arn_check_same_name_replace_and_unknown_delete().await
}

#[tokio::test]
async fn d07_net01_5min_collect_coalesce_and_no_dup_poll() -> anyhow::Result<()> {
    net01::run_net01_5min_collect_coalesce_and_no_dup_poll().await
}

#[tokio::test]
async fn d07_net01_300s_paired_buckets_zero_valid_and_disclosure() -> anyhow::Result<()> {
    net01::run_net01_300s_paired_buckets_zero_valid_and_disclosure().await
}

#[tokio::test]
async fn d07_net01_15m_stale_revision_and_nonoverlap_rollup() -> anyhow::Result<()> {
    net01::run_net01_15m_stale_revision_and_nonoverlap_rollup().await
}

#[tokio::test]
async fn d07_net01_pending_bucket_and_unknown_plan_degrade() -> anyhow::Result<()> {
    net01::run_net01_pending_bucket_and_unknown_plan_degrade().await
}

#[tokio::test]
async fn d08_net02_three_tier_4_6_tb_and_rebuild_nonreset() -> anyhow::Result<()> {
    net02::run_net02_three_tier_4_6_tb_and_rebuild_nonreset().await
}

#[tokio::test]
async fn d08_net02_aws_ex456_non_offset_and_incomplete_guard() -> anyhow::Result<()> {
    net02::run_net02_aws_ex456_non_offset_and_incomplete_guard().await
}

#[tokio::test]
async fn d28_net03_templates_units_and_bounds_validation() -> anyhow::Result<()> {
    net03_policies::run_net03_templates_units_and_bounds_validation().await
}

#[tokio::test]
async fn d28_net03_wide_int_bp_1byte_boundary_and_dedup() -> anyhow::Result<()> {
    net03_policies::run_net03_wide_int_bp_1byte_boundary_and_dedup().await
}

#[tokio::test]
async fn d28_net03_scope_max_impact_and_pool_admin_only() -> anyhow::Result<()> {
    net03_policies::run_net03_scope_max_impact_and_pool_admin_only().await
}

#[tokio::test]
async fn d28_net03_circuit_breaker_lock_and_15m_permit() -> anyhow::Result<()> {
    net03_policies::run_net03_circuit_breaker_lock_and_15m_permit().await
}

#[tokio::test]
async fn d30_net03_autodestroy_toggle_3samples_receipt_countdown() -> anyhow::Result<()> {
    net03_autodestroy::run_net03_autodestroy_toggle_3samples_receipt_countdown().await
}

#[tokio::test]
async fn d30_net03_cancel_suppress_9check_and_commit_mutex() -> anyhow::Result<()> {
    net03_autodestroy::run_net03_cancel_suppress_9check_and_commit_mutex().await
}
