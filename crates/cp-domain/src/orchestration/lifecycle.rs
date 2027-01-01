//! Task D32: End-to-End Lifecycle Orchestration (`CF-02..05`, `TRF-01..03`, `SCH-01`, `JOB-01..03`, `OPS-01`).
//!
//! Coordinates deterministic single-tick lifecycle passes (`run_lifecycle_tick`) for both
//! the live background scheduler loop in `AppRuntime` and explicit deterministic tests (`SimClock` + PG17):
//! 1. `D30` `expire_due_maintenance_locks`
//! 2. `D07` 300s metering poll (`collect_due_instances`) + `D09` runtime progress tracking
//! 3. `D08` pool ledger reconciliation (`TrafficLedgerService::apply_pool_event`)
//! 4. `D28` traffic policy evaluation (`evaluate_policy` + `evaluate_controlled_start_window`)
//! 5. `D29` due IP rotation & crash/timeout reconciliation
//! 6. `D09` due schedule claims (`claim_and_dispatch_due_schedules`)
//! 7. `D06` due snapshot policy claims (`SnapshotService::run_due_policies`)
//! 8. `D30` pending pre-notice dispatch, due destruction countdown advancement, & unknown-outcome reconciliation
//! 9. `D22` periodic cost/budget sync via [`LifecycleCostSyncHook`]

use crate::compute::rotate::{IpRotationRequest, IpRotationService, RotationTriggerKind};
use crate::compute::snapshots::SnapshotService;
use crate::metering::collect::TrafficCollector;
use crate::metering::core::quota::QuotaSource;
use crate::metering::core::window::billing_period_bounds;
use crate::metering::ledger::{
    ApplyPoolEventCommand, PoolLedgerCompleteness, TrafficLedgerService,
};
use crate::policies::destruction::{
    system_scheduler_principal, DestructionCountdownService, TrafficTriggerInput,
};
use crate::policies::traffic::{
    PolicyEvaluationContext, TrafficEvaluatedAction, TrafficPolicyService,
};
use crate::schedule::rules::{claim_and_dispatch_due_schedules, record_instance_runtime_interval};
use async_trait::async_trait;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use cp_core::{
    BucketStatus, CoreError, CoreResult, ErrorCode, InstanceId, InstancePowerState, RequestId,
    TrafficMetricBucket, TrafficRuleActionMode, TrafficRuleId, TrafficScopeType,
};
use cp_db::repos::d08::SharedPoolEventType;
use cp_db::repos::d09::D09Repo;
use cp_db::repos::d32::D32Repo;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

/// Summary returned by an external D22 cost/budget sync hook.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CostSyncTickSummary {
    pub accounts_synced: usize,
    pub alerts_triggered: usize,
    pub notes: Vec<String>,
}

/// Optional hook for triggering D22 Cost Explorer / Billing / Budgets sync during lifecycle ticks.
#[async_trait]
pub trait LifecycleCostSyncHook: Send + Sync {
    async fn sync_costs_and_budgets(&self, now: DateTime<Utc>) -> CoreResult<CostSyncTickSummary>;
}

/// Per-tick batch limits and feature toggles for [`LifecycleOrchestrator::run_lifecycle_tick`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LifecycleTickOptions {
    pub batch_limit: i64,
    pub run_metering: bool,
    pub run_ledger: bool,
    pub run_policies: bool,
    pub run_ip_rotation: bool,
    pub run_schedules: bool,
    pub run_snapshots: bool,
    pub run_countdowns: bool,
    pub run_cost_sync: bool,
}

impl Default for LifecycleTickOptions {
    fn default() -> Self {
        Self {
            batch_limit: 50,
            run_metering: true,
            run_ledger: true,
            run_policies: true,
            run_ip_rotation: true,
            run_schedules: true,
            run_snapshots: true,
            run_countdowns: true,
            run_cost_sync: false,
        }
    }
}

/// Structured report emitted by [`LifecycleOrchestrator::run_lifecycle_tick`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LifecycleTickReport {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub expired_maintenance_locks: usize,
    pub metering_collected: usize,
    pub ledger_pools_reconciled: usize,
    pub controlled_starts_evaluated: usize,
    pub policy_evaluations: usize,
    pub countdowns_staged: usize,
    pub ip_rotations_triggered: usize,
    pub ip_rotations_reconciled: usize,
    pub schedules_dispatched: usize,
    pub snapshot_policies_run: usize,
    pub pre_notices_dispatched: usize,
    pub countdowns_processed: usize,
    pub countdowns_reconciled: usize,
    pub cost_accounts_synced: usize,
    pub cost_alerts_triggered: usize,
    pub errors: Vec<String>,
}

type WatermarkKey = (Uuid, InstanceId, NaiveDate);
type WatermarkValue = (Option<DateTime<Utc>>, i16);

/// End-to-end CloudPilot lifecycle orchestrator (`D32`).
#[derive(Clone)]
pub struct LifecycleOrchestrator {
    d32_repo: D32Repo,
    clock: Arc<dyn cp_core::Clock>,
    metering_collector: Option<Arc<TrafficCollector>>,
    ledger_service: Option<Arc<TrafficLedgerService>>,
    traffic_policy: Option<Arc<TrafficPolicyService>>,
    ip_rotation: Option<Arc<IpRotationService>>,
    d09_repo: Option<D09Repo>,
    snapshot_service: Option<Arc<SnapshotService>>,
    destruction_service: Option<Arc<DestructionCountdownService>>,
    cost_sync_hook: Option<Arc<dyn LifecycleCostSyncHook>>,
    last_report: Arc<RwLock<Option<LifecycleTickReport>>>,
    eval_watermarks: Arc<Mutex<HashMap<WatermarkKey, WatermarkValue>>>,
}

impl std::fmt::Debug for LifecycleOrchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleOrchestrator")
            .field("has_metering", &self.metering_collector.is_some())
            .field("has_ledger", &self.ledger_service.is_some())
            .field("has_traffic_policy", &self.traffic_policy.is_some())
            .field("has_ip_rotation", &self.ip_rotation.is_some())
            .field("has_d09", &self.d09_repo.is_some())
            .field("has_snapshots", &self.snapshot_service.is_some())
            .field("has_destruction", &self.destruction_service.is_some())
            .field("has_cost_sync", &self.cost_sync_hook.is_some())
            .finish()
    }
}

impl LifecycleOrchestrator {
    #[must_use]
    pub fn new(d32_repo: D32Repo, clock: Arc<dyn cp_core::Clock>) -> Self {
        Self {
            d32_repo,
            clock,
            metering_collector: None,
            ledger_service: None,
            traffic_policy: None,
            ip_rotation: None,
            d09_repo: None,
            snapshot_service: None,
            destruction_service: None,
            cost_sync_hook: None,
            last_report: Arc::new(RwLock::new(None)),
            eval_watermarks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn with_metering_collector(mut self, collector: Arc<TrafficCollector>) -> Self {
        self.metering_collector = Some(collector);
        self
    }

    #[must_use]
    pub fn with_ledger_service(mut self, ledger: Arc<TrafficLedgerService>) -> Self {
        self.ledger_service = Some(ledger);
        self
    }

    #[must_use]
    pub fn with_traffic_policy(mut self, policy: Arc<TrafficPolicyService>) -> Self {
        self.traffic_policy = Some(policy);
        self
    }

    #[must_use]
    pub fn with_ip_rotation(mut self, rotation: Arc<IpRotationService>) -> Self {
        self.ip_rotation = Some(rotation);
        self
    }

    #[must_use]
    pub fn with_d09_repo(mut self, repo: D09Repo) -> Self {
        self.d09_repo = Some(repo);
        self
    }

    #[must_use]
    pub fn with_snapshot_service(mut self, snapshots: Arc<SnapshotService>) -> Self {
        self.snapshot_service = Some(snapshots);
        self
    }

    #[must_use]
    pub fn with_destruction_service(
        mut self,
        destruction: Arc<DestructionCountdownService>,
    ) -> Self {
        self.destruction_service = Some(destruction);
        self
    }

    #[must_use]
    pub fn with_cost_sync_hook(mut self, hook: Arc<dyn LifecycleCostSyncHook>) -> Self {
        self.cost_sync_hook = Some(hook);
        self
    }

    #[must_use]
    pub fn d32_repo(&self) -> &D32Repo {
        &self.d32_repo
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn cp_core::Clock> {
        &self.clock
    }

    pub async fn last_report(&self) -> Option<LifecycleTickReport> {
        self.last_report.read().await.clone()
    }

    /// Executes a single deterministic lifecycle pass at `self.clock.now_utc()`.
    pub async fn run_lifecycle_tick(
        &self,
        opts: LifecycleTickOptions,
    ) -> CoreResult<LifecycleTickReport> {
        let now = self.clock.now_utc();
        let period = billing_period_bounds(now);
        let limit = opts.batch_limit.max(1);
        let mut report = LifecycleTickReport {
            started_at: now,
            finished_at: now,
            ..Default::default()
        };

        // 1. Expire due D30 maintenance locks first so subsequent stages see accurate lock state.
        if let Some(ref d30) = self.destruction_service {
            match d30.expire_due_maintenance_locks().await {
                Ok(expired) => report.expired_maintenance_locks = expired.len(),
                Err(e) => report
                    .errors
                    .push(format!("expire_due_maintenance_locks: {e}")),
            }
        }

        // 2. D07 300s metering poll -> also advance D09 after_runtime progress when applicable.
        if opts.run_metering {
            if let Some(ref collector) = self.metering_collector {
                match collector.collect_due_instances(limit).await {
                    Ok(outcomes) => {
                        report.metering_collected = outcomes.len();
                        if let Some(ref d09) = self.d09_repo {
                            for outcome in &outcomes {
                                let interval_end =
                                    outcome.latest_complete_bucket_end.unwrap_or(now);
                                let interval_start = interval_end - Duration::seconds(300);
                                if let Err(e) = record_instance_runtime_interval(
                                    d09,
                                    outcome.instance_id,
                                    interval_start,
                                    interval_end,
                                    InstancePowerState::Running,
                                    outcome.upserted_buckets == 0,
                                    now,
                                )
                                .await
                                {
                                    report.errors.push(format!(
                                        "record_instance_runtime_interval({}): {e}",
                                        outcome.instance_id.0
                                    ));
                                }
                            }
                        }
                    }
                    Err(e) => report.errors.push(format!("collect_due_instances: {e}")),
                }
            }
        }

        // 3. D08 pool ledger reconciliation (idempotent delta from valid 300s buckets).
        if opts.run_ledger {
            if let Some(ref ledger) = self.ledger_service {
                match self
                    .d32_repo
                    .aggregate_valid_buckets_by_pool_for_month(period.month)
                    .await
                {
                    Ok(pools) => {
                        for pool in pools {
                            let existing = match ledger
                                .repo()
                                .get_shared_pool_by_key_system(
                                    pool.cloud_account_id,
                                    &pool.region,
                                    &pool.equivalence_group_key,
                                    period.month,
                                )
                                .await
                            {
                                Ok(p) => p,
                                Err(e) => {
                                    report.errors.push(format!(
                                        "get_shared_pool_by_key_system({}/{}): {e}",
                                        pool.region, pool.equivalence_group_key
                                    ));
                                    continue;
                                }
                            };

                            let (prev_in, prev_out, prev_active, prev_deleted, prev_incomplete) =
                                match existing {
                                    Some(ref p) => (
                                        p.ledger.consumed_in_bytes.max(0),
                                        p.ledger.consumed_out_bytes.max(0),
                                        p.ledger.active_instance_count,
                                        p.ledger.deleted_instance_count,
                                        p.completeness == "incomplete",
                                    ),
                                    None => (0, 0, 0, 0, false),
                                };

                            let delta_in =
                                u64::try_from((pool.total_valid_in_bytes - prev_in).max(0))
                                    .unwrap_or(0);
                            let delta_out =
                                u64::try_from((pool.total_valid_out_bytes - prev_out).max(0))
                                    .unwrap_or(0);
                            let delta_active = pool.active_instance_count - prev_active;
                            let delta_deleted = pool.deleted_instance_count - prev_deleted;

                            let needs_sync = existing.is_none()
                                || delta_in > 0
                                || delta_out > 0
                                || delta_active != 0
                                || delta_deleted != 0
                                || (pool.has_incomplete_buckets && !prev_incomplete);

                            if !needs_sync {
                                continue;
                            }

                            let quota_source = pool
                                .per_slot_monthly_bytes
                                .filter(|v| *v > 0)
                                .map(|bytes| {
                                    let gb = ((bytes as u64) / 1_000_000_000).max(1) as i32;
                                    QuotaSource::AwsGetInstances {
                                        gb_per_month_allocated: gb,
                                        fetched_at: now,
                                    }
                                })
                                .or_else(|| {
                                    Some(QuotaSource::StaticFallback {
                                        bundle_id: pool.sample_bundle_id.clone(),
                                        table_version: "2026-01".to_string(),
                                        valid_until: now + Duration::days(30),
                                    })
                                });

                            let cmd = ApplyPoolEventCommand {
                                cloud_account_id: pool.cloud_account_id,
                                region: pool.region.clone(),
                                bundle_id_or_group: pool.equivalence_group_key.clone(),
                                event_type: SharedPoolEventType::BucketReconcile,
                                instance_id: None,
                                resource_generation: None,
                                delta_active_instances: delta_active,
                                delta_deleted_instances: delta_deleted,
                                delta_in_bytes: delta_in,
                                delta_out_bytes: delta_out,
                                delta_unverified_bytes: 0,
                                quota_source,
                                has_incomplete_history: pool.has_incomplete_buckets,
                                note: Some("lifecycle_tick_300s_reconcile".to_string()),
                            };
                            match ledger.apply_pool_event(None, &cmd).await {
                                Ok(_) => report.ledger_pools_reconciled += 1,
                                Err(e) => report.errors.push(format!(
                                    "apply_pool_event({}/{}): {e}",
                                    pool.region, pool.equivalence_group_key
                                )),
                            }
                        }
                    }
                    Err(e) => report
                        .errors
                        .push(format!("aggregate_valid_buckets_by_pool_for_month: {e}")),
                }
            }
        }

        // 4. D28 controlled-start monitoring & traffic policy evaluation -> D30 staging.
        if opts.run_policies {
            if let Some(ref policy_svc) = self.traffic_policy {
                if let Ok(breaker_ids) = self
                    .d32_repo
                    .list_controlled_start_monitoring_breaker_ids(limit)
                    .await
                {
                    for bid in breaker_ids {
                        let Ok(Some(breaker)) =
                            policy_svc.repo().get_breaker_lock_system(bid).await
                        else {
                            continue;
                        };
                        let used = match (breaker.instance_id, breaker.resource_generation) {
                            (Some(inst_id), Some(gen_id)) => policy_svc
                                .repo()
                                .get_monthly_valid_traffic_summary(inst_id, gen_id, period.month)
                                .await
                                .ok()
                                .flatten()
                                .map(|s| {
                                    u64::try_from(s.cumulative_valid_bytes.max(0)).unwrap_or(0)
                                })
                                .unwrap_or(0),
                            _ => 0,
                        };
                        let thr = u64::try_from(breaker.evidence_threshold_bytes())
                            .ok()
                            .filter(|v| *v > 0);
                        match policy_svc
                            .evaluate_controlled_start_window(bid, used, thr)
                            .await
                        {
                            Ok(_) => report.controlled_starts_evaluated += 1,
                            Err(e) => report
                                .errors
                                .push(format!("evaluate_controlled_start_window({}): {e}", bid.0)),
                        }
                    }
                }

                match self.d32_repo.list_enabled_traffic_rule_ids(limit).await {
                    Ok(rule_ids) => {
                        for rule_id in rule_ids {
                            let Some(rule) = (match policy_svc
                                .repo()
                                .get_rule_system(TrafficRuleId(rule_id))
                                .await
                            {
                                Ok(r) => r,
                                Err(e) => {
                                    report
                                        .errors
                                        .push(format!("get_rule_system({rule_id}): {e}"));
                                    continue;
                                }
                            }) else {
                                continue;
                            };

                            let scope_str = match rule.entity.scope_type {
                                TrafficScopeType::Instance => "instance",
                                TrafficScopeType::User => "user",
                                TrafficScopeType::SharedPool => "shared_pool",
                            };
                            let targets = match self
                                .d32_repo
                                .list_rule_target_instances(
                                    rule.entity.id.0,
                                    scope_str,
                                    rule.entity.tenant_user_id,
                                    rule.entity.cloud_account_id,
                                    rule.entity.instance_id,
                                    rule.entity.region.as_deref(),
                                    rule.entity.equivalence_group_key.as_deref(),
                                    period.month,
                                )
                                .await
                            {
                                Ok(t) => t,
                                Err(e) => {
                                    report.errors.push(format!(
                                        "list_rule_target_instances({rule_id}): {e}"
                                    ));
                                    continue;
                                }
                            };

                            for target in targets {
                                if rule
                                    .entity
                                    .excluded_instance_ids
                                    .contains(&target.instance_id)
                                {
                                    continue;
                                }

                                let summary_opt = match policy_svc
                                    .repo()
                                    .get_monthly_valid_traffic_summary(
                                        target.instance_id,
                                        target.resource_generation,
                                        period.month,
                                    )
                                    .await
                                {
                                    Ok(s) => s,
                                    Err(e) => {
                                        report.errors.push(format!(
                                            "get_monthly_valid_traffic_summary({}): {e}",
                                            target.instance_id.0
                                        ));
                                        continue;
                                    }
                                };

                                let (latest_bucket, inst_used_bytes) = match summary_opt {
                                    Some(ref s) => {
                                        let bucket = TrafficMetricBucket {
                                            instance_id: target.instance_id,
                                            tenant_user_id: target.tenant_user_id,
                                            cloud_account_id: target.cloud_account_id,
                                            resource_generation: target.resource_generation,
                                            billing_period_month: period.month,
                                            bucket_start: s.latest_bucket_start,
                                            bucket_end: s.latest_bucket_end,
                                            bytes_in: Some(0),
                                            bytes_out: Some(s.latest_bucket_bytes.max(0)),
                                            data_quality: BucketStatus::Valid,
                                            source: "lightsail_5m".to_string(),
                                            revision: 1,
                                        };
                                        (
                                            Some(bucket),
                                            u64::try_from(s.cumulative_valid_bytes.max(0))
                                                .unwrap_or(0),
                                        )
                                    }
                                    None => (None, 0),
                                };

                                // For shared_pool rules, use pool ledger consumed total + quota when available.
                                let (used_bytes, quota_bytes, completeness) =
                                    if rule.entity.scope_type == TrafficScopeType::SharedPool {
                                        let eq_key = target
                                            .equivalence_group_key
                                            .as_deref()
                                            .unwrap_or(&target.bundle_id);
                                        let pool_opt = if let Some(ref ledger) = self.ledger_service
                                        {
                                            ledger
                                                .repo()
                                                .get_shared_pool_by_key_system(
                                                    target.cloud_account_id,
                                                    &target.region,
                                                    eq_key,
                                                    period.month,
                                                )
                                                .await
                                                .ok()
                                                .flatten()
                                        } else {
                                            None
                                        };
                                        if let Some(pool) = pool_opt {
                                            let comp = match pool.completeness.as_str() {
                                                "complete" => PoolLedgerCompleteness::Complete,
                                                "incomplete" => PoolLedgerCompleteness::Incomplete,
                                                _ => PoolLedgerCompleteness::Estimated,
                                            };
                                            let used = u64::try_from(
                                                (pool.ledger.consumed_in_bytes.max(0)
                                                    + pool.ledger.consumed_out_bytes.max(0))
                                                .max(0),
                                            )
                                            .unwrap_or(inst_used_bytes);
                                            let quota = pool
                                                .ledger
                                                .pool_limit_bytes
                                                .and_then(|v| u64::try_from(v).ok())
                                                .or(target.per_instance_quota_bytes);
                                            (used, quota, comp)
                                        } else {
                                            (
                                                inst_used_bytes,
                                                target.per_instance_quota_bytes,
                                                if target.pool_has_incomplete_history {
                                                    PoolLedgerCompleteness::Incomplete
                                                } else {
                                                    PoolLedgerCompleteness::Complete
                                                },
                                            )
                                        }
                                    } else {
                                        let comp = if target.pool_has_incomplete_history {
                                            PoolLedgerCompleteness::Incomplete
                                        } else {
                                            PoolLedgerCompleteness::Complete
                                        };
                                        (inst_used_bytes, target.per_instance_quota_bytes, comp)
                                    };

                                let wm_key = (rule.entity.id.0, target.instance_id, period.month);
                                let (prev_end, prev_streak) = {
                                    let guard = self.eval_watermarks.lock().await;
                                    guard.get(&wm_key).copied().unwrap_or((None, 0))
                                };

                                let req_id = format!("req_d32_{}", Uuid::new_v4().simple());
                                let eval_ctx = PolicyEvaluationContext {
                                    scope_type: rule.entity.scope_type,
                                    scope_id: match rule.entity.scope_type {
                                        TrafficScopeType::Instance => {
                                            target.instance_id.0.to_string()
                                        }
                                        TrafficScopeType::User => target
                                            .tenant_user_id
                                            .map(|u| u.0.to_string())
                                            .unwrap_or_else(|| target.instance_id.0.to_string()),
                                        TrafficScopeType::SharedPool => format!(
                                            "{}:{}:{}",
                                            target.cloud_account_id.0,
                                            target.region,
                                            target
                                                .equivalence_group_key
                                                .as_deref()
                                                .unwrap_or(&target.bundle_id)
                                        ),
                                    },
                                    instance_id: Some(target.instance_id),
                                    tenant_user_id: target.tenant_user_id,
                                    cloud_account_id: target.cloud_account_id,
                                    resource_generation: Some(target.resource_generation),
                                    used_bytes,
                                    quota_bytes,
                                    ledger_completeness: completeness,
                                    unverified_bytes: target.pool_unverified_bytes,
                                    latest_bucket,
                                    previous_confirmed_bucket_end: prev_end,
                                    previous_consecutive_confirmations: prev_streak,
                                    instance_created_at: target.created_at,
                                    has_collection_gaps: target.has_collection_gaps,
                                    auto_destroy_authorized: target.auto_destroy_authorized,
                                    pool_grant_authorized: target.pool_grant_authorized,
                                    destroy_protected: target.destroy_protected,
                                    manual_lock: target.manual_lock,
                                    enable_rotate_ip_on_warn_or_stop: false,
                                    cooldown_seconds: 300,
                                    request_id: Some(req_id.clone()),
                                };

                                match policy_svc.evaluate_policy(&rule, &eval_ctx).await {
                                    Ok(eval_out) => {
                                        report.policy_evaluations += 1;
                                        {
                                            let mut guard = self.eval_watermarks.lock().await;
                                            guard.insert(
                                                wm_key,
                                                (
                                                    eval_out.last_confirmed_bucket_end,
                                                    eval_out.consecutive_confirmations,
                                                ),
                                            );
                                        }

                                        for action in &eval_out.triggered_actions {
                                            match action {
                                                TrafficEvaluatedAction::RotateIp { .. } => {
                                                    if let Some(ref rot) = self.ip_rotation {
                                                        let sys_p = system_scheduler_principal();
                                                        match rot
                                                            .rotate_instance(
                                                                &sys_p,
                                                                IpRotationRequest {
                                                                    instance_id: target.instance_id,
                                                                    expected_generation: Some(
                                                                        target.resource_generation,
                                                                    ),
                                                                    trigger: RotationTriggerKind::TrafficPolicy,
                                                                    reason: format!(
                                                                        "traffic_rule:{}",
                                                                        rule.entity.id.0
                                                                    ),
                                                                    job_id: None,
                                                                    policy_id: None,
                                                                    override_cooldown_seconds: None,
                                                                },
                                                                RequestId(req_id.clone()),
                                                            )
                                                            .await
                                                        {
                                                            Ok(_) => {
                                                                report.ip_rotations_triggered += 1
                                                            }
                                                            Err(e) => report.errors.push(format!(
                                                                "rotate_ip({}): {e}",
                                                                target.instance_id.0
                                                            )),
                                                        }
                                                    }
                                                }
                                                TrafficEvaluatedAction::DestroyCountdown {
                                                    action_mode,
                                                    snapshot_before_destroy,
                                                    post_stop_delay_sec,
                                                    countdown_minutes,
                                                    consecutive_confirmations,
                                                    ..
                                                } => {
                                                    if let Some(ref d30) = self.destruction_service
                                                    {
                                                        let is_post_stop = *action_mode
                                                            == TrafficRuleActionMode::StopThenDelayDestroy;
                                                        let dedupe = format!(
                                                            "d32:rule:{}:inst:{}:gen:{}:month:{}",
                                                            rule.entity.id.0,
                                                            target.instance_id.0,
                                                            target.resource_generation,
                                                            period.month
                                                        );
                                                        let input = TrafficTriggerInput {
                                                            instance_id: target.instance_id,
                                                            policy_id: rule.entity.id.0,
                                                            policy_version: rule
                                                                .entity
                                                                .policy_version,
                                                            scope_type: rule.entity.scope_type,
                                                            used_bytes,
                                                            threshold_bytes: rule
                                                                .entity
                                                                .control_limit_bytes
                                                                .map(|v| v.max(0) as u64)
                                                                .or(quota_bytes),
                                                            consecutive_confirmations:
                                                                *consecutive_confirmations,
                                                            required_confirmations: rule
                                                                .entity
                                                                .consecutive_required,
                                                            countdown_minutes: i64::from(
                                                                *countdown_minutes,
                                                            ),
                                                            snapshot_before_destroy:
                                                                *snapshot_before_destroy,
                                                            is_post_stop_delay: is_post_stop,
                                                            instance_stopped_at: None,
                                                            post_stop_delay_sec:
                                                                *post_stop_delay_sec,
                                                            sealed_billing_cycle: Some(
                                                                period.month,
                                                            ),
                                                            has_monitoring_gap_since_stop: target
                                                                .has_collection_gaps,
                                                            restarted_since_stop: false,
                                                            event_dedupe_key: dedupe,
                                                            request_id: Some(req_id.clone()),
                                                        };
                                                        match d30
                                                            .stage_from_traffic_evaluation(
                                                                &eval_out, input,
                                                            )
                                                            .await
                                                        {
                                                            Ok(Some(_)) => {
                                                                report.countdowns_staged += 1
                                                            }
                                                            Ok(None) => {}
                                                            Err(e) => report.errors.push(format!(
                                                                "stage_from_traffic_evaluation({}): {e}",
                                                                target.instance_id.0
                                                            )),
                                                        }
                                                    }
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                    Err(e) => report.errors.push(format!(
                                        "evaluate_policy({}, {}): {e}",
                                        rule.entity.id.0, target.instance_id.0
                                    )),
                                }
                            }
                        }
                    }
                    Err(e) => report
                        .errors
                        .push(format!("list_enabled_traffic_rule_ids: {e}")),
                }
            }
        }

        // 5. D29 scheduled IP rotations & stale/unknown crash reconciliation.
        if opts.run_ip_rotation {
            if let Some(ref rot) = self.ip_rotation {
                let req_id = RequestId::new();
                match rot
                    .run_due_scheduled_rotations(u32::try_from(limit).unwrap_or(50), req_id.clone())
                    .await
                {
                    Ok(outcomes) => report.ip_rotations_triggered += outcomes.len(),
                    Err(e) => report
                        .errors
                        .push(format!("run_due_scheduled_rotations: {e}")),
                }

                let stale_before = now - Duration::minutes(5);
                match self
                    .d32_repo
                    .list_reconcilable_ip_rotation_runs(stale_before, limit)
                    .await
                {
                    Ok(job_ids) => {
                        let sys_p = system_scheduler_principal();
                        for job_id in job_ids {
                            match rot
                                .reconcile_in_flight_rotation(&sys_p, job_id, req_id.clone())
                                .await
                            {
                                Ok(_) => report.ip_rotations_reconciled += 1,
                                Err(e) => report.errors.push(format!(
                                    "reconcile_in_flight_rotation({}): {e}",
                                    job_id.0
                                )),
                            }
                        }
                    }
                    Err(e) => report
                        .errors
                        .push(format!("list_reconcilable_ip_rotation_runs: {e}")),
                }
            }
        }

        // 6. D09 due schedule claims (`SKIP LOCKED`).
        if opts.run_schedules {
            if let Some(ref d09) = self.d09_repo {
                match claim_and_dispatch_due_schedules(d09, now, u32::try_from(limit).unwrap_or(50))
                    .await
                {
                    Ok(res) => report.schedules_dispatched = res.len(),
                    Err(e) => report
                        .errors
                        .push(format!("claim_and_dispatch_due_schedules: {e}")),
                }
            }
        }

        // 7. D06 due snapshot policy claims & retention pruning.
        if opts.run_snapshots {
            if let Some(ref snap) = self.snapshot_service {
                match snap
                    .run_due_policies(u32::try_from(limit).unwrap_or(50))
                    .await
                {
                    Ok(res) => report.snapshot_policies_run = res.len(),
                    Err(e) => report.errors.push(format!("run_due_policies: {e}")),
                }
            }
        }

        // 8. D30 pre-notice dispatch, due countdown execution, and unknown-outcome reconciliation.
        if opts.run_countdowns {
            if let Some(ref d30) = self.destruction_service {
                if let Ok(pending_ids) = self
                    .d32_repo
                    .list_pending_pre_notice_countdown_ids(limit)
                    .await
                {
                    for dc_id in pending_ids {
                        let req_id = format!("req_d32_notice_{}", Uuid::new_v4().simple());
                        match d30
                            .dispatch_pre_notice(dc_id, None, None, Some(req_id))
                            .await
                        {
                            Ok(_) => report.pre_notices_dispatched += 1,
                            Err(e) => report
                                .errors
                                .push(format!("dispatch_pre_notice({}): {e}", dc_id.0)),
                        }
                    }
                }

                match d30.process_due_countdowns(limit).await {
                    Ok(outcomes) => report.countdowns_processed = outcomes.len(),
                    Err(e) => report.errors.push(format!("process_due_countdowns: {e}")),
                }

                if let Ok(unknown_ids) = self.d32_repo.list_unknown_countdown_ids(limit).await {
                    let sys_p = system_scheduler_principal();
                    for dc_id in unknown_ids {
                        let req_id = format!("req_d32_reconcile_{}", Uuid::new_v4().simple());
                        match d30
                            .reconcile_unknown_countdown(&sys_p, dc_id, Some(req_id))
                            .await
                        {
                            Ok(_) => report.countdowns_reconciled += 1,
                            Err(e) => report
                                .errors
                                .push(format!("reconcile_unknown_countdown({}): {e}", dc_id.0)),
                        }
                    }
                }
            }
        }

        // 9. D22 periodic cost/budget sync.
        if opts.run_cost_sync {
            if let Some(ref cost_hook) = self.cost_sync_hook {
                match cost_hook.sync_costs_and_budgets(now).await {
                    Ok(summary) => {
                        report.cost_accounts_synced = summary.accounts_synced;
                        report.cost_alerts_triggered = summary.alerts_triggered;
                        report.errors.extend(summary.notes);
                    }
                    Err(e) => report.errors.push(format!("cost_sync_hook: {e}")),
                }
            }
        }

        report.finished_at = self.clock.now_utc();
        *self.last_report.write().await = Some(report.clone());
        Ok(report)
    }
}

pub fn _check_orchestration_contract(_t: cp_core::OwnershipTransitionType) {}
pub fn _check_core_err_contract(_e: CoreError) -> ErrorCode {
    _e.code
}
