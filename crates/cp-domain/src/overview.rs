//! Task D34: Pre-aggregated `/api/v1/overview` domain orchestration service (`UI-01`, `COST-01`, `TRF-01..03`).
//!
//! Coordinates [`D34Repo`] under PG17 Forced RLS with D08/D22/D28/D30 freshness and
//! availability badges, without ever zero-filling missing/denied cost or missing/stale traffic windows.

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{
    AuthPrincipal, Clock, CoreError, CoreResult, CostDataStatus, ErrorCode, Money, OverviewSummary,
};
use cp_db::repos::d22::{CostSummaryView, CreditsView};
use cp_db::repos::d34::{
    D34Repo, OverviewBreakerLockItem, OverviewBudgetStatusRow, OverviewCountdownItem,
    OverviewInstancesData, OverviewJobItem, OverviewScope, OverviewSharedPoolAggregate,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

pub const DEFAULT_CREDIT_EXPIRY_WARN_DAYS: i32 = 14;
pub const MAX_PENDING_ALERTS: usize = 50;

pub fn overview_module_ready() -> CoreResult<()> {
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficFreshnessStatus {
    Fresh,
    Stale,
    Partial,
    Missing,
    PendingVerification,
    NoData,
}

impl TrafficFreshnessStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Partial => "partial",
            Self::Missing => "missing",
            Self::PendingVerification => "pending_verification",
            Self::NoData => "no_data",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficFreshnessBadge {
    pub status: TrafficFreshnessStatus,
    pub label: String,
    pub stale: bool,
    pub has_gaps: bool,
    pub valid_buckets: i64,
    pub gap_buckets: i64,
    pub stale_buckets: i64,
    pub missing_buckets: i64,
    pub pending_buckets: i64,
    pub last_valid_bucket_end: Option<DateTime<Utc>>,
    pub last_collected_at: Option<DateTime<Utc>>,
    pub stale_after_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostAvailabilityBadge {
    pub status: CostDataStatus,
    pub label: String,
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewTrafficTrendPoint {
    pub label: String,
    pub date: NaiveDate,
    pub bytes: Option<i64>,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub completeness: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewLedgerLevelSummary {
    pub billing_period_month: NaiveDate,
    pub instance_level_used_bytes: i64,
    pub user_level_used_bytes: i64,
    pub user_quota_bytes: Option<i64>,
    pub shared_pools: Option<OverviewSharedPoolAggregate>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewTrafficSummary {
    pub total_used_bytes: i64,
    pub total_quota_bytes: Option<i64>,
    pub month_bytes_in: i64,
    pub month_bytes_out: i64,
    pub freshness: TrafficFreshnessBadge,
    pub ledger_levels: OverviewLedgerLevelSummary,
    pub trend: Vec<OverviewTrafficTrendPoint>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OverviewDashboard {
    pub scope: OverviewScope,
    pub instances: OverviewInstancesData,
    pub traffic: OverviewTrafficSummary,
    pub cost_summary: CostSummaryView,
    pub cost_badge: CostAvailabilityBadge,
    pub credits_summary: Option<CreditsView>,
    pub credits_badge: Option<CostAvailabilityBadge>,
    pub budgets: Vec<OverviewBudgetStatusRow>,
    pub active_breaker_locks: Vec<OverviewBreakerLockItem>,
    pub active_countdowns: Vec<OverviewCountdownItem>,
    pub pending_alerts: Vec<Value>,
    pub recent_jobs: Vec<OverviewJobItem>,
    pub active_jobs_count: i64,
    pub unknown_outcome_jobs_count: i64,
    pub generated_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct OverviewService {
    repo: D34Repo,
    clock: Arc<dyn Clock>,
    stale_after_seconds_override: Option<i64>,
    credit_expiry_warn_days: i32,
}

impl std::fmt::Debug for OverviewService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverviewService")
            .field(
                "stale_after_seconds_override",
                &self.stale_after_seconds_override,
            )
            .field("credit_expiry_warn_days", &self.credit_expiry_warn_days)
            .finish()
    }
}

impl OverviewService {
    #[must_use]
    pub fn new(repo: D34Repo, clock: Arc<dyn Clock>) -> Self {
        let repo = repo.with_clock_override(Arc::clone(&clock));
        Self {
            repo,
            clock,
            stale_after_seconds_override: None,
            credit_expiry_warn_days: DEFAULT_CREDIT_EXPIRY_WARN_DAYS,
        }
    }

    #[must_use]
    pub fn with_stale_after_seconds(mut self, secs: i64) -> Self {
        self.stale_after_seconds_override = Some(secs.max(60));
        self
    }

    #[must_use]
    pub fn with_credit_expiry_warn_days(mut self, days: i32) -> Self {
        self.credit_expiry_warn_days = days.max(0);
        self
    }

    pub async fn get_overview_summary(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<OverviewSummary> {
        self.repo
            .get_overview_at(principal, self.clock.now_utc())
            .await
    }

    pub async fn get_overview(
        &self,
        principal: &AuthPrincipal,
        requested_scope: OverviewScope,
    ) -> CoreResult<OverviewDashboard> {
        if requested_scope == OverviewScope::Global && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may request global overview scope",
            ));
        }

        let now = self.clock.now_utc();
        let data = self
            .repo
            .query_overview(principal, requested_scope, now)
            .await?;

        let stale_threshold = self
            .stale_after_seconds_override
            .unwrap_or(data.traffic.stale_after_seconds);

        let is_stale_by_clock = data
            .traffic
            .last_valid_bucket_end
            .is_some_and(|ts| (now - ts).num_seconds() > stale_threshold);
        let pending_verif_ledger = data
            .traffic
            .shared_pools
            .as_ref()
            .map_or(0, |p| p.pending_verification_ledger_count);
        let pool_incomplete = data
            .traffic
            .shared_pools
            .as_ref()
            .is_some_and(|p| p.has_incomplete_history);

        let has_gaps = data.traffic.gap_buckets > 0
            || data.traffic.missing_buckets > 0
            || pool_incomplete
            || data.traffic.trend.iter().any(|t| t.gap_samples > 0);

        let freshness_status = if data.traffic.valid_buckets > 0 {
            if is_stale_by_clock || data.traffic.stale_buckets > 0 {
                TrafficFreshnessStatus::Stale
            } else if data.traffic.pending_buckets > 0 || pending_verif_ledger > 0 {
                TrafficFreshnessStatus::PendingVerification
            } else if has_gaps {
                TrafficFreshnessStatus::Partial
            } else {
                TrafficFreshnessStatus::Fresh
            }
        } else if data.traffic.stale_buckets > 0 {
            TrafficFreshnessStatus::Stale
        } else if data.traffic.pending_buckets > 0 || pending_verif_ledger > 0 {
            TrafficFreshnessStatus::PendingVerification
        } else if data.traffic.missing_buckets > 0 || data.traffic.gap_buckets > 0 {
            TrafficFreshnessStatus::Missing
        } else if data.traffic.total_used_bytes > 0 {
            if is_stale_by_clock {
                TrafficFreshnessStatus::Stale
            } else if has_gaps {
                TrafficFreshnessStatus::Partial
            } else {
                TrafficFreshnessStatus::Fresh
            }
        } else {
            TrafficFreshnessStatus::NoData
        };

        let freshness_label = match freshness_status {
            TrafficFreshnessStatus::Fresh => "采样最新".to_string(),
            TrafficFreshnessStatus::Stale => "采样已过期 (Stale)".to_string(),
            TrafficFreshnessStatus::Partial => "存在缺失窗口 (不填零)".to_string(),
            TrafficFreshnessStatus::Missing => "采样缺失 (不填零)".to_string(),
            TrafficFreshnessStatus::PendingVerification => "存在跨所有权待核验流量".to_string(),
            TrafficFreshnessStatus::NoData => "暂无采样数据".to_string(),
        };

        let freshness = TrafficFreshnessBadge {
            status: freshness_status,
            label: freshness_label,
            stale: matches!(freshness_status, TrafficFreshnessStatus::Stale),
            has_gaps,
            valid_buckets: data.traffic.valid_buckets,
            gap_buckets: data.traffic.gap_buckets,
            stale_buckets: data.traffic.stale_buckets,
            missing_buckets: data.traffic.missing_buckets,
            pending_buckets: data.traffic.pending_buckets,
            last_valid_bucket_end: data.traffic.last_valid_bucket_end,
            last_collected_at: data.traffic.last_collected_at,
            stale_after_seconds: stale_threshold,
        };

        let trend = data
            .traffic
            .trend
            .iter()
            .map(|row| {
                let completeness = if row.valid_samples == 0 {
                    if row.stale_samples > 0 {
                        "stale"
                    } else {
                        "missing"
                    }
                } else if row.gap_samples > 0 {
                    "partial"
                } else {
                    "complete"
                };
                OverviewTrafficTrendPoint {
                    label: row.date.format("%m-%d").to_string(),
                    date: row.date,
                    bytes: row.total_bytes,
                    bytes_in: row.bytes_in,
                    bytes_out: row.bytes_out,
                    completeness: completeness.to_string(),
                }
            })
            .collect();

        let ledger_levels = OverviewLedgerLevelSummary {
            billing_period_month: data.traffic.billing_period_month,
            instance_level_used_bytes: data.traffic.total_used_bytes,
            user_level_used_bytes: data.traffic.total_used_bytes,
            user_quota_bytes: data.traffic.total_quota_bytes,
            shared_pools: if requested_scope == OverviewScope::Global
                && principal.role.is_super_admin()
            {
                data.traffic.shared_pools.clone()
            } else {
                None
            },
        };

        let traffic = OverviewTrafficSummary {
            total_used_bytes: data.traffic.total_used_bytes,
            total_quota_bytes: data.traffic.total_quota_bytes,
            month_bytes_in: data.traffic.month_bytes_in,
            month_bytes_out: data.traffic.month_bytes_out,
            freshness: freshness.clone(),
            ledger_levels,
            trend,
        };

        let cost_badge =
            build_cost_badge(data.cost.availability, data.cost.availability_note.clone());
        let credits_badge = data
            .credits
            .as_ref()
            .map(|c| build_cost_badge(c.availability, c.availability_note.clone()));

        let pending_alerts = self.build_pending_alerts(&data, &freshness, now);

        Ok(OverviewDashboard {
            scope: data.scope,
            instances: data.instances,
            traffic,
            cost_summary: data.cost,
            cost_badge,
            credits_summary: data.credits,
            credits_badge,
            budgets: data.budgets,
            active_breaker_locks: data.active_breaker_locks,
            active_countdowns: data.active_countdowns,
            pending_alerts,
            recent_jobs: data.recent_jobs,
            active_jobs_count: data.active_jobs_count,
            unknown_outcome_jobs_count: data.unknown_outcome_jobs_count,
            generated_at: now,
        })
    }

    fn build_pending_alerts(
        &self,
        data: &cp_db::repos::d34::OverviewDashboardData,
        freshness: &TrafficFreshnessBadge,
        now: DateTime<Utc>,
    ) -> Vec<Value> {
        let mut ranked: Vec<(u8, Value)> = Vec::new();

        // 1. Active destruction countdowns (critical/high, includes `countdown_id` for OverviewView cancel button).
        for cd in &data.active_countdowns {
            let alias = cd.instance_alias.as_deref().unwrap_or("instance");
            let sev = match cd.status {
                cp_core::DestructionState::UnknownOutcomeReconciling
                | cp_core::DestructionState::WaitingManualVerification
                | cp_core::DestructionState::SnapshotFailedAborted => "critical",
                _ => "high",
            };
            let rank = if sev == "critical" { 0 } else { 1 };
            let msg = match cd.scheduled_destroy_at {
                Some(ts) => format!(
                    "状态 {:?}，计划执行时间 {} (可取消)",
                    cd.status,
                    ts.to_rfc3339()
                ),
                None => format!("状态 {:?}，等待确认或前置检查", cd.status),
            };
            ranked.push((
                rank,
                json!({
                    "id": cd.id.0.to_string(),
                    "countdown_id": cd.id.0.to_string(),
                    "instance_id": cd.instance_id.0.to_string(),
                    "kind": "destruction_countdown",
                    "severity": sev,
                    "status": format!("{:?}", cd.status),
                    "title": format!("实例 {alias} 待销毁倒计时"),
                    "message": msg,
                    "scheduled_destroy_at": cd.scheduled_destroy_at,
                    "route": "/traffic/countdowns",
                }),
            ));
        }

        // 2. Active circuit-breaker locks.
        for blk in &data.active_breaker_locks {
            let alias = blk.instance_alias.as_deref().unwrap_or("shared_pool");
            ranked.push((
                1,
                json!({
                    "id": blk.id.0.to_string(),
                    "breaker_lock_id": blk.id.0.to_string(),
                    "instance_id": blk.instance_id.map(|i| i.0.to_string()),
                    "kind": "circuit_breaker",
                    "severity": "high",
                    "status": format!("{:?}", blk.lock_status),
                    "title": format!("实例/资源池 {alias} 触发流量熔断锁"),
                    "message": format!("触发原因：{}，状态：{:?}", blk.reason, blk.lock_status),
                    "tripped_at": blk.tripped_at,
                    "route": "/traffic/breakers",
                }),
            ));
        }

        // 3. Unknown-outcome jobs requiring reconciliation/manual verification.
        if data.unknown_outcome_jobs_count > 0 {
            ranked.push((
                0,
                json!({
                    "id": "unknown_outcome_jobs",
                    "kind": "job_attention",
                    "severity": "critical",
                    "status": "unknown_outcome",
                    "title": format!("{} 个任务处于 unknown_outcome 待对账", data.unknown_outcome_jobs_count),
                    "message": "请核查云端实际状态后再恢复受阻变更操作。",
                    "route": "/automation/jobs",
                }),
            ));
        }

        // 4. Budget threshold / exceeded alerts.
        for b in &data.budgets {
            if let Some(limit) = b.monthly_limit {
                if limit.amount_minor <= 0 {
                    continue;
                }
                let incurred = b
                    .incurred_amount
                    .unwrap_or_else(|| Money::new(0, limit.scale, limit.currency).unwrap());
                let total_minor = incurred
                    .to_decimal()
                    .checked_add(b.committed_estimate_amount.to_decimal())
                    .unwrap_or_else(|| incurred.to_decimal());
                let limit_dec = limit.to_decimal();
                if limit_dec > rust_decimal::Decimal::ZERO {
                    let ratio_bps = ((total_minor / limit_dec)
                        * rust_decimal::Decimal::from(10_000))
                    .to_string()
                    .split('.')
                    .next()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);
                    if ratio_bps >= 10_000 {
                        ranked.push((
                            1,
                            json!({
                                "id": format!("budget_{}", b.id),
                                "budget_id": b.id.to_string(),
                                "kind": "cost_budget",
                                "severity": "high",
                                "status": "exceeded",
                                "title": format!("预算 {} 已超限 ({}%)", b.name, ratio_bps / 100),
                                "message": if b.pause_create_on_exceed {
                                    "已触发预算超限：暂停新实例创建。".to_string()
                                } else {
                                    "已达到或超过月度预算上限。".to_string()
                                },
                                "route": "/cost/budgets",
                            }),
                        ));
                    } else if ratio_bps >= i64::from(b.warn_threshold_bps) {
                        ranked.push((
                            2,
                            json!({
                                "id": format!("budget_{}", b.id),
                                "budget_id": b.id.to_string(),
                                "kind": "cost_budget",
                                "severity": "warning",
                                "status": "warning",
                                "title": format!("预算 {} 达到预警阈值 ({}%)", b.name, ratio_bps / 100),
                                "message": "本月已发生及预估承诺费用接近月度预算上限。".to_string(),
                                "route": "/cost/budgets",
                            }),
                        ));
                    }
                }
            }
        }

        // 5. Expiring credits (super_admin global only, since credits_summary is None otherwise).
        if let Some(ref credits) = data.credits {
            let warn_cutoff = now + ChronoDuration::days(i64::from(self.credit_expiry_warn_days));
            for c in &credits.credits {
                if let Some(exp) = c.expires_at {
                    if exp <= warn_cutoff && c.remaining_amount.amount_minor > 0 {
                        ranked.push((
                            2,
                            json!({
                                "id": format!("credit_{}", c.id),
                                "credit_id": c.id,
                                "kind": "credit_expiry",
                                "severity": "warning",
                                "status": if exp <= now { "expired" } else { "expiring_soon" },
                                "title": format!("Credits 即将到期：{}", c.credit_name),
                                "message": format!("到期时间 {}，付款账号 {}", exp.to_rfc3339(), c.source_payer_account_id),
                                "route": "/cost/credits",
                            }),
                        ));
                    }
                }
            }
        }

        // 6. Traffic freshness / missing / pending verification alert.
        if matches!(
            freshness.status,
            TrafficFreshnessStatus::Stale
                | TrafficFreshnessStatus::Missing
                | TrafficFreshnessStatus::Partial
                | TrafficFreshnessStatus::PendingVerification
        ) {
            ranked.push((
                2,
                json!({
                    "id": format!("traffic_freshness_{}", freshness.status.as_str()),
                    "kind": "traffic_freshness",
                    "severity": "warning",
                    "status": freshness.status.as_str(),
                    "title": format!("流量数据状态：{}", freshness.label),
                    "message": "存在缺失、延迟或过期采样窗口，缺失区间不会以 0 填充，并已阻止盲目自动销毁。",
                    "route": "/traffic",
                }),
            ));
        }

        // 7. Failed notifications.
        for n in &data.failed_notifications {
            ranked.push((
                2,
                json!({
                    "id": format!("notif_{}", n.id),
                    "kind": "notification_delivery",
                    "severity": n.severity,
                    "status": n.status,
                    "title": format!("通知投递失败：{}", n.title),
                    "message": n.summary,
                    "route": "/notifications/history",
                }),
            ));
        }

        ranked.sort_by_key(|(rank, _)| *rank);
        ranked
            .into_iter()
            .take(MAX_PENDING_ALERTS)
            .map(|(_, v)| v)
            .collect()
    }
}

fn build_cost_badge(status: CostDataStatus, note: Option<String>) -> CostAvailabilityBadge {
    let label = match status {
        CostDataStatus::Available => "数据可用",
        CostDataStatus::Empty => "暂无账单记录",
        CostDataStatus::PermissionDenied => "无账单查询权限",
        CostDataStatus::Unavailable => "暂不可用",
        CostDataStatus::Delayed => "数据延迟",
    }
    .to_string();
    CostAvailabilityBadge {
        status,
        label,
        note,
    }
}
