//! Task D30: Destruction Countdown Engine, 12-State Machine, Pre-Notification Receipt Gate,
//! Cancel/Extend CAS, Maintenance Lock & Final Destroy Gate (`TRF-03`, `SCH-01`, `VM-03`).

use crate::authz::{AuthzAction, C02AuthzService, PrincipalAuthzState};
use crate::compute::destroy::{
    CleanupStepFailure, ComputeDestroyService, DependentCleanupSummary, DiskCleanupHook,
    DnsWithdrawalHook,
};
use crate::metering::core::window::billing_period_bounds;
use crate::metering::ledger::PoolLedgerCompleteness;
use crate::policies::traffic::{PolicyEvaluationOutcome, TrafficEvaluatedAction};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AuditOutcome, AuthIdentityType, AuthPrincipal, Clock, CloudCallContext, CoreError,
    CoreResult, CredentialId, DestructionCountdownId, DestructionState, DestructionTriggerPath,
    DiskId, ErrorCode, InstanceEntity, InstanceId, InstanceLifecycleState, InstancePowerState,
    LightsailClient, MaintenanceLockEntity, MaintenanceLockId, MaintenanceLockKind,
    NotificationOutboxId, NotificationOutboxStatus, NotificationSeverity, PageRequest,
    PaginationMeta, RequestId, Role, SecretCipher, SnapshotId, TrafficScopeType, UserId,
    UserStatus,
};
use cp_db::repos::c08::C08Repo;
use cp_db::repos::d03::{
    D03Repo, DestructionPrecheckRecord, FinalizeTombstoneInput, RecordPreDestroySnapshotInput,
};
use cp_db::repos::d16::{D16Repo, NotificationScope};
use cp_db::repos::d28::emergency_channel_missing_error;
use cp_db::repos::d30::{
    CreateCountdownInput, CreateCountdownOutcome, CreateMaintenanceLockDbInput, D30Repo,
    DestructionCountdownFilter, DestructionCountdownRecord, DestructionCountdownSort,
    DestructionGateContext, MaintenanceLockFilter, RecordPreNoticeReceiptInput,
};
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_providers::aws::credentials::MUTATION_TIMEOUT;
use cp_providers::messaging::core::{
    redact_notification_text, ChannelRegistry, EnqueueOutboxOutcome, EnqueueOutboxRequest,
    NotificationEventInput, NotificationManager, NotificationOutboxBackend, OutboxDispatchItem,
    QuietHoursPolicy, RoutingChannelInfo, RoutingSubscriptionInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

pub const DEFAULT_PRE_NOTICE_COUNTDOWN_MINUTES: i64 = 30;
pub const PURE_EXPIRY_MISSED_WINDOW_SECONDS: i64 = 600;
pub const PRE_NOTICE_EVENT_CATEGORY: &str = "traffic.breaker_auto_destroy";

#[must_use]
pub fn canonical_execute_countdown_confirmation_params(
    countdown_id: DestructionCountdownId,
    expected_version: Option<i64>,
) -> Value {
    json!({
        "countdown_id": countdown_id.0.to_string(),
        "expected_version": expected_version,
    })
}

// ============================================================================
// Pre-Notice Dispatcher Abstraction + D16 NotificationManager Integration
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PreNoticeDispatchResult {
    Accepted {
        receipt_id: String,
        channel_id: Option<Uuid>,
        outbox_id: Option<Uuid>,
        accepted_at: DateTime<Utc>,
    },
    AllFailed {
        reason: String,
        attempted_channels: usize,
    },
}

#[async_trait]
pub trait PreNoticeDispatcher: Send + Sync {
    async fn dispatch_pre_notice(
        &self,
        countdown: &DestructionCountdownRecord,
        instance: &InstanceEntity,
        now: DateTime<Utc>,
    ) -> CoreResult<PreNoticeDispatchResult>;

    #[allow(clippy::too_many_arguments)]
    async fn emit_alert(
        &self,
        tenant_user_id: Option<UserId>,
        category: &str,
        severity: NotificationSeverity,
        title: &str,
        summary: &str,
        details: Value,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let _ = (
            tenant_user_id,
            category,
            severity,
            title,
            summary,
            details,
            now,
        );
        Ok(())
    }
}

#[derive(Clone)]
struct D30PgOutboxBackend {
    d16_repo: D16Repo,
    cipher: Arc<dyn SecretCipher>,
}

impl D30PgOutboxBackend {
    fn c08(&self) -> C08Repo {
        C08Repo::new(self.d16_repo.system_pool().clone())
    }
}

fn parse_or_derive_event_uuid(event_id: &str) -> Uuid {
    if let Ok(u) = Uuid::parse_str(event_id.trim()) {
        return u;
    }
    let hash = sha256_token_bytes(event_id.trim().as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

#[async_trait]
impl NotificationOutboxBackend for D30PgOutboxBackend {
    async fn list_routing_candidates(
        &self,
        tenant_user_id: Option<UserId>,
        include_system_fault: bool,
    ) -> CoreResult<Vec<RoutingChannelInfo>> {
        let rows = self
            .d16_repo
            .list_routing_candidates_worker(tenant_user_id, include_system_fault)
            .await?;
        Ok(rows
            .into_iter()
            .map(|cand| RoutingChannelInfo {
                id: cand.channel.id,
                tenant_user_id: cand.channel.tenant_user_id,
                is_system_fault: cand.channel.scope == NotificationScope::SystemFault,
                channel_type: cand.channel.channel_type,
                is_enabled: cand.channel.is_enabled,
                quiet_hours: QuietHoursPolicy {
                    start: cand.channel.quiet_hours_start,
                    end: cand.channel.quiet_hours_end,
                    timezone: cand.channel.quiet_iana_timezone.clone(),
                    allow_urgent_override: cand.channel.allow_urgent_override,
                },
                daily_digest_enabled: cand.channel.daily_digest_enabled,
                subscriptions: cand
                    .subscriptions
                    .into_iter()
                    .map(|s| RoutingSubscriptionInfo {
                        event_type: s.event_type,
                        min_severity: s.min_severity,
                        is_enabled: s.is_enabled,
                    })
                    .collect(),
            })
            .collect())
    }

    async fn enqueue_outbox(&self, req: &EnqueueOutboxRequest) -> CoreResult<EnqueueOutboxOutcome> {
        let event_uuid = parse_or_derive_event_uuid(&req.event_id);
        let outcome = self
            .d16_repo
            .enqueue_outbox_worker(&cp_db::repos::c08::EnqueueOutboxInput {
                tenant_user_id: req.tenant_user_id,
                channel_id: req.channel_id,
                event_id: event_uuid,
                event_type: req.event_type.clone(),
                severity: req.severity,
                dedupe_key: Some(req.dedupe_key.clone()),
                payload_redacted: req.payload_redacted.clone(),
                max_attempts: req.max_attempts,
                next_attempt_at: Some(req.next_attempt_at),
            })
            .await?;
        Ok(EnqueueOutboxOutcome {
            outbox_id: outcome.row.id,
            deduplicated: outcome.deduplicated,
            status: outcome.row.status,
        })
    }

    async fn buffer_digest_event(
        &self,
        req: &EnqueueOutboxRequest,
    ) -> CoreResult<EnqueueOutboxOutcome> {
        let event_uuid = parse_or_derive_event_uuid(&req.event_id);
        let outcome = self
            .d16_repo
            .buffer_digest_event(&cp_db::repos::c08::EnqueueOutboxInput {
                tenant_user_id: req.tenant_user_id,
                channel_id: req.channel_id,
                event_id: event_uuid,
                event_type: req.event_type.clone(),
                severity: req.severity,
                dedupe_key: Some(req.dedupe_key.clone()),
                payload_redacted: req.payload_redacted.clone(),
                max_attempts: req.max_attempts,
                next_attempt_at: Some(req.next_attempt_at),
            })
            .await?;
        Ok(EnqueueOutboxOutcome {
            outbox_id: outcome.row.id,
            deduplicated: outcome.deduplicated,
            status: outcome.row.status,
        })
    }

    async fn flush_due_digests(
        &self,
        now: DateTime<Utc>,
        force_all: bool,
    ) -> CoreResult<Vec<NotificationOutboxId>> {
        self.d16_repo.flush_due_digests(now, force_all).await
    }

    async fn claim_pending_batch(
        &self,
        limit: i64,
        now: DateTime<Utc>,
        lease_secs: i64,
    ) -> CoreResult<Vec<OutboxDispatchItem>> {
        let claimed = self
            .d16_repo
            .claim_pending_with_channels(limit, now, lease_secs)
            .await?;
        let mut items = Vec::with_capacity(claimed.len());
        for rec in claimed {
            let secrets_json = match D16Repo::decrypt_channel_secrets(&rec.channel, &*self.cipher) {
                Ok(s) => s,
                Err(err) => {
                    let _ = self
                        .c08()
                        .mark_outbox_retry_or_failed(
                            rec.outbox.id,
                            &redact_notification_text(&err.message),
                            false,
                            now,
                            15,
                        )
                        .await;
                    continue;
                }
            };
            items.push(OutboxDispatchItem {
                id: rec.outbox.id,
                tenant_user_id: rec.outbox.tenant_user_id,
                channel_id: rec.outbox.channel_id,
                channel_type: rec.channel.channel_type,
                event_id: rec.outbox.event_id.to_string(),
                event_type: rec.outbox.event_type,
                severity: rec.outbox.severity,
                dedupe_key: rec.outbox.dedupe_key,
                payload_redacted: rec.outbox.payload_redacted,
                attempt_count: rec.outbox.attempt_count,
                max_attempts: rec.outbox.max_attempts,
                config_json: rec.channel.config_json,
                secrets_json,
            });
        }
        Ok(items)
    }

    async fn check_recipient_authorized(&self, item: &OutboxDispatchItem) -> CoreResult<bool> {
        self.d16_repo
            .check_recipient_authorized_worker(
                item.channel_id,
                &item.event_type,
                item.tenant_user_id,
                &item.payload_redacted,
            )
            .await
    }

    async fn mark_accepted(
        &self,
        id: NotificationOutboxId,
        receipt_id: Option<&str>,
        accepted_at: DateTime<Utc>,
    ) -> CoreResult<()> {
        let _ = self
            .c08()
            .mark_outbox_accepted(id, receipt_id, accepted_at)
            .await?;
        Ok(())
    }

    async fn mark_delivered(
        &self,
        id: NotificationOutboxId,
        receipt_id: Option<&str>,
        delivered_at: DateTime<Utc>,
    ) -> CoreResult<()> {
        let _ = self
            .c08()
            .mark_outbox_delivered(id, receipt_id, delivered_at)
            .await?;
        Ok(())
    }

    async fn mark_retry_or_failed(
        &self,
        id: NotificationOutboxId,
        error_message: &str,
        retryable: bool,
        now: DateTime<Utc>,
        backoff_secs: i64,
    ) -> CoreResult<NotificationOutboxStatus> {
        let updated = self
            .c08()
            .mark_outbox_retry_or_failed(id, error_message, retryable, now, backoff_secs)
            .await?;
        Ok(updated.status)
    }

    async fn mark_suppressed(&self, id: NotificationOutboxId, reason: &str) -> CoreResult<()> {
        let _ = self.c08().mark_outbox_suppressed(id, reason).await?;
        Ok(())
    }
}

/// D16-backed pre-destruction notice dispatcher using `NotificationManager` + `D30Repo` outbox verification.
#[derive(Clone)]
pub struct D16PreNoticeDispatcher {
    d30_repo: D30Repo,
    manager: Arc<NotificationManager>,
}

impl D16PreNoticeDispatcher {
    #[must_use]
    pub fn new(
        d30_repo: D30Repo,
        d16_repo: D16Repo,
        registry: Arc<ChannelRegistry>,
        cipher: Arc<dyn SecretCipher>,
    ) -> Self {
        let backend = Arc::new(D30PgOutboxBackend { d16_repo, cipher });
        let manager = Arc::new(NotificationManager::new(backend, registry));
        Self { d30_repo, manager }
    }

    #[must_use]
    pub fn with_manager(d30_repo: D30Repo, manager: Arc<NotificationManager>) -> Self {
        Self { d30_repo, manager }
    }
}

#[async_trait]
impl PreNoticeDispatcher for D16PreNoticeDispatcher {
    async fn dispatch_pre_notice(
        &self,
        countdown: &DestructionCountdownRecord,
        instance: &InstanceEntity,
        now: DateTime<Utc>,
    ) -> CoreResult<PreNoticeDispatchResult> {
        let event_uuid = Uuid::new_v4();
        let event_id = event_uuid.to_string();
        let event = NotificationEventInput {
            event_id,
            tenant_user_id: Some(countdown.tenant_user_id),
            include_system_fault: false,
            category: PRE_NOTICE_EVENT_CATEGORY.to_string(),
            severity: NotificationSeverity::Critical,
            title: format!(
                "Auto-Destruction Imminent: {} ({})",
                instance.display_alias, instance.cloud_name
            ),
            summary: format!(
                "Instance {} (generation {}) entered auto-destruction pre-notice ({:?}). Cancel before deadline to preserve instance.",
                instance.cloud_name, countdown.resource_generation, countdown.trigger_path
            ),
            resource: Some(json!({
                "type": "instance",
                "id": instance.id.0.to_string(),
                "cloud_name": instance.cloud_name,
                "region": instance.region,
                "resource_generation": instance.resource_generation,
            })),
            details: json!({
                "countdown_id": countdown.id.0.to_string(),
                "instance_id": instance.id.0.to_string(),
                "trigger_path": countdown.trigger_path,
                "snapshot_before_destroy": countdown.snapshot_before_destroy,
            }),
            action_url: Some(format!("/destruction-countdowns/{}", countdown.id.0)),
            max_attempts: 1,
        };

        let route_report = self.manager.publish_event(&event, now).await?;
        let _dispatch_report = self.manager.dispatch_due(now, 50).await?;

        // Another worker (e.g. AppRuntime's 1s background outbox loop) may claim the
        // newly enqueued pre-notice row (`status == "sending"`) between `publish_event`
        // and `dispatch_due`, causing `dispatch_due`'s `SKIP LOCKED` query to skip it.
        // While any row is actively in flight (`"sending"`), wait briefly for it to settle
        // instead of prematurely treating in-flight delivery as `AllFailed`.
        let settle_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut rows = self.d30_repo.list_outbox_by_event_uuid(event_uuid).await?;
        loop {
            for (outbox_id, channel_id, status, receipt_opt, sent_at) in &rows {
                if (status == "accepted" || status == "delivered")
                    && receipt_opt.as_deref().is_some_and(|r| !r.trim().is_empty())
                {
                    return Ok(PreNoticeDispatchResult::Accepted {
                        receipt_id: receipt_opt.clone().unwrap_or_default(),
                        channel_id: Some(*channel_id),
                        outbox_id: Some(*outbox_id),
                        accepted_at: sent_at.unwrap_or(now),
                    });
                }
            }

            let any_sending = rows.iter().any(|(_, _, status, _, _)| status == "sending");
            if !any_sending || tokio::time::Instant::now() >= settle_deadline {
                break;
            }

            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
            rows = self.d30_repo.list_outbox_by_event_uuid(event_uuid).await?;
        }

        let attempted = rows.len().max(route_report.enqueued_immediate);
        let reason = if attempted == 0 {
            "no enabled critical notification channels matched pre-destruction notice".to_string()
        } else {
            format!(
                "all {attempted} pre-destruction notification channel attempts failed to return a verifiable receipt"
            )
        };
        Ok(PreNoticeDispatchResult::AllFailed {
            reason,
            attempted_channels: attempted,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn emit_alert(
        &self,
        tenant_user_id: Option<UserId>,
        category: &str,
        severity: NotificationSeverity,
        title: &str,
        summary: &str,
        details: Value,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let event = NotificationEventInput {
            event_id: Uuid::new_v4().to_string(),
            tenant_user_id,
            include_system_fault: true,
            category: category.to_string(),
            severity,
            title: title.to_string(),
            summary: summary.to_string(),
            resource: None,
            details,
            action_url: None,
            max_attempts: 1,
        };
        let _ = self.manager.publish_event(&event, now).await?;
        let _ = self.manager.dispatch_due(now, 50).await?;
        Ok(())
    }
}

// ============================================================================
// Domain Commands & Outcomes
// ============================================================================

#[derive(Clone, Debug)]
pub struct TrafficTriggerInput {
    pub instance_id: InstanceId,
    pub policy_id: Uuid,
    pub policy_version: i64,
    pub scope_type: TrafficScopeType,
    pub used_bytes: u64,
    pub threshold_bytes: Option<u64>,
    pub consecutive_confirmations: i16,
    pub required_confirmations: i16,
    pub countdown_minutes: i64,
    pub snapshot_before_destroy: bool,
    pub is_post_stop_delay: bool,
    pub instance_stopped_at: Option<DateTime<Utc>>,
    pub post_stop_delay_sec: Option<i32>,
    pub sealed_billing_cycle: Option<chrono::NaiveDate>,
    pub has_monitoring_gap_since_stop: bool,
    pub restarted_since_stop: bool,
    pub event_dedupe_key: String,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PureExpiryTriggerInput {
    pub instance_id: InstanceId,
    pub schedule_id: Uuid,
    pub schedule_version: i64,
    pub expires_at: DateTime<Utc>,
    pub missed_window_seconds: Option<i64>,
    pub countdown_minutes: Option<i64>,
    pub snapshot_before_destroy: bool,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CountdownExecutionOutcome {
    pub countdown: DestructionCountdownRecord,
    pub executed_cloud_delete: bool,
    pub pre_destroy_snapshot_id: Option<SnapshotId>,
    pub pre_destroy_snapshot_name: Option<String>,
    pub cloud_operation_ids: Vec<String>,
    pub cleanup: DependentCleanupSummary,
    pub partial_cleanup_pending: bool,
    pub reconciled_after_timeout: bool,
    pub blocked_reason: Option<String>,
}

// ============================================================================
// DestructionCountdownService
// ============================================================================

#[derive(Clone)]
pub struct DestructionCountdownService {
    repo: D30Repo,
    d03_repo: D03Repo,
    authz: C02AuthzService,
    lightsail: Arc<dyn LightsailClient>,
    clock: Arc<dyn Clock>,
    pre_notice_dispatcher: Option<Arc<dyn PreNoticeDispatcher>>,
    compute_destroy: Option<Arc<ComputeDestroyService>>,
    dns_hook: Option<Arc<dyn DnsWithdrawalHook>>,
    disk_hook: Option<Arc<dyn DiskCleanupHook>>,
    mutation_timeout: Duration,
}

impl DestructionCountdownService {
    #[must_use]
    pub fn new(
        repo: D30Repo,
        d03_repo: D03Repo,
        authz: C02AuthzService,
        lightsail: Arc<dyn LightsailClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            repo,
            d03_repo,
            authz,
            lightsail,
            clock,
            pre_notice_dispatcher: None,
            compute_destroy: None,
            dns_hook: None,
            disk_hook: None,
            mutation_timeout: MUTATION_TIMEOUT,
        }
    }

    #[must_use]
    pub fn with_pre_notice_dispatcher(mut self, dispatcher: Arc<dyn PreNoticeDispatcher>) -> Self {
        self.pre_notice_dispatcher = Some(dispatcher);
        self
    }

    #[must_use]
    pub fn with_compute_destroy(mut self, svc: Arc<ComputeDestroyService>) -> Self {
        self.compute_destroy = Some(svc);
        self
    }

    #[must_use]
    pub fn with_dns_hook(mut self, hook: Arc<dyn DnsWithdrawalHook>) -> Self {
        self.dns_hook = Some(hook);
        self
    }

    #[must_use]
    pub fn with_disk_hook(mut self, hook: Arc<dyn DiskCleanupHook>) -> Self {
        self.disk_hook = Some(hook);
        self
    }

    #[must_use]
    pub fn with_mutation_timeout(mut self, timeout: Duration) -> Self {
        self.mutation_timeout = timeout;
        self
    }

    #[must_use]
    pub fn repo(&self) -> &D30Repo {
        &self.repo
    }

    #[must_use]
    pub fn d03_repo(&self) -> &D03Repo {
        &self.d03_repo
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    #[must_use]
    pub fn authz(&self) -> &C02AuthzService {
        &self.authz
    }

    #[must_use]
    pub fn compute_destroy(&self) -> Option<&Arc<ComputeDestroyService>> {
        self.compute_destroy.as_ref()
    }

    // ------------------------------------------------------------------------
    // List / Get / Cancel / Extend / Maintenance Locks (RBAC + Forced RLS)
    // ------------------------------------------------------------------------

    pub async fn list_countdowns(
        &self,
        principal: &AuthPrincipal,
        filter: &DestructionCountdownFilter,
        sort_by: DestructionCountdownSort,
        page_req: &PageRequest,
    ) -> CoreResult<(Vec<DestructionCountdownRecord>, PaginationMeta)> {
        self.repo
            .list_countdowns(principal, filter, sort_by, page_req)
            .await
    }

    pub async fn get_countdown(
        &self,
        principal: &AuthPrincipal,
        id: DestructionCountdownId,
    ) -> CoreResult<DestructionCountdownRecord> {
        self.repo
            .get_countdown(principal, id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Destruction countdown not found"))
    }

    pub async fn cancel_countdown(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
        expected_version: Option<i64>,
        reason: &str,
        source_ip: Option<IpAddr>,
        request_id: Option<String>,
    ) -> CoreResult<DestructionCountdownRecord> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly principal cannot cancel destruction countdowns",
            ));
        }
        let now = self.clock.now_utc();
        let existing = self
            .repo
            .get_countdown(principal, countdown_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(ErrorCode::NotFound, "Destruction countdown not found")
            })?;

        let principal_state = PrincipalAuthzState::from(principal);
        self.authz
            .authorize_instance_action(
                &principal_state,
                existing.instance_id,
                AuthzAction::ReadResource,
                now,
            )
            .await?;

        self.repo
            .cancel_countdown(
                principal,
                countdown_id,
                expected_version,
                reason,
                source_ip,
                request_id,
                now,
            )
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn extend_countdown(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
        expected_version: i64,
        extend_minutes: i64,
        reason: Option<&str>,
        source_ip: Option<IpAddr>,
        request_id: Option<String>,
    ) -> CoreResult<DestructionCountdownRecord> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly principal cannot extend destruction countdowns",
            ));
        }
        let now = self.clock.now_utc();
        let existing = self
            .repo
            .get_countdown(principal, countdown_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(ErrorCode::NotFound, "Destruction countdown not found")
            })?;

        let principal_state = PrincipalAuthzState::from(principal);
        self.authz
            .authorize_instance_action(
                &principal_state,
                existing.instance_id,
                AuthzAction::ReadResource,
                now,
            )
            .await?;

        self.repo
            .extend_countdown(
                principal,
                countdown_id,
                expected_version,
                extend_minutes,
                reason,
                source_ip,
                request_id,
                now,
            )
            .await
    }

    pub async fn list_maintenance_locks(
        &self,
        principal: &AuthPrincipal,
        filter: &MaintenanceLockFilter,
        page_req: &PageRequest,
    ) -> CoreResult<(Vec<MaintenanceLockEntity>, PaginationMeta)> {
        self.repo
            .list_maintenance_locks_paginated(principal, filter, page_req, self.clock.now_utc())
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_maintenance_lock(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        lock_type: MaintenanceLockKind,
        reason: String,
        expires_at: Option<DateTime<Utc>>,
        source_ip: Option<IpAddr>,
        request_id: Option<String>,
    ) -> CoreResult<MaintenanceLockEntity> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly principal cannot create maintenance locks",
            ));
        }
        let now = self.clock.now_utc();
        let principal_state = PrincipalAuthzState::from(principal);
        self.authz
            .authorize_instance_action(
                &principal_state,
                instance_id,
                AuthzAction::ReadResource,
                now,
            )
            .await?;

        self.repo
            .create_maintenance_lock(
                principal,
                CreateMaintenanceLockDbInput {
                    instance_id,
                    lock_type,
                    reason,
                    expires_at,
                    request_id,
                    source_ip,
                    now,
                },
            )
            .await
    }

    pub async fn release_maintenance_lock(
        &self,
        principal: &AuthPrincipal,
        lock_id: MaintenanceLockId,
        source_ip: Option<IpAddr>,
        request_id: Option<String>,
    ) -> CoreResult<MaintenanceLockEntity> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly principal cannot release maintenance locks",
            ));
        }
        let now = self.clock.now_utc();
        let existing = self
            .repo
            .get_maintenance_lock(principal, lock_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Maintenance lock not found"))?;

        let principal_state = PrincipalAuthzState::from(principal);
        self.authz
            .authorize_instance_action(
                &principal_state,
                existing.instance_id,
                AuthzAction::ReadResource,
                now,
            )
            .await?;

        self.repo
            .release_maintenance_lock(principal, lock_id, request_id, source_ip, now)
            .await
    }

    pub async fn expire_due_maintenance_locks(&self) -> CoreResult<Vec<MaintenanceLockEntity>> {
        self.repo
            .expire_due_maintenance_locks(self.clock.now_utc())
            .await
    }

    // ------------------------------------------------------------------------
    // Trigger Paths: D28 Traffic / Post-Stop Delay & D09 Pure Expiry
    // ------------------------------------------------------------------------

    /// Stage a traffic-triggered (`Path 1`) or post-stop-delay (`Path 2`) auto-destruction countdown
    /// from `D28` evaluation, enforcing ledger completeness, pool grant, `destroy_protected`,
    /// `MaintenanceLock`, and critical notification channel prerequisites.
    pub async fn stage_from_traffic_evaluation(
        &self,
        eval: &PolicyEvaluationOutcome,
        input: TrafficTriggerInput,
    ) -> CoreResult<Option<CreateCountdownOutcome>> {
        let destroy_action = eval.triggered_actions.iter().find_map(|a| match a {
            TrafficEvaluatedAction::DestroyCountdown { .. } => Some(a.clone()),
            _ => None,
        });
        if destroy_action.is_none() && !input.is_post_stop_delay {
            return Ok(None);
        }

        let now = self.clock.now_utc();
        let sys_principal = system_scheduler_principal();
        let temp_probe = DestructionCountdownRecord {
            id: DestructionCountdownId::new_v4(),
            instance_id: input.instance_id,
            tenant_user_id: UserId::from_uuid(Uuid::nil()),
            cloud_account_id: AccountId::from_uuid(Uuid::nil()),
            resource_generation: 1,
            trigger_path: if input.is_post_stop_delay {
                DestructionTriggerPath::PostStopDelay
            } else {
                DestructionTriggerPath::TrafficThreshold
            },
            policy_id: Some(input.policy_id),
            policy_version: input.policy_version,
            schedule_version: 1,
            status: DestructionState::PendingPreNotice,
            notice_accepted: false,
            notice_receipt_id: None,
            notice_sent_at: None,
            notice_accepted_at: None,
            snapshot_before_destroy: input.snapshot_before_destroy,
            evidence_sealed_at: None,
            evidence_payload: Value::Null,
            countdown_started_at: None,
            scheduled_destroy_at: None,
            final_verified_at: None,
            cancelled_at: None,
            cancelled_by_user_id: None,
            cancel_reason: None,
            version: 1,
            created_at: now,
            updated_at: now,
        };

        let ctx = self
            .repo
            .load_destruction_gate_context(&temp_probe, now)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Target instance not found"))?;

        let owner_id = ctx.instance.tenant_user_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot trigger auto-destruction on unassigned instance",
            )
        })?;

        if ctx.instance.destroy_protected {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "auto-destruction blocked: instance destroy_protected lock is enabled",
            ));
        }
        if !ctx.instance.auto_destroy_authorized {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "auto-destruction blocked: auto_destroy_authorized is false",
            ));
        }
        if !ctx.active_maintenance_locks.is_empty() || ctx.instance.manual_lock {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "auto-destruction blocked: active maintenance or manual_stop lock present",
            ));
        }
        if input.scope_type == TrafficScopeType::SharedPool {
            if !ctx.pool_grant_authorized {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "auto-destruction blocked: missing TrafficPoolAutoDestroyGrant",
                ));
            }
            self.verify_pool_ledger_complete(&ctx.instance, now).await?;
        }
        if !ctx.has_enabled_critical_channel {
            return Err(emergency_channel_missing_error());
        }

        // Path 2 (`PostStopDelay`) guards (`AD-03`, `AD-04`, `AD-17`, `AD-21`).
        if input.is_post_stop_delay {
            let current_month = billing_period_bounds(now).start_utc.date_naive();
            if input.has_monitoring_gap_since_stop || input.restarted_since_stop {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "post-stop delay aborted: monitoring gap or instance restart detected",
                ));
            }
            if let Some(sealed_month) = input.sealed_billing_cycle {
                if sealed_month != current_month {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        "post-stop delay aborted: billing cycle changed since evidence sealed",
                    ));
                }
            }
            if input.consecutive_confirmations < input.required_confirmations {
                // Early stop without 3 sealed samples -> stage directly in WaitingManualVerification (`AD-17`).
                let outcome = self
                    .repo
                    .create_countdown(
                        &sys_principal,
                        CreateCountdownInput {
                            instance_id: ctx.instance.id,
                            tenant_user_id: owner_id,
                            cloud_account_id: ctx.instance.cloud_account_id,
                            resource_generation: ctx.instance.resource_generation,
                            trigger_path: DestructionTriggerPath::PostStopDelay,
                            policy_id: Some(input.policy_id),
                            policy_version: input.policy_version,
                            schedule_version: 1,
                            initial_status: DestructionState::WaitingManualVerification,
                            snapshot_before_destroy: input.snapshot_before_destroy,
                            evidence_sealed_at: None,
                            evidence_payload: json!({
                                "reason": "insufficient_pre_stop_samples",
                                "consecutive_confirmations": input.consecutive_confirmations,
                                "required_confirmations": input.required_confirmations,
                                "used_bytes": input.used_bytes,
                                "threshold_bytes": input.threshold_bytes,
                            }),
                            event_dedupe_key: Some(input.event_dedupe_key),
                            request_id: input.request_id,
                            now,
                        },
                    )
                    .await?;
                return Ok(Some(outcome));
            }

            if let (Some(stopped_at), Some(delay_sec)) =
                (input.instance_stopped_at, input.post_stop_delay_sec)
            {
                if now < stopped_at + ChronoDuration::seconds(i64::from(delay_sec.max(0))) {
                    return Ok(None);
                }
            }
        } else if !eval.can_auto_destroy {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                eval.auto_destroy_blocked_reason
                    .clone()
                    .unwrap_or_else(|| "auto_destroy gate blocked".to_string()),
            ));
        }

        let trigger_path = if input.is_post_stop_delay {
            DestructionTriggerPath::PostStopDelay
        } else {
            DestructionTriggerPath::TrafficThreshold
        };

        let outcome = self
            .repo
            .create_countdown(
                &sys_principal,
                CreateCountdownInput {
                    instance_id: ctx.instance.id,
                    tenant_user_id: owner_id,
                    cloud_account_id: ctx.instance.cloud_account_id,
                    resource_generation: ctx.instance.resource_generation,
                    trigger_path,
                    policy_id: Some(input.policy_id),
                    policy_version: input.policy_version,
                    schedule_version: 1,
                    initial_status: DestructionState::PendingPreNotice,
                    snapshot_before_destroy: input.snapshot_before_destroy,
                    evidence_sealed_at: Some(now),
                    evidence_payload: json!({
                        "countdown_minutes": input.countdown_minutes.max(5),
                        "consecutive_confirmations": input.consecutive_confirmations,
                        "used_bytes": input.used_bytes,
                        "threshold_bytes": input.threshold_bytes,
                        "sealed_billing_cycle": input.sealed_billing_cycle.unwrap_or_else(|| billing_period_bounds(now).start_utc.date_naive()),
                    }),
                    event_dedupe_key: Some(input.event_dedupe_key),
                    request_id: input.request_id,
                    now,
                },
            )
            .await?;
        Ok(Some(outcome))
    }

    /// Stage a pure-expiry (`Path 3`) countdown from `D09` expiry schedule evaluation (`AD-05`, `AD-18`).
    /// Exempt from traffic sampling/billing-cycle gates (`NET-03` §7), while enforcing protection lock,
    /// `MaintenanceLock`, `auto_destroy_authorized`, and 10-minute missed-window safety.
    pub async fn stage_from_pure_expiry(
        &self,
        input: PureExpiryTriggerInput,
    ) -> CoreResult<CreateCountdownOutcome> {
        let now = self.clock.now_utc();
        let sys_principal = system_scheduler_principal();
        let temp_probe = DestructionCountdownRecord {
            id: DestructionCountdownId::new_v4(),
            instance_id: input.instance_id,
            tenant_user_id: UserId::from_uuid(Uuid::nil()),
            cloud_account_id: AccountId::from_uuid(Uuid::nil()),
            resource_generation: 1,
            trigger_path: DestructionTriggerPath::PureExpiry,
            policy_id: Some(input.schedule_id),
            policy_version: input.schedule_version,
            schedule_version: input.schedule_version,
            status: DestructionState::PendingPreNotice,
            notice_accepted: false,
            notice_receipt_id: None,
            notice_sent_at: None,
            notice_accepted_at: None,
            snapshot_before_destroy: input.snapshot_before_destroy,
            evidence_sealed_at: None,
            evidence_payload: Value::Null,
            countdown_started_at: None,
            scheduled_destroy_at: None,
            final_verified_at: None,
            cancelled_at: None,
            cancelled_by_user_id: None,
            cancel_reason: None,
            version: 1,
            created_at: now,
            updated_at: now,
        };

        let ctx = self
            .repo
            .load_destruction_gate_context(&temp_probe, now)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Target instance not found"))?;
        let owner_id = ctx.instance.tenant_user_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot trigger pure-expiry destruction on unassigned instance",
            )
        })?;

        if ctx.instance.destroy_protected {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "pure-expiry auto-destruction blocked: destroy_protected is true",
            ));
        }
        if !ctx.instance.auto_destroy_authorized {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "pure-expiry auto-destruction blocked: auto_destroy_authorized is false",
            ));
        }
        if !ctx.active_maintenance_locks.is_empty() || ctx.instance.manual_lock {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "pure-expiry auto-destruction blocked: active maintenance or manual_stop lock present",
            ));
        }

        let missed_secs = input
            .missed_window_seconds
            .unwrap_or(PURE_EXPIRY_MISSED_WINDOW_SECONDS)
            .max(60);
        let overdue = (now - input.expires_at).num_seconds() > missed_secs;
        let initial_status = if overdue {
            DestructionState::WaitingManualVerification
        } else {
            DestructionState::PendingPreNotice
        };
        let dedupe_key = format!(
            "pure_expiry:{}:{}:{}",
            input.schedule_id, input.schedule_version, ctx.instance.resource_generation
        );

        let outcome = self
            .repo
            .create_countdown(
                &sys_principal,
                CreateCountdownInput {
                    instance_id: ctx.instance.id,
                    tenant_user_id: owner_id,
                    cloud_account_id: ctx.instance.cloud_account_id,
                    resource_generation: ctx.instance.resource_generation,
                    trigger_path: DestructionTriggerPath::PureExpiry,
                    policy_id: Some(input.schedule_id),
                    policy_version: input.schedule_version,
                    schedule_version: input.schedule_version,
                    initial_status,
                    snapshot_before_destroy: input.snapshot_before_destroy,
                    evidence_sealed_at: Some(now),
                    evidence_payload: json!({
                        "expires_at": input.expires_at,
                        "missed_window_seconds": missed_secs,
                        "overdue_missed_window": overdue,
                        "countdown_minutes": input.countdown_minutes.unwrap_or(DEFAULT_PRE_NOTICE_COUNTDOWN_MINUTES),
                    }),
                    event_dedupe_key: Some(dedupe_key),
                    request_id: input.request_id,
                    now,
                },
            )
            .await?;

        if overdue {
            if let CreateCountdownOutcome::Created(ref rec) = outcome {
                if let Some(ref dispatcher) = self.pre_notice_dispatcher {
                    let _ = dispatcher
                        .emit_alert(
                            Some(rec.tenant_user_id),
                            "destruction.expiry_missed_window",
                            NotificationSeverity::High,
                            "Pure-Expiry Destruction Missed Window",
                            &format!(
                                "Instance {} missed expiry window by > {}s; paused in waiting_manual_verification.",
                                ctx.instance.cloud_name, missed_secs
                            ),
                            json!({
                                "countdown_id": rec.id.0,
                                "instance_id": ctx.instance.id.0,
                                "expires_at": input.expires_at,
                            }),
                            now,
                        )
                        .await;
                }
            }
        }

        Ok(outcome)
    }

    // ------------------------------------------------------------------------
    // Pre-Notice Dispatch & Receipt Verification (`AD-06` / `AD-07`)
    // ------------------------------------------------------------------------

    /// Dispatches the critical pre-destruction notification via D16 (`PreNoticeDispatcher`),
    /// verifies an acceptance receipt was returned by >= 1 channel, and advances
    /// `PendingPreNotice -> CountdownWaiting` (`AD-06`), OR pauses in `WaitingManualVerification` (`AD-07`)
    /// if all channels fail.
    pub async fn dispatch_pre_notice(
        &self,
        countdown_id: DestructionCountdownId,
        countdown_minutes_override: Option<i64>,
        expires_at_override: Option<DateTime<Utc>>,
        request_id: Option<String>,
    ) -> CoreResult<DestructionCountdownRecord> {
        let now = self.clock.now_utc();
        let sys_principal = system_scheduler_principal();

        let countdown = self
            .repo
            .get_countdown_system(countdown_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(ErrorCode::NotFound, "Destruction countdown not found")
            })?;
        if countdown.status != DestructionState::PendingPreNotice {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "pre-notice dispatch requires status 'pending_pre_notice', got '{:?}'",
                    countdown.status
                ),
            ));
        }

        let ctx = self
            .repo
            .load_destruction_gate_context(&countdown, now)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Target instance not found"))?;

        let dispatcher = self.pre_notice_dispatcher.as_ref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::InternalError,
                "PreNoticeDispatcher is not configured for DestructionCountdownService",
            )
        })?;

        if !ctx.has_enabled_critical_channel {
            let updated = self
                .repo
                .transition_state_cas(
                    &sys_principal,
                    countdown.id,
                    &[DestructionState::PendingPreNotice],
                    DestructionState::WaitingManualVerification,
                    countdown.version,
                    Some(json!({
                        "pre_notice_paused_reason": "EMERGENCY_CHANNEL_MISSING",
                        "pre_notice_checked_at": now,
                    })),
                    None,
                    Some("auto_destroy.pre_notice_all_failed_paused"),
                    AuditOutcome::Denied,
                    request_id,
                    now,
                )
                .await?;
            let _ = dispatcher
                .emit_alert(
                    Some(countdown.tenant_user_id),
                    "destruction.pre_notice_failed",
                    NotificationSeverity::High,
                    "Auto-Destruction Paused: No Critical Notification Channel",
                    "Auto-destruction paused because no enabled critical notification channel exists.",
                    json!({ "countdown_id": countdown.id.0, "instance_id": countdown.instance_id.0 }),
                    now,
                )
                .await;
            return Ok(updated);
        }

        match dispatcher
            .dispatch_pre_notice(&countdown, &ctx.instance, now)
            .await?
        {
            PreNoticeDispatchResult::Accepted {
                receipt_id,
                channel_id,
                outbox_id,
                accepted_at,
            } => {
                let mins = countdown_minutes_override
                    .or_else(|| {
                        countdown
                            .evidence_payload
                            .get("countdown_minutes")
                            .and_then(Value::as_i64)
                    })
                    .unwrap_or(DEFAULT_PRE_NOTICE_COUNTDOWN_MINUTES)
                    .max(5);
                let mut deadline = accepted_at + ChronoDuration::minutes(mins);
                // PureExpiry invariant (`NET-03` §7): take max(expires_at, accepted_at + countdown).
                let expires_hint = expires_at_override.or_else(|| {
                    countdown
                        .evidence_payload
                        .get("expires_at")
                        .and_then(Value::as_str)
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|d| d.with_timezone(&Utc))
                });
                if countdown.trigger_path == DestructionTriggerPath::PureExpiry {
                    if let Some(exp) = expires_hint {
                        if exp > deadline {
                            deadline = exp;
                        }
                    }
                }

                self.repo
                    .record_pre_notice_receipt_and_start_countdown(
                        &sys_principal,
                        RecordPreNoticeReceiptInput {
                            countdown_id: countdown.id,
                            expected_version: countdown.version,
                            notice_receipt_id: receipt_id,
                            channel_id,
                            outbox_id,
                            accepted_at,
                            scheduled_destroy_at: deadline,
                            request_id,
                        },
                    )
                    .await
            }
            PreNoticeDispatchResult::AllFailed {
                reason,
                attempted_channels,
            } => {
                let updated = self
                    .repo
                    .transition_state_cas(
                        &sys_principal,
                        countdown.id,
                        &[DestructionState::PendingPreNotice],
                        DestructionState::WaitingManualVerification,
                        countdown.version,
                        Some(json!({
                            "pre_notice_paused_reason": "all_channels_failed",
                            "pre_notice_failure_detail": reason,
                            "attempted_channels": attempted_channels,
                            "pre_notice_failed_at": now,
                        })),
                        None,
                        Some("auto_destroy.pre_notice_all_failed_paused"),
                        AuditOutcome::Failed,
                        request_id,
                        now,
                    )
                    .await?;
                let _ = dispatcher
                    .emit_alert(
                        Some(countdown.tenant_user_id),
                        "destruction.pre_notice_failed",
                        NotificationSeverity::High,
                        "Auto-Destruction Paused: All Pre-Notice Channels Failed",
                        &format!(
                            "Auto-destruction for {} paused in waiting_manual_verification: {reason}",
                            ctx.instance.cloud_name
                        ),
                        json!({
                            "countdown_id": countdown.id.0,
                            "instance_id": countdown.instance_id.0,
                            "attempted_channels": attempted_channels,
                        }),
                        now,
                    )
                    .await;
                Ok(updated)
            }
        }
    }

    // ------------------------------------------------------------------------
    // Due Countdown Sweeper & Single-Attempt Commit Pipeline (`AD-10`..`AD-22`)
    // ------------------------------------------------------------------------

    /// Claims all due `countdown_waiting` rows via `FOR UPDATE SKIP LOCKED` and executes
    /// the final gate, optional D06 snapshot prereq, irreversible `Committing` CAS,
    /// single-attempt `DeleteInstance`, reconciliation, and dependent cleanup.
    pub async fn process_due_countdowns(
        &self,
        limit: i64,
    ) -> CoreResult<Vec<CountdownExecutionOutcome>> {
        let now = self.clock.now_utc();
        let claimed = self.repo.claim_due_countdowns(now, limit).await?;
        let sys_principal = system_scheduler_principal();

        let mut results = Vec::with_capacity(claimed.len());
        for dc in claimed {
            let outcome = self
                .execute_claimed_countdown(&sys_principal, dc, None)
                .await?;
            results.push(outcome);
        }
        Ok(results)
    }

    /// Execute a specific countdown (from `CountdownWaiting` or `PreCommitVerifying`) with
    /// atomic CAS claim, full gate verification, optional D06 snapshot, and `D03`-compatible commit.
    pub async fn execute_countdown(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
        expected_version: Option<i64>,
        request_id: Option<String>,
    ) -> CoreResult<CountdownExecutionOutcome> {
        let now = self.clock.now_utc();
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly principal cannot execute destruction countdowns",
            ));
        }

        if !matches!(
            principal.identity_type,
            AuthIdentityType::System | AuthIdentityType::Scheduler
        ) {
            let existing = self
                .repo
                .get_countdown(principal, countdown_id)
                .await?
                .ok_or_else(|| {
                    CoreError::new(ErrorCode::NotFound, "Destruction countdown not found")
                })?;
            let principal_state = PrincipalAuthzState::from(principal);
            self.authz
                .authorize_instance_action(
                    &principal_state,
                    existing.instance_id,
                    AuthzAction::DestroyInstance,
                    now,
                )
                .await?;
        }

        let claimed = self
            .repo
            .claim_countdown_for_execution(principal, countdown_id, expected_version, now)
            .await?;

        self.execute_claimed_countdown(principal, claimed, request_id)
            .await
    }

    async fn execute_claimed_countdown(
        &self,
        principal: &AuthPrincipal,
        mut dc: DestructionCountdownRecord,
        request_id: Option<String>,
    ) -> CoreResult<CountdownExecutionOutcome> {
        let now = self.clock.now_utc();
        let req_id = RequestId(
            request_id
                .clone()
                .unwrap_or_else(|| format!("req_d30_{}", Uuid::new_v4().simple())),
        );

        // 1. Load Gate Context (DB truth) + Precheck dependencies.
        let Some(gate_ctx) = self.repo.load_destruction_gate_context(&dc, now).await? else {
            let cancelled = self
                .repo
                .transition_state_cas(
                    principal,
                    dc.id,
                    &[DestructionState::PreCommitVerifying],
                    DestructionState::Cancelled,
                    dc.version,
                    Some(json!({ "abort_reason": "instance_not_found" })),
                    Some("instance_not_found"),
                    Some("auto_destroy.aborted_condition_changed"),
                    AuditOutcome::Cancelled,
                    Some(req_id.0),
                    now,
                )
                .await?;
            return Ok(blocked_outcome(cancelled, "instance_not_found"));
        };

        // 2. Evaluate all pre-commit safety gates (locks, protection, ownership, policy/schedule, ledger/grant).
        if let Some(gate_block) = self.evaluate_pre_commit_gates(&dc, &gate_ctx, now).await? {
            let next_state = match gate_block.disposition {
                GateFailureDisposition::Cancel => DestructionState::Cancelled,
                GateFailureDisposition::ManualVerification => {
                    DestructionState::WaitingManualVerification
                }
            };
            let audit_action = match gate_block.disposition {
                GateFailureDisposition::Cancel => "auto_destroy.aborted_condition_changed",
                GateFailureDisposition::ManualVerification => {
                    "auto_destroy.paused_manual_verification"
                }
            };
            let updated = self
                .repo
                .transition_state_cas(
                    principal,
                    dc.id,
                    &[DestructionState::PreCommitVerifying],
                    next_state,
                    dc.version,
                    Some(json!({
                        "gate_blocked_reason": gate_block.reason,
                        "gate_blocked_at": now,
                    })),
                    if next_state == DestructionState::Cancelled {
                        Some(gate_block.reason.as_str())
                    } else {
                        None
                    },
                    Some(audit_action),
                    AuditOutcome::Denied,
                    Some(req_id.0),
                    now,
                )
                .await?;
            return Ok(blocked_outcome(updated, &gate_block.reason));
        }

        // 3. Verify cloud identity (`ARN`, `region`, `cloud_created_at`, `CloudPilotInstanceId`) BEFORE commit.
        let cloud_ctx = build_cloud_call_ctx(&gate_ctx, &req_id);
        if let Err(err) = self
            .verify_cloud_identity_before_commit(&cloud_ctx, &gate_ctx.instance)
            .await
        {
            let paused = self
                .repo
                .transition_state_cas(
                    principal,
                    dc.id,
                    &[DestructionState::PreCommitVerifying],
                    DestructionState::WaitingManualVerification,
                    dc.version,
                    Some(json!({
                        "identity_verification_error": err.message,
                        "identity_checked_at": self.clock.now_utc(),
                    })),
                    None,
                    Some("auto_destroy.paused_manual_verification"),
                    AuditOutcome::Failed,
                    Some(req_id.0),
                    self.clock.now_utc(),
                )
                .await?;
            return Ok(blocked_outcome(paused, &err.message));
        }

        // 4. Optional D06 Pre-Destroy Snapshot Prereq (`AD-11` -> `AD-12` / `AD-13`).
        let mut pre_destroy_snapshot_id = None;
        let mut pre_destroy_snapshot_name = None;
        let mut cloud_operation_ids = Vec::new();
        if dc.snapshot_before_destroy {
            dc = self
                .repo
                .transition_state_cas(
                    principal,
                    dc.id,
                    &[DestructionState::PreCommitVerifying],
                    DestructionState::SnapshottingPrereq,
                    dc.version,
                    None,
                    None,
                    Some("auto_destroy.prereq_snapshot_started"),
                    AuditOutcome::Intent,
                    Some(req_id.0.clone()),
                    self.clock.now_utc(),
                )
                .await?;

            let snap_name = format!(
                "{}-pre-destroy-g{}-{}",
                gate_ctx.instance.cloud_name,
                gate_ctx.instance.resource_generation,
                self.clock.now_utc().timestamp()
            );
            let mut tags = BTreeMap::new();
            tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
            tags.insert("PreDestroy".to_string(), "true".to_string());
            tags.insert(
                "CloudPilotInstanceId".to_string(),
                gate_ctx.instance.id.0.to_string(),
            );

            let snap_res = tokio::time::timeout(
                self.mutation_timeout,
                self.lightsail.create_instance_snapshot(
                    &cloud_ctx,
                    &gate_ctx.instance.cloud_name,
                    &snap_name,
                    &tags,
                ),
            )
            .await;

            match snap_res {
                Ok(Ok(ops)) => {
                    for op in &ops {
                        cloud_operation_ids.push(op.id.clone());
                    }
                    let snap_id = self
                        .d03_repo
                        .record_pre_destroy_snapshot(
                            principal,
                            RecordPreDestroySnapshotInput {
                                tenant_user_id: gate_ctx.instance.tenant_user_id,
                                cloud_account_id: gate_ctx.instance.cloud_account_id,
                                region: gate_ctx.instance.region.clone(),
                                source_instance_id: gate_ctx.instance.id,
                                source_resource_generation: gate_ctx.instance.resource_generation,
                                cloud_name: snap_name.clone(),
                                arn: None,
                                retention_days: Some(30),
                                now: self.clock.now_utc(),
                            },
                        )
                        .await?;
                    pre_destroy_snapshot_id = Some(snap_id);
                    pre_destroy_snapshot_name = Some(snap_name.clone());

                    // Re-verify protection lock / maintenance lock after snapshot completed (`AD-12`).
                    if let Some(recheck_ctx) = self
                        .repo
                        .load_destruction_gate_context(&dc, self.clock.now_utc())
                        .await?
                    {
                        if let Some(recheck_block) = self
                            .evaluate_pre_commit_gates(&dc, &recheck_ctx, self.clock.now_utc())
                            .await?
                        {
                            let next_state = match recheck_block.disposition {
                                GateFailureDisposition::Cancel => DestructionState::Cancelled,
                                GateFailureDisposition::ManualVerification => {
                                    DestructionState::WaitingManualVerification
                                }
                            };
                            let updated = self
                                .repo
                                .transition_state_cas(
                                    principal,
                                    dc.id,
                                    &[DestructionState::SnapshottingPrereq],
                                    next_state,
                                    dc.version,
                                    Some(json!({
                                        "post_snapshot_gate_blocked": recheck_block.reason,
                                        "pre_destroy_snapshot_id": snap_id.0.to_string(),
                                    })),
                                    if next_state == DestructionState::Cancelled {
                                        Some(recheck_block.reason.as_str())
                                    } else {
                                        None
                                    },
                                    Some("auto_destroy.aborted_condition_changed"),
                                    AuditOutcome::Denied,
                                    Some(req_id.0),
                                    self.clock.now_utc(),
                                )
                                .await?;
                            return Ok(CountdownExecutionOutcome {
                                countdown: updated,
                                executed_cloud_delete: false,
                                pre_destroy_snapshot_id,
                                pre_destroy_snapshot_name,
                                cloud_operation_ids,
                                cleanup: DependentCleanupSummary::default(),
                                partial_cleanup_pending: false,
                                reconciled_after_timeout: false,
                                blocked_reason: Some(recheck_block.reason),
                            });
                        }
                    }
                }
                Ok(Err(err)) => {
                    let aborted = self
                        .repo
                        .transition_state_cas(
                            principal,
                            dc.id,
                            &[DestructionState::SnapshottingPrereq],
                            DestructionState::SnapshotFailedAborted,
                            dc.version,
                            Some(json!({ "snapshot_error": err.message })),
                            Some("pre_destroy_snapshot_failed"),
                            Some("auto_destroy.aborted_snapshot_failed"),
                            AuditOutcome::Failed,
                            Some(req_id.0),
                            self.clock.now_utc(),
                        )
                        .await?;
                    if let Some(ref dispatcher) = self.pre_notice_dispatcher {
                        let _ = dispatcher
                            .emit_alert(
                                Some(aborted.tenant_user_id),
                                "destruction.snapshot_failed_aborted",
                                NotificationSeverity::High,
                                "Auto-Destruction Aborted: Pre-Destroy Snapshot Failed",
                                &format!(
                                    "Pre-destroy snapshot failed for {}; destruction aborted: {}",
                                    gate_ctx.instance.cloud_name, err.message
                                ),
                                json!({ "countdown_id": aborted.id.0, "instance_id": aborted.instance_id.0 }),
                                self.clock.now_utc(),
                            )
                            .await;
                    }
                    return Ok(blocked_outcome(aborted, "pre_destroy_snapshot_failed"));
                }
                Err(_) => {
                    let aborted = self
                        .repo
                        .transition_state_cas(
                            principal,
                            dc.id,
                            &[DestructionState::SnapshottingPrereq],
                            DestructionState::SnapshotFailedAborted,
                            dc.version,
                            Some(json!({ "snapshot_error": "pre-destroy snapshot creation timed out" })),
                            Some("pre_destroy_snapshot_timeout"),
                            Some("auto_destroy.aborted_snapshot_failed"),
                            AuditOutcome::Failed,
                            Some(req_id.0),
                            self.clock.now_utc(),
                        )
                        .await?;
                    return Ok(blocked_outcome(aborted, "pre_destroy_snapshot_timeout"));
                }
            }
        }

        // 5. IRREVERSIBLE POINT (`AD-14`): CAS transition -> `Committing` + `action_intent_written = true`.
        let from_commit_state = if dc.snapshot_before_destroy {
            DestructionState::SnapshottingPrereq
        } else {
            DestructionState::PreCommitVerifying
        };
        dc = self
            .repo
            .transition_state_cas(
                principal,
                dc.id,
                &[from_commit_state],
                DestructionState::Committing,
                dc.version,
                Some(json!({
                    "action_intent_written": true,
                    "pre_destroy_snapshot_id": pre_destroy_snapshot_id.map(|s| s.0.to_string()),
                    "pre_destroy_snapshot_name": pre_destroy_snapshot_name,
                })),
                None,
                Some("auto_destroy.committed_intent"),
                AuditOutcome::Intent,
                Some(req_id.0.clone()),
                self.clock.now_utc(),
            )
            .await?;

        // 6. Transition `Committing -> DeletingCloud` (`AD-15`) and invoke single-attempt DeleteInstance.
        dc = self
            .repo
            .transition_state_cas(
                principal,
                dc.id,
                &[DestructionState::Committing],
                DestructionState::DeletingCloud,
                dc.version,
                None,
                None,
                Some("auto_destroy.delete_instance_submitted"),
                AuditOutcome::Intent,
                Some(req_id.0.clone()),
                self.clock.now_utc(),
            )
            .await?;

        let delete_res = tokio::time::timeout(
            self.mutation_timeout,
            self.lightsail
                .delete_instance(&cloud_ctx, &gate_ctx.instance.cloud_name, true),
        )
        .await;

        let mut reconciled_after_timeout = false;
        let aws_request_id: Option<String>;

        match delete_res {
            Ok(Ok(ops)) => {
                for op in &ops {
                    cloud_operation_ids.push(op.id.clone());
                }
                aws_request_id = ops.first().map(|o| o.id.clone());
            }
            Ok(Err(err)) if is_ambiguous_or_timeout_error(&err) => {
                reconciled_after_timeout = true;
                aws_request_id = err.aws_request_id.clone();
                dc = self
                    .repo
                    .transition_state_cas(
                        principal,
                        dc.id,
                        &[DestructionState::DeletingCloud],
                        DestructionState::UnknownOutcomeReconciling,
                        dc.version,
                        Some(json!({
                            "delete_error": err.message,
                            "aws_request_id": aws_request_id,
                            "reconciliation_required": true,
                        })),
                        None,
                        Some("auto_destroy.unknown_outcome_reconciling"),
                        AuditOutcome::UnknownOutcome,
                        Some(req_id.0.clone()),
                        self.clock.now_utc(),
                    )
                    .await?;

                match self
                    .reconcile_unknown_record_in_place(
                        principal,
                        &cloud_ctx,
                        &gate_ctx.instance,
                        &mut dc,
                        &req_id,
                    )
                    .await
                {
                    Ok(rec_ops) => {
                        cloud_operation_ids.extend(rec_ops);
                    }
                    Err(rec_err) => {
                        return Ok(CountdownExecutionOutcome {
                            countdown: dc,
                            executed_cloud_delete: false,
                            pre_destroy_snapshot_id,
                            pre_destroy_snapshot_name,
                            cloud_operation_ids,
                            cleanup: DependentCleanupSummary::default(),
                            partial_cleanup_pending: false,
                            reconciled_after_timeout: true,
                            blocked_reason: Some(rec_err.message),
                        });
                    }
                }
            }
            Err(_) => {
                reconciled_after_timeout = true;
                aws_request_id = None;
                dc = self
                    .repo
                    .transition_state_cas(
                        principal,
                        dc.id,
                        &[DestructionState::DeletingCloud],
                        DestructionState::UnknownOutcomeReconciling,
                        dc.version,
                        Some(json!({
                            "delete_error": "DeleteInstance call exceeded mutation_timeout",
                            "reconciliation_required": true,
                        })),
                        None,
                        Some("auto_destroy.unknown_outcome_reconciling"),
                        AuditOutcome::UnknownOutcome,
                        Some(req_id.0.clone()),
                        self.clock.now_utc(),
                    )
                    .await?;

                match self
                    .reconcile_unknown_record_in_place(
                        principal,
                        &cloud_ctx,
                        &gate_ctx.instance,
                        &mut dc,
                        &req_id,
                    )
                    .await
                {
                    Ok(rec_ops) => {
                        cloud_operation_ids.extend(rec_ops);
                    }
                    Err(rec_err) => {
                        return Ok(CountdownExecutionOutcome {
                            countdown: dc,
                            executed_cloud_delete: false,
                            pre_destroy_snapshot_id,
                            pre_destroy_snapshot_name,
                            cloud_operation_ids,
                            cleanup: DependentCleanupSummary::default(),
                            partial_cleanup_pending: false,
                            reconciled_after_timeout: true,
                            blocked_reason: Some(rec_err.message),
                        });
                    }
                }
            }
            Ok(Err(err)) => {
                let paused = self
                    .repo
                    .transition_state_cas(
                        principal,
                        dc.id,
                        &[DestructionState::DeletingCloud],
                        DestructionState::WaitingManualVerification,
                        dc.version,
                        Some(json!({ "delete_error": err.message })),
                        None,
                        Some("auto_destroy.paused_manual_verification"),
                        AuditOutcome::Failed,
                        Some(req_id.0),
                        self.clock.now_utc(),
                    )
                    .await?;
                return Ok(CountdownExecutionOutcome {
                    countdown: paused,
                    executed_cloud_delete: false,
                    pre_destroy_snapshot_id,
                    pre_destroy_snapshot_name,
                    cloud_operation_ids,
                    cleanup: DependentCleanupSummary::default(),
                    partial_cleanup_pending: false,
                    reconciled_after_timeout: false,
                    blocked_reason: Some(err.message),
                });
            }
        }

        // 7. Cloud instance confirmed deleted -> `CleaningUpDependents` (`AD-16`).
        let from_del_state = if reconciled_after_timeout {
            DestructionState::UnknownOutcomeReconciling
        } else {
            DestructionState::DeletingCloud
        };
        dc = self
            .repo
            .transition_state_cas(
                principal,
                dc.id,
                &[from_del_state],
                DestructionState::CleaningUpDependents,
                dc.version,
                Some(json!({
                    "cloud_operation_ids": cloud_operation_ids,
                    "reconciled_after_timeout": reconciled_after_timeout,
                })),
                None,
                Some("auto_destroy.cloud_instance_deleted"),
                AuditOutcome::Succeeded,
                Some(req_id.0.clone()),
                self.clock.now_utc(),
            )
            .await?;

        // 8. Independent dependent cleanup (`AD-20`) + D03 tombstone finalization.
        let precheck_opt = self
            .d03_repo
            .load_destruction_precheck(principal, gate_ctx.instance.id, self.clock.now_utc())
            .await?;
        let cleanup = if let Some(ref precheck) = precheck_opt {
            self.run_dependent_cleanup(principal, &cloud_ctx, precheck)
                .await
        } else {
            DependentCleanupSummary::default()
        };

        let d03_actor = d03_effective_principal(principal, dc.tenant_user_id);
        let _tombstoned = self
            .d03_repo
            .finalize_instance_tombstone(
                &d03_actor,
                FinalizeTombstoneInput {
                    instance_id: gate_ctx.instance.id,
                    expected_generation: gate_ctx.instance.resource_generation,
                    reason: format!("auto_destroyed_by_d30:{:?}", dc.trigger_path),
                    decrement_quota_slot: true,
                    request_id: Some(req_id.0.clone()),
                    aws_request_id,
                    now: self.clock.now_utc(),
                },
            )
            .await?;

        let partial_cleanup_pending = !cleanup.failed_steps.is_empty();
        let next_state = if partial_cleanup_pending {
            DestructionState::CleaningUpDependents
        } else {
            DestructionState::Completed
        };
        dc = self
            .repo
            .transition_state_cas(
                principal,
                dc.id,
                &[DestructionState::CleaningUpDependents],
                next_state,
                dc.version,
                Some(json!({
                    "cleanup_summary": cleanup,
                    "failed_cleanup_steps": cleanup.failed_steps,
                    "partial_cleanup_pending": partial_cleanup_pending,
                })),
                None,
                Some(if partial_cleanup_pending {
                    "auto_destroy.cleanup_partial_pending"
                } else {
                    "auto_destroy.destroyed_and_cleaned"
                }),
                AuditOutcome::Succeeded,
                Some(req_id.0),
                self.clock.now_utc(),
            )
            .await?;

        if let Some(ref dispatcher) = self.pre_notice_dispatcher {
            let _ = dispatcher
                .emit_alert(
                    Some(dc.tenant_user_id),
                    "destruction.completed",
                    NotificationSeverity::Info,
                    "Auto-Destruction Completed",
                    &format!(
                        "Instance {} (generation {}) has been destroyed.",
                        gate_ctx.instance.cloud_name, gate_ctx.instance.resource_generation
                    ),
                    json!({
                        "countdown_id": dc.id.0,
                        "instance_id": dc.instance_id.0,
                        "partial_cleanup_pending": partial_cleanup_pending,
                    }),
                    self.clock.now_utc(),
                )
                .await;
        }

        Ok(CountdownExecutionOutcome {
            countdown: dc,
            executed_cloud_delete: true,
            pre_destroy_snapshot_id,
            pre_destroy_snapshot_name,
            cloud_operation_ids,
            cleanup,
            partial_cleanup_pending,
            reconciled_after_timeout,
            blocked_reason: None,
        })
    }

    /// Reconcile an `UnknownOutcomeReconciling` countdown via read-only AWS `GetOperationsForResource` + `GetInstance` (`AD-19`, `AD-22`).
    pub async fn reconcile_unknown_countdown(
        &self,
        principal: &AuthPrincipal,
        countdown_id: DestructionCountdownId,
        request_id: Option<String>,
    ) -> CoreResult<DestructionCountdownRecord> {
        let now = self.clock.now_utc();
        let req_id = RequestId(
            request_id.unwrap_or_else(|| format!("req_d30_rec_{}", Uuid::new_v4().simple())),
        );
        let mut dc = self
            .repo
            .get_countdown_system(countdown_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(ErrorCode::NotFound, "Destruction countdown not found")
            })?;
        if dc.status != DestructionState::UnknownOutcomeReconciling {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "countdown is not in unknown_outcome_reconciling",
            ));
        }

        let gate_ctx = self
            .repo
            .load_destruction_gate_context(&dc, now)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Target instance not found"))?;
        let cloud_ctx = build_cloud_call_ctx(&gate_ctx, &req_id);

        match self
            .reconcile_unknown_record_in_place(
                principal,
                &cloud_ctx,
                &gate_ctx.instance,
                &mut dc,
                &req_id,
            )
            .await
        {
            Ok(ops) => {
                dc = self
                    .repo
                    .transition_state_cas(
                        principal,
                        dc.id,
                        &[DestructionState::UnknownOutcomeReconciling],
                        DestructionState::CleaningUpDependents,
                        dc.version,
                        Some(json!({
                            "cloud_operation_ids": ops,
                            "reconciled_after_timeout": true,
                        })),
                        None,
                        Some("auto_destroy.cloud_instance_deleted"),
                        AuditOutcome::Succeeded,
                        Some(req_id.0.clone()),
                        self.clock.now_utc(),
                    )
                    .await?;
                let d03_actor = d03_effective_principal(principal, dc.tenant_user_id);
                let _ = self
                    .d03_repo
                    .finalize_instance_tombstone(
                        &d03_actor,
                        FinalizeTombstoneInput {
                            instance_id: gate_ctx.instance.id,
                            expected_generation: gate_ctx.instance.resource_generation,
                            reason: "reconciled_auto_destroyed".to_string(),
                            decrement_quota_slot: true,
                            request_id: Some(req_id.0.clone()),
                            aws_request_id: None,
                            now: self.clock.now_utc(),
                        },
                    )
                    .await?;
                dc = self
                    .repo
                    .transition_state_cas(
                        principal,
                        dc.id,
                        &[DestructionState::CleaningUpDependents],
                        DestructionState::Completed,
                        dc.version,
                        None,
                        None,
                        Some("auto_destroy.destroyed_and_cleaned"),
                        AuditOutcome::Succeeded,
                        Some(req_id.0),
                        self.clock.now_utc(),
                    )
                    .await?;
                Ok(dc)
            }
            Err(_) => Ok(dc),
        }
    }

    async fn reconcile_unknown_record_in_place(
        &self,
        principal: &AuthPrincipal,
        cloud_ctx: &CloudCallContext,
        instance: &InstanceEntity,
        dc: &mut DestructionCountdownRecord,
        req_id: &RequestId,
    ) -> CoreResult<Vec<String>> {
        let ops_res = self
            .lightsail
            .get_operations_for_resource(cloud_ctx, &instance.cloud_name)
            .await;
        let inst_res = self
            .lightsail
            .get_instance(cloud_ctx, &instance.cloud_name)
            .await;

        let op_ids: Vec<String> = ops_res
            .as_ref()
            .map(|ops| {
                ops.iter()
                    .filter(|o| o.operation_type == "DeleteInstance")
                    .map(|o| o.id.clone())
                    .collect()
            })
            .unwrap_or_default();

        match inst_res {
            Ok(None) => Ok(op_ids),
            Ok(Some(cloud_inst)) if matches!(cloud_inst.state, InstancePowerState::Deleted) => {
                Ok(op_ids)
            }
            Ok(Some(cloud_inst)) => {
                *dc = self
                    .repo
                    .transition_state_cas(
                        principal,
                        dc.id,
                        &[DestructionState::UnknownOutcomeReconciling],
                        DestructionState::WaitingManualVerification,
                        dc.version,
                        Some(json!({
                            "reconciled_cloud_state": format!("{:?}", cloud_inst.state),
                            "reconciled_arn": cloud_inst.arn,
                        })),
                        None,
                        Some("auto_destroy.reconciled_still_exists_or_unknown"),
                        AuditOutcome::Failed,
                        Some(req_id.0.clone()),
                        self.clock.now_utc(),
                    )
                    .await?;
                Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "cloud instance '{}' still exists after DeleteInstance timeout (state {:?})",
                        instance.cloud_name, cloud_inst.state
                    ),
                ))
            }
            Err(err) => {
                if err.code == ErrorCode::ProviderAccessDenied {
                    *dc = self
                        .repo
                        .transition_state_cas(
                            principal,
                            dc.id,
                            &[DestructionState::UnknownOutcomeReconciling],
                            DestructionState::WaitingManualVerification,
                            dc.version,
                            Some(json!({ "reconciliation_error": err.message })),
                            None,
                            Some("auto_destroy.reconciled_still_exists_or_unknown"),
                            AuditOutcome::UnknownOutcome,
                            Some(req_id.0.clone()),
                            self.clock.now_utc(),
                        )
                        .await?;
                }
                Err(CoreError::new(
                    ErrorCode::UnknownOutcome,
                    format!(
                        "unable to verify DeleteInstance outcome via read-only reconciliation: {}",
                        err.message
                    ),
                ))
            }
        }
    }

    async fn evaluate_pre_commit_gates(
        &self,
        dc: &DestructionCountdownRecord,
        ctx: &DestructionGateContext,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<GateFailure>> {
        if ctx.instance.deleted_at.is_some()
            || ctx.instance.lifecycle_state == InstanceLifecycleState::Deleted
        {
            return Ok(Some(GateFailure::cancel("instance_already_deleted")));
        }
        if ctx.instance.resource_generation != dc.resource_generation {
            return Ok(Some(GateFailure::cancel("resource_generation_changed")));
        }
        if ctx.instance.destroy_protected {
            return Ok(Some(GateFailure::cancel("protection_locked")));
        }
        if !ctx.instance.auto_destroy_authorized {
            return Ok(Some(GateFailure::cancel("auto_destroy_not_authorized")));
        }
        if !ctx.active_maintenance_locks.is_empty() || ctx.instance.manual_lock {
            return Ok(Some(GateFailure::manual("maintenance_lock_active")));
        }
        if ctx.owner_user_status != Some(UserStatus::Active) {
            return Ok(Some(GateFailure::cancel("owner_user_inactive_or_revoked")));
        }
        if !ctx.can_destroy_quota && ctx.owner_role != Some(Role::SuperAdmin) {
            return Ok(Some(GateFailure::cancel("quota_forbids_destroy")));
        }
        if !ctx.cloud_account_enabled || ctx.cloud_credential_id.is_none() {
            return Ok(Some(GateFailure::cancel(
                "cloud_account_or_credential_unavailable",
            )));
        }
        if ctx.has_unknown_job {
            return Ok(Some(GateFailure::manual("unknown_outcome_job_pending")));
        }
        if !dc.notice_accepted
            || dc
                .notice_receipt_id
                .as_deref()
                .is_none_or(|r| r.trim().is_empty())
        {
            return Ok(Some(GateFailure::manual("pre_notice_receipt_missing")));
        }

        match dc.trigger_path {
            DestructionTriggerPath::TrafficThreshold | DestructionTriggerPath::PostStopDelay => {
                if ctx.traffic_rule_enabled == Some(false) {
                    return Ok(Some(GateFailure::cancel("traffic_rule_disabled")));
                }
                if let Some(rule_ver) = ctx.traffic_rule_version {
                    if rule_ver != dc.policy_version {
                        return Ok(Some(GateFailure::cancel("traffic_policy_version_changed")));
                    }
                }
                if ctx.traffic_scope_type == Some(TrafficScopeType::SharedPool) {
                    if !ctx.pool_grant_authorized {
                        return Ok(Some(GateFailure::manual("pool_auto_destroy_grant_missing")));
                    }
                    if let Err(err) = self.verify_pool_ledger_complete(&ctx.instance, now).await {
                        return Ok(Some(GateFailure::manual(&err.message)));
                    }
                }
                if dc.trigger_path == DestructionTriggerPath::PostStopDelay {
                    if ctx.instance.power_state == InstancePowerState::Running {
                        return Ok(Some(GateFailure::cancel("post_stop_instance_restarted")));
                    }
                    if let Some(sealed_month) = dc
                        .evidence_payload
                        .get("sealed_billing_cycle")
                        .and_then(Value::as_str)
                        .and_then(|s| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
                    {
                        let current_month = billing_period_bounds(now).start_utc.date_naive();
                        if sealed_month != current_month {
                            return Ok(Some(GateFailure::cancel(
                                "post_stop_billing_cycle_changed",
                            )));
                        }
                    }
                }
            }
            DestructionTriggerPath::PureExpiry => {
                // Exempt from traffic/billing-cycle checks (`NET-03` §7), but enforces schedule_version & pause state.
                if ctx.schedule_is_paused == Some(true) {
                    return Ok(Some(GateFailure::cancel("expiry_schedule_paused")));
                }
                if let Some(sched_ver) = ctx.schedule_version {
                    if sched_ver != dc.schedule_version {
                        return Ok(Some(GateFailure::cancel("schedule_version_changed")));
                    }
                }
            }
        }

        Ok(None)
    }

    async fn verify_pool_ledger_complete(
        &self,
        instance: &InstanceEntity,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let Some(ref group_key) = instance.equivalence_group_key else {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "shared_pool_ledger_incomplete_or_missing",
            ));
        };
        let month = billing_period_bounds(now).start_utc.date_naive();
        let Some((comp_str, is_quota_known)) = self
            .repo
            .get_pool_ledger_completeness(
                instance.cloud_account_id,
                &instance.region,
                group_key,
                month,
            )
            .await?
        else {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "shared_pool_ledger_missing",
            ));
        };
        let completeness = PoolLedgerCompleteness::parse(&comp_str)?;
        if !completeness.can_trigger_auto_destroy() || !is_quota_known {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "shared_pool_ledger_incomplete_or_estimated",
            ));
        }
        Ok(())
    }

    async fn verify_cloud_identity_before_commit(
        &self,
        cloud_ctx: &CloudCallContext,
        instance: &InstanceEntity,
    ) -> CoreResult<()> {
        let cloud_opt = self
            .lightsail
            .get_instance(cloud_ctx, &instance.cloud_name)
            .await?;
        let Some(cloud_inst) = cloud_opt else {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "cloud instance '{}' not found during pre-commit identity check",
                    instance.cloud_name
                ),
            ));
        };
        if let Some(ref db_arn) = instance.arn {
            if cloud_inst.arn != *db_arn {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "cloud instance ARN mismatch for '{}': expected '{}', found '{}'",
                        instance.cloud_name, db_arn, cloud_inst.arn
                    ),
                ));
            }
        }
        if cloud_inst.region != instance.region {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cloud instance region mismatch during pre-commit identity check",
            ));
        }
        if let Some(db_created_at) = instance.cloud_created_at {
            if (cloud_inst.created_at - db_created_at).num_seconds().abs() > 2 {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "cloud instance creation timestamp mismatch; possible external replacement",
                ));
            }
        }
        if let Some(tag_id) = cloud_inst.tags.get("CloudPilotInstanceId") {
            if *tag_id != instance.id.0.to_string() {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "cloud instance managed tag CloudPilotInstanceId mismatch",
                ));
            }
        }
        Ok(())
    }

    async fn run_dependent_cleanup(
        &self,
        principal: &AuthPrincipal,
        cloud_ctx: &CloudCallContext,
        precheck: &DestructionPrecheckRecord,
    ) -> DependentCleanupSummary {
        let now = self.clock.now_utc();
        let mut summary = DependentCleanupSummary::default();

        for sip in &precheck.static_ips {
            if let Err(err) = self
                .lightsail
                .detach_static_ip(cloud_ctx, &sip.cloud_name)
                .await
            {
                summary.failed_steps.push(CleanupStepFailure {
                    step: "static_ip".to_string(),
                    target_id: sip.id.0.to_string(),
                    error_code: err.code.as_str().to_string(),
                    message: err.message,
                });
                continue;
            }
            let _ = self
                .d03_repo
                .mark_static_ip_detached_or_released(principal, sip.id, false, now)
                .await;
            summary.static_ips_detached.push(sip.id);
        }

        let mut cleaned_disks: HashSet<DiskId> = HashSet::new();
        for disk in &precheck.attached_disks {
            if cleaned_disks.contains(&disk.id) {
                continue;
            }
            cleaned_disks.insert(disk.id);
            if let Some(ref hook) = self.disk_hook {
                if let Err(err) = hook
                    .cleanup_disk(cloud_ctx, &precheck.instance.cloud_name, disk, false)
                    .await
                {
                    summary.failed_steps.push(CleanupStepFailure {
                        step: "disk".to_string(),
                        target_id: disk.id.0.to_string(),
                        error_code: err.code.as_str().to_string(),
                        message: err.message,
                    });
                    continue;
                }
            }
            if let Err(err) = self
                .d03_repo
                .mark_disk_detached_or_deleted(principal, disk.id, false, now)
                .await
            {
                summary.failed_steps.push(CleanupStepFailure {
                    step: "disk".to_string(),
                    target_id: disk.id.0.to_string(),
                    error_code: err.code.as_str().to_string(),
                    message: err.message,
                });
            } else {
                summary.disks_cleaned.push(disk.id);
            }
        }

        for binding in &precheck.dns_bindings {
            if !binding.withdraw_on_stop_or_delete {
                continue;
            }
            if let Some(ref hook) = self.dns_hook {
                if let Err(err) = hook.withdraw_binding(cloud_ctx, binding).await {
                    let _ = self
                        .d03_repo
                        .mark_dns_binding_failed(principal, binding.id, &err.message, now)
                        .await;
                    summary.failed_steps.push(CleanupStepFailure {
                        step: "dns".to_string(),
                        target_id: binding.id.0.to_string(),
                        error_code: err.code.as_str().to_string(),
                        message: err.message,
                    });
                    continue;
                }
            }
            match self
                .d03_repo
                .mark_dns_bindings_withdrawn(
                    principal,
                    precheck.instance.id,
                    Some(&[binding.id]),
                    now,
                )
                .await
            {
                Ok(cnt) => summary.dns_withdrawn_count += cnt,
                Err(err) => summary.failed_steps.push(CleanupStepFailure {
                    step: "dns".to_string(),
                    target_id: binding.id.0.to_string(),
                    error_code: err.code.as_str().to_string(),
                    message: err.message,
                }),
            }
        }

        summary
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GateFailureDisposition {
    Cancel,
    ManualVerification,
}

struct GateFailure {
    disposition: GateFailureDisposition,
    reason: String,
}

impl GateFailure {
    fn cancel(reason: &str) -> Self {
        Self {
            disposition: GateFailureDisposition::Cancel,
            reason: reason.to_string(),
        }
    }

    fn manual(reason: &str) -> Self {
        Self {
            disposition: GateFailureDisposition::ManualVerification,
            reason: reason.to_string(),
        }
    }
}

fn blocked_outcome(
    countdown: DestructionCountdownRecord,
    reason: &str,
) -> CountdownExecutionOutcome {
    CountdownExecutionOutcome {
        countdown,
        executed_cloud_delete: false,
        pre_destroy_snapshot_id: None,
        pre_destroy_snapshot_name: None,
        cloud_operation_ids: Vec::new(),
        cleanup: DependentCleanupSummary::default(),
        partial_cleanup_pending: false,
        reconciled_after_timeout: false,
        blocked_reason: Some(reason.to_string()),
    }
}

fn build_cloud_call_ctx(ctx: &DestructionGateContext, request_id: &RequestId) -> CloudCallContext {
    let cred_id = ctx
        .cloud_credential_id
        .unwrap_or_else(|| CredentialId(Uuid::nil()));
    let cred_ver = ctx.cloud_credential_version.unwrap_or(1);
    CloudCallContext {
        account_id: ctx.instance.cloud_account_id,
        aws_account_id: ctx.instance.aws_account_id.clone(),
        region: ctx.instance.region.clone(),
        credential_id: cred_id,
        credential_version: cred_ver,
        request_id: request_id.clone(),
    }
}

fn is_ambiguous_or_timeout_error(err: &CoreError) -> bool {
    matches!(
        err.code,
        ErrorCode::ProviderTimeout
            | ErrorCode::ProviderThrottled
            | ErrorCode::UnknownOutcome
            | ErrorCode::InternalError
    )
}

fn d03_effective_principal(principal: &AuthPrincipal, owner_id: UserId) -> AuthPrincipal {
    if principal.user_id.0.is_nil() {
        let mut p = principal.clone();
        p.user_id = owner_id;
        p
    } else {
        principal.clone()
    }
}

#[must_use]
pub fn system_scheduler_principal() -> AuthPrincipal {
    AuthPrincipal {
        user_id: UserId::from_uuid(Uuid::nil()),
        external_id: Uuid::nil(),
        username: "cp_scheduler".to_string(),
        role: Role::SuperAdmin,
        status: UserStatus::Active,
        identity_type: AuthIdentityType::Scheduler,
        token_version: 0,
        last_reauth_at: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        session_id: None,
        mfa_verified: true,
    }
}

pub fn _check_policy_contract(_state: DestructionState) {}
