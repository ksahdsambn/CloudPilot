//! Task D33: Notification outbox worker coordination, channel decryption,
//! pre-send recipient authorization, delivery receipt persistence, and
//! Forced-RLS tenant event-feed queries for SSE `Last-Event-ID` catch-up.

use crate::db::{begin_rls_tx, begin_worker_tx};
use crate::repos::c08::{
    C08Repo, EgressAllowlistRow, EnqueueOutboxInput, NotificationOutboxRow, OutboxEnqueueOutcome,
};
use crate::repos::d16::{
    status_from_db_str, D16Repo, NotificationChannelRecord, NotificationRoutingCandidate,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AuthPrincipal, CoreError, CoreResult, ErrorCode, EventId, NotificationChannelId,
    NotificationOutboxId, NotificationSeverity, Role, SecretCipher, SseEventEnvelope, SseEventType,
    UserId,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use std::collections::HashSet;
use std::net::IpAddr;
use uuid::Uuid;

/// Default replay window for Forced-RLS database SSE catch-up (15 minutes).
pub const DEFAULT_SSE_REPLAY_WINDOW_SECS: i64 = 900;

/// Maximum backoff cap for retryable outbox deliveries (1 hour).
pub const MAX_OUTBOX_BACKOFF_SECS: i64 = 3600;

/// Claimed outbox item paired with its loaded channel record and decrypted secrets.
#[derive(Clone, Debug)]
pub struct ClaimedOutboxWithChannel {
    pub outbox: NotificationOutboxRow,
    pub channel: NotificationChannelRecord,
    pub decrypted_secrets: CoreResult<Value>,
}

/// Summary counts of `notification_outbox` rows for worker status reporting.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxQueueStats {
    pub pending: i64,
    pub sending: i64,
    pub accepted: i64,
    pub delivered: i64,
    pub failed: i64,
    pub suppressed: i64,
}

/// Principal visibility scope resolved under Forced RLS in PostgreSQL.
#[derive(Clone, Debug)]
pub struct PrincipalVisibilityScope {
    pub principal: AuthPrincipal,
    pub user_active: bool,
    pub token_active: bool,
    pub granted_account_ids: HashSet<AccountId>,
}

impl PrincipalVisibilityScope {
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.user_active && self.token_active
    }
}

/// Query parameters for Forced-RLS tenant event-feed catch-up (`Last-Event-ID`).
#[derive(Clone, Debug)]
pub struct TenantEventFeedQuery<'a> {
    pub after_event_id: Option<EventId>,
    pub invalid_cursor: bool,
    pub topics: &'a [String],
    pub replay_window_secs: i64,
    pub limit: i64,
    pub now: DateTime<Utc>,
}

/// Result of a Forced-RLS tenant event-feed catch-up query (`Last-Event-ID`).
#[derive(Clone, Debug)]
pub enum TenantEventFeedResult {
    Events {
        events: Vec<SseEventEnvelope>,
        has_more: bool,
    },
    ResyncRequired {
        reason: String,
        suggested_endpoints: Vec<String>,
    },
}

/// Delivery audit record written by the outbox worker.
#[derive(Clone, Debug)]
pub struct DeliveryAuditInput<'a> {
    pub beneficiary_user_id: Option<UserId>,
    pub channel_id: NotificationChannelId,
    pub outbox_id: NotificationOutboxId,
    pub event_type: &'a str,
    pub outcome: &'a str,
    pub attempt_count: i32,
    pub error_code: Option<&'a str>,
    pub details: Value,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct D33Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D33Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            system_pool: None,
        }
    }

    #[must_use]
    pub fn with_system_pool(mut self, system_pool: PgPool) -> Self {
        self.system_pool = Some(system_pool);
        self
    }

    #[must_use]
    pub fn with_pools(app_pool: PgPool, system_pool: PgPool) -> Self {
        Self {
            pool: app_pool,
            system_pool: Some(system_pool),
        }
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn system_pool(&self) -> &PgPool {
        self.system_pool.as_ref().unwrap_or(&self.pool)
    }

    #[must_use]
    pub fn d16(&self) -> D16Repo {
        D16Repo::new(self.pool.clone()).with_system_pool(self.system_pool().clone())
    }

    #[must_use]
    pub fn c08(&self) -> C08Repo {
        C08Repo::new(self.system_pool().clone())
    }

    // ========================================================================
    // Worker Outbox Claim (`SKIP LOCKED`), Channel Decryption & Lease Reaping
    // ========================================================================

    /// Claim up to `limit` due outbox rows via `begin_worker_tx` (`FOR UPDATE SKIP LOCKED`),
    /// load their channel configs, and decrypt `encrypted_secrets` via `D16Repo`.
    pub async fn claim_pending_outbox_with_decrypted_channels(
        &self,
        limit: i64,
        now: DateTime<Utc>,
        lease_duration_secs: i64,
        cipher: &dyn SecretCipher,
    ) -> CoreResult<Vec<ClaimedOutboxWithChannel>> {
        let claimed = self
            .d16()
            .claim_pending_with_channels(limit, now, lease_duration_secs)
            .await?;

        let mut out = Vec::with_capacity(claimed.len());
        for record in claimed {
            let decrypted_secrets = D16Repo::decrypt_channel_secrets(&record.channel, cipher);
            out.push(ClaimedOutboxWithChannel {
                outbox: record.outbox,
                channel: record.channel,
                decrypted_secrets,
            });
        }
        Ok(out)
    }

    /// Decrypt secrets for an already-loaded [`NotificationChannelRecord`] via `D16Repo`.
    pub fn decrypt_channel_secrets(
        &self,
        channel: &NotificationChannelRecord,
        cipher: &dyn SecretCipher,
    ) -> CoreResult<Value> {
        D16Repo::decrypt_channel_secrets(channel, cipher)
    }

    /// Reap stale `'sending'` outbox items whose worker lease expired after reaching `max_attempts`.
    pub async fn reap_exhausted_sending_leases(
        &self,
        now: DateTime<Utc>,
    ) -> CoreResult<Vec<NotificationOutboxRow>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            "WITH stale AS (
                SELECT id
                FROM notification_outbox
                WHERE status = 'sending'
                  AND next_attempt_at <= $1
                  AND attempt_count >= max_attempts
                FOR UPDATE SKIP LOCKED
             )
             UPDATE notification_outbox o
             SET status = 'failed',
                 last_error = COALESCE(o.last_error, 'worker claim lease expired after max_attempts')
             FROM stale
             WHERE o.id = stale.id
             RETURNING o.id, o.tenant_user_id, o.channel_id, o.event_id, o.event_type, o.severity,
                       o.dedupe_key, o.payload_redacted, o.status, o.attempt_count, o.max_attempts,
                       o.next_attempt_at, o.provider_receipt_id, o.last_error, o.created_at, o.sent_at",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        rows.iter().map(row_to_outbox).collect()
    }

    /// Fetch egress allowlist entries under worker scope (`cp_system`) for `C08` `PolicyEgressValidator`.
    pub async fn list_egress_allowlist_entries(&self) -> CoreResult<Vec<EgressAllowlistRow>> {
        self.c08().list_allowlist_for_worker().await
    }

    /// Fetch raw egress allowlist tuples via `D16Repo`.
    pub async fn list_egress_allowlist_tuples(&self) -> CoreResult<Vec<(IpNet, String, String)>> {
        self.d16().list_egress_allowlist_entries().await
    }

    // ========================================================================
    // Routing, Subscription Lookup & Pre-Send Recipient Authorization
    // ========================================================================

    pub async fn list_routing_candidates_worker(
        &self,
        tenant_user_id: Option<UserId>,
        include_system_fault: bool,
    ) -> CoreResult<Vec<NotificationRoutingCandidate>> {
        self.d16()
            .list_routing_candidates_worker(tenant_user_id, include_system_fault)
            .await
    }

    /// Re-verify channel state, user status, subscription match, instance ownership, and
    /// account grant status immediately before external delivery (`MSG-01`).
    pub async fn check_recipient_authorized_worker(
        &self,
        channel_id: NotificationChannelId,
        event_type: &str,
        severity: NotificationSeverity,
        outbox_tenant_user_id: Option<UserId>,
        payload_redacted: &Value,
    ) -> CoreResult<bool> {
        let base_ok = self
            .d16()
            .check_recipient_authorized_worker(
                channel_id,
                event_type,
                outbox_tenant_user_id,
                payload_redacted,
            )
            .await?;
        if !base_ok {
            return Ok(false);
        }

        let mut tx = begin_worker_tx(self.system_pool()).await?;

        let ch_row = sqlx::query(
            "SELECT tenant_user_id, scope
             FROM notification_channels
             WHERE id = $1",
        )
        .bind(channel_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(ch) = ch_row else {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(false);
        };
        let scope: String = ch.try_get("scope").map_err(map_db_err)?;
        let owner_uid: Option<Uuid> = ch.try_get("tenant_user_id").map_err(map_db_err)?;

        if scope == "system_fault" {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(true);
        }

        let Some(owner_uid) = owner_uid else {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(false);
        };

        // Enforce subscription min_severity when subscriptions are configured on the channel
        if !matches!(event_type, "notification.test" | "digest.daily_summary") {
            let sub_rows = sqlx::query(
                "SELECT event_type, min_severity, is_enabled
                 FROM notification_subscriptions
                 WHERE channel_id = $1",
            )
            .bind(channel_id.0)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_db_err)?;

            if !sub_rows.is_empty() {
                let mut matched = false;
                for sr in sub_rows {
                    let enabled: bool = sr.try_get("is_enabled").map_err(map_db_err)?;
                    let pat: String = sr.try_get("event_type").map_err(map_db_err)?;
                    let min_sev_str: String = sr.try_get("min_severity").map_err(map_db_err)?;
                    let min_sev = severity_from_db_str(&min_sev_str)?;
                    if enabled
                        && severity >= min_sev
                        && subscription_pattern_matches(&pat, event_type)
                    {
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    tx.commit().await.map_err(map_db_err)?;
                    return Ok(false);
                }
            }
        }

        // If account-scoped event (without an instance_id), verify active account grant
        let has_instance_ref = payload_redacted
            .get("resource")
            .and_then(|r| r.get("instance_id").or_else(|| r.get("id")))
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
            .is_some();

        if !has_instance_ref {
            if let Some(acc_str) = payload_redacted
                .get("resource")
                .and_then(|r| r.get("cloud_account_id").or_else(|| r.get("account_id")))
                .and_then(Value::as_str)
            {
                if let Ok(acc_uuid) = Uuid::parse_str(acc_str) {
                    let is_super_admin: bool =
                        sqlx::query_scalar("SELECT role = 'super_admin' FROM users WHERE id = $1")
                            .bind(owner_uid)
                            .fetch_optional(&mut *tx)
                            .await
                            .map_err(map_db_err)?
                            .unwrap_or(false);

                    if !is_super_admin {
                        let has_grant: bool = sqlx::query_scalar(
                            "SELECT EXISTS(
                                SELECT 1 FROM user_account_grants
                                WHERE cloud_account_id = $1
                                  AND tenant_user_id = $2
                                  AND status = 'active'
                                  AND (expires_at IS NULL OR expires_at > now())
                             )",
                        )
                        .bind(acc_uuid)
                        .bind(owner_uid)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(map_db_err)?;

                        if !has_grant {
                            tx.commit().await.map_err(map_db_err)?;
                            return Ok(false);
                        }
                    }
                }
            }
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(true)
    }

    // ========================================================================
    // Outbox Enqueue, Quiet Hours Deferral, Digest Flush & Receipt Recording
    // ========================================================================

    pub async fn enqueue_outbox_worker(
        &self,
        input: &EnqueueOutboxInput,
    ) -> CoreResult<OutboxEnqueueOutcome> {
        self.d16().enqueue_outbox_worker(input).await
    }

    pub async fn buffer_digest_event(
        &self,
        input: &EnqueueOutboxInput,
    ) -> CoreResult<OutboxEnqueueOutcome> {
        self.d16().buffer_digest_event(input).await
    }

    pub async fn flush_due_digests(
        &self,
        now: DateTime<Utc>,
        force_all: bool,
    ) -> CoreResult<Vec<NotificationOutboxId>> {
        self.d16().flush_due_digests(now, force_all).await
    }

    pub async fn mark_outbox_accepted(
        &self,
        id: NotificationOutboxId,
        provider_receipt_id: Option<&str>,
        accepted_at: DateTime<Utc>,
    ) -> CoreResult<NotificationOutboxRow> {
        self.c08()
            .mark_outbox_accepted(id, provider_receipt_id, accepted_at)
            .await
    }

    pub async fn mark_outbox_delivered(
        &self,
        id: NotificationOutboxId,
        provider_receipt_id: Option<&str>,
        delivered_at: DateTime<Utc>,
    ) -> CoreResult<NotificationOutboxRow> {
        self.c08()
            .mark_outbox_delivered(id, provider_receipt_id, delivered_at)
            .await
    }

    pub async fn mark_outbox_suppressed(
        &self,
        id: NotificationOutboxId,
        reason: &str,
    ) -> CoreResult<NotificationOutboxRow> {
        self.c08().mark_outbox_suppressed(id, reason).await
    }

    /// Record a failed attempt, computing bounded backoff (`Retry-After` override or exponential)
    /// via `now` (never sleeping) or transitioning to terminal `'failed'`.
    pub async fn mark_outbox_retry_or_failed_with_delay(
        &self,
        id: NotificationOutboxId,
        error_message: &str,
        retryable: bool,
        now: DateTime<Utc>,
        base_backoff_secs: i64,
        retry_after_secs: Option<i64>,
    ) -> CoreResult<NotificationOutboxRow> {
        if let Some(explicit_delay) = retry_after_secs.filter(|&s| s > 0) {
            let sanitized_err = truncate_error(error_message);
            let mut tx = begin_worker_tx(self.system_pool()).await?;

            let current = sqlx::query(
                "SELECT status, attempt_count, max_attempts
                 FROM notification_outbox
                 WHERE id = $1
                 FOR UPDATE",
            )
            .bind(id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;

            let Some(cur) = current else {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    format!("notification_outbox row {} not found", id.0),
                ));
            };
            let status_str: String = cur.try_get("status").map_err(map_db_err)?;
            if status_str != "sending" {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "cannot transition outbox {} from status '{status_str}'",
                        id.0
                    ),
                ));
            }
            let attempt_count: i32 = cur.try_get("attempt_count").map_err(map_db_err)?;
            let max_attempts: i32 = cur.try_get("max_attempts").map_err(map_db_err)?;

            let (next_status, next_attempt_at) = if !retryable || attempt_count >= max_attempts {
                ("failed", now)
            } else {
                let bounded_delay = explicit_delay
                    .max(base_backoff_secs.max(1))
                    .min(MAX_OUTBOX_BACKOFF_SECS);
                ("pending", now + ChronoDuration::seconds(bounded_delay))
            };

            let updated = sqlx::query(
                "UPDATE notification_outbox
                 SET status = $2,
                     next_attempt_at = $3,
                     last_error = $4
                 WHERE id = $1
                 RETURNING id, tenant_user_id, channel_id, event_id, event_type, severity,
                           dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                           next_attempt_at, provider_receipt_id, last_error, created_at, sent_at",
            )
            .bind(id.0)
            .bind(next_status)
            .bind(next_attempt_at)
            .bind(&sanitized_err)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;

            let out = row_to_outbox(&updated)?;
            tx.commit().await.map_err(map_db_err)?;
            Ok(out)
        } else {
            self.c08()
                .mark_outbox_retry_or_failed(id, error_message, retryable, now, base_backoff_secs)
                .await
        }
    }

    pub async fn get_outbox_row_worker(
        &self,
        id: NotificationOutboxId,
    ) -> CoreResult<Option<NotificationOutboxRow>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
             FROM notification_outbox
             WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        row.as_ref().map(row_to_outbox).transpose()
    }

    /// List quiet-hours or backoff-deferred pending outbox items scheduled after `now`.
    pub async fn list_deferred_outbox_worker(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> CoreResult<Vec<NotificationOutboxRow>> {
        let bounded = limit.clamp(1, 500);
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
             FROM notification_outbox
             WHERE status = 'pending' AND next_attempt_at > $1
             ORDER BY next_attempt_at ASC, created_at ASC
             LIMIT $2",
        )
        .bind(now)
        .bind(bounded)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        rows.iter().map(row_to_outbox).collect()
    }

    /// List buffered daily digest events awaiting flush for `channel_id`.
    pub async fn list_pending_digest_buffered_worker(
        &self,
        channel_id: NotificationChannelId,
    ) -> CoreResult<Vec<NotificationOutboxRow>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
             FROM notification_outbox
             WHERE channel_id = $1
               AND status = 'suppressed'
               AND COALESCE((payload_redacted->>'_digest_pending')::boolean, false) = true
             ORDER BY created_at ASC, id ASC",
        )
        .bind(channel_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        rows.iter().map(row_to_outbox).collect()
    }

    /// Aggregate queue counters under worker scope (`super_admin` status view).
    pub async fn get_outbox_queue_stats_worker(&self) -> CoreResult<OutboxQueueStats> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            "SELECT status, count(*)::bigint AS cnt
             FROM notification_outbox
             GROUP BY status",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let mut stats = OutboxQueueStats::default();
        for row in rows {
            let status: String = row.try_get("status").map_err(map_db_err)?;
            let cnt: i64 = row.try_get("cnt").map_err(map_db_err)?;
            match status.as_str() {
                "pending" => stats.pending = cnt,
                "sending" => stats.sending = cnt,
                "accepted" => stats.accepted = cnt,
                "delivered" => stats.delivered = cnt,
                "failed" => stats.failed = cnt,
                "suppressed" => stats.suppressed = cnt,
                _ => {}
            }
        }
        Ok(stats)
    }

    /// Append a notification delivery audit log row under worker context.
    pub async fn record_delivery_audit_worker(
        &self,
        input: &DeliveryAuditInput<'_>,
    ) -> CoreResult<()> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        sqlx::query(
            "SELECT fn_append_audit_log(
                $1, $2, $3, $4, $5,
                NULL, NULL, NULL, NULL,
                $6, $7, NULL, NULL, $8,
                NULL, NULL, NULL, $9, 0,
                $10, $11
             )",
        )
        .bind(input.occurred_at)
        .bind(Option::<Uuid>::None)
        .bind(input.beneficiary_user_id.map(|u| u.0))
        .bind("system")
        .bind(Option::<IpAddr>::None)
        .bind("worker")
        .bind(format!("notification.dispatch.{}", input.event_type))
        .bind(json!({
            "channel_id": input.channel_id.0.to_string(),
            "outbox_id": input.outbox_id.0.to_string(),
            "details": input.details,
        }))
        .bind(input.attempt_count.max(1))
        .bind(input.outcome)
        .bind(input.error_code)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    // ========================================================================
    // Forced-RLS Tenant Event Feed & Principal Scope Queries (SSE Catch-Up)
    // ========================================================================

    /// Load active status & granted `cloud_account_id` set for `principal` under Forced RLS.
    pub async fn load_principal_visibility_scope_rls(
        &self,
        principal: &AuthPrincipal,
        now: DateTime<Utc>,
    ) -> CoreResult<PrincipalVisibilityScope> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let user_active: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM users
                WHERE id = $1
                  AND status = 'active'
                  AND deleted_at IS NULL
                  AND (expires_at IS NULL OR expires_at > $2)
             )",
        )
        .bind(principal.user_id.0)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let token_active = if let Some(token_id) = principal.api_token_id {
            sqlx::query_scalar(
                "SELECT EXISTS(
                    SELECT 1 FROM api_tokens
                    WHERE id = $1
                      AND user_id = $2
                      AND revoked_at IS NULL
                      AND expires_at > $3
                 )",
            )
            .bind(token_id.0)
            .bind(principal.user_id.0)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?
        } else {
            true
        };

        let grant_rows = sqlx::query(
            "SELECT cloud_account_id
             FROM user_account_grants
             WHERE tenant_user_id = $1
               AND status = 'active'
               AND (expires_at IS NULL OR expires_at > $2)",
        )
        .bind(principal.user_id.0)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;

        let mut granted_account_ids = HashSet::with_capacity(grant_rows.len());
        for row in grant_rows {
            let acc_id: Uuid = row.try_get("cloud_account_id").map_err(map_db_err)?;
            granted_account_ids.insert(AccountId::from(acc_id));
        }

        Ok(PrincipalVisibilityScope {
            principal: principal.clone(),
            user_active,
            token_active,
            granted_account_ids,
        })
    }

    /// Query PG17 Forced-RLS domain tables for SSE `Last-Event-ID` catch-up / resync.
    ///
    /// Executes strictly inside `begin_rls_tx(&self.pool, principal)` so `cp_app` Forced RLS
    /// guarantees `member`/`readonly` only observe their own tenant rows (and granted
    /// `cloud_region_sync_states`), while `super_admin` sees all rows.
    pub async fn query_tenant_event_feed_rls(
        &self,
        principal: &AuthPrincipal,
        query: &TenantEventFeedQuery<'_>,
    ) -> CoreResult<TenantEventFeedResult> {
        let after_event_id = query.after_event_id;
        let invalid_cursor = query.invalid_cursor;
        let topics = query.topics;
        let replay_window_secs = query.replay_window_secs;
        let limit = query.limit;
        let now = query.now;
        if invalid_cursor {
            return Ok(TenantEventFeedResult::ResyncRequired {
                reason: "invalid_last_event_id".to_string(),
                suggested_endpoints: default_resync_endpoints(),
            });
        }

        let bounded_window = replay_window_secs.max(1);
        let bounded_limit = limit.clamp(1, 500);
        let fetch_per_table = bounded_limit;

        let since_ts = if let Some(cursor) = after_event_id {
            let cursor_dt = DateTime::<Utc>::from(cursor.0.datetime());
            if now - cursor_dt > ChronoDuration::seconds(bounded_window) {
                return Ok(TenantEventFeedResult::ResyncRequired {
                    reason: "cursor_outside_replay_window".to_string(),
                    suggested_endpoints: default_resync_endpoints(),
                });
            }
            cursor_dt
        } else {
            now - ChronoDuration::seconds(bounded_window)
        };

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let user_active: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM users
                WHERE id = $1
                  AND status = 'active'
                  AND deleted_at IS NULL
                  AND (expires_at IS NULL OR expires_at > $2)
             )",
        )
        .bind(principal.user_id.0)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        if !user_active {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account is disabled or expired",
            ));
        }

        if let Some(token_id) = principal.api_token_id {
            let token_active: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                    SELECT 1 FROM api_tokens
                    WHERE id = $1
                      AND user_id = $2
                      AND revoked_at IS NULL
                      AND expires_at > $3
                 )",
            )
            .bind(token_id.0)
            .bind(principal.user_id.0)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;
            if !token_active {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "API token has been revoked or expired",
                ));
            }
        }

        let mut collected: Vec<(EventId, SseEventEnvelope)> = Vec::new();

        // 1. jobs (`job.updated`)
        let job_rows = sqlx::query(
            "SELECT id, batch_id, action_type, instance_id, status, attempt_count, last_error_code, updated_at
             FROM jobs
             WHERE updated_at >= $1
             ORDER BY updated_at ASC, id ASC
             LIMIT $2",
        )
        .bind(since_ts)
        .bind(fetch_per_table)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        for row in job_rows {
            let id: Uuid = row.try_get("id").map_err(map_db_err)?;
            let batch_id: Option<Uuid> = row.try_get("batch_id").map_err(map_db_err)?;
            let action_type: String = row.try_get("action_type").map_err(map_db_err)?;
            let instance_id: Option<Uuid> = row.try_get("instance_id").map_err(map_db_err)?;
            let status: String = row.try_get("status").map_err(map_db_err)?;
            let attempt_count: i32 = row.try_get("attempt_count").map_err(map_db_err)?;
            let error_code: Option<String> = row.try_get("last_error_code").map_err(map_db_err)?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_db_err)?;

            let eid = deterministic_event_id(updated_at, b"job", id.as_bytes());
            collected.push((
                eid,
                SseEventEnvelope {
                    event_id: eid.to_string(),
                    event_type: SseEventType::JobUpdated,
                    occurred_at: updated_at,
                    payload: json!({
                        "job_id": id.to_string(),
                        "batch_id": batch_id.map(|b| b.to_string()),
                        "job_type": action_type,
                        "target_id": instance_id.map(|i| i.to_string()),
                        "status": status,
                        "attempt_count": attempt_count,
                        "error_code": error_code,
                    }),
                },
            ));
        }

        // 2. job_batches (`batch.updated`)
        let batch_rows = sqlx::query(
            "SELECT id, total_items, succeeded_items, failed_items, cancelled_items, status, updated_at
             FROM job_batches
             WHERE updated_at >= $1
             ORDER BY updated_at ASC, id ASC
             LIMIT $2",
        )
        .bind(since_ts)
        .bind(fetch_per_table)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        for row in batch_rows {
            let id: Uuid = row.try_get("id").map_err(map_db_err)?;
            let total: i32 = row.try_get("total_items").map_err(map_db_err)?;
            let succeeded: i32 = row.try_get("succeeded_items").map_err(map_db_err)?;
            let failed: i32 = row.try_get("failed_items").map_err(map_db_err)?;
            let cancelled: i32 = row.try_get("cancelled_items").map_err(map_db_err)?;
            let status: String = row.try_get("status").map_err(map_db_err)?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_db_err)?;
            let pending = (total - succeeded - failed - cancelled).max(0);

            let eid = deterministic_event_id(updated_at, b"batch", id.as_bytes());
            collected.push((
                eid,
                SseEventEnvelope {
                    event_id: eid.to_string(),
                    event_type: SseEventType::BatchUpdated,
                    occurred_at: updated_at,
                    payload: json!({
                        "batch_id": id.to_string(),
                        "status": status,
                        "succeeded_count": succeeded,
                        "failed_count": failed,
                        "pending_count": pending,
                        "cancelled_count": cancelled,
                    }),
                },
            ));
        }

        // 3. instances (`instance.updated`)
        let inst_rows = sqlx::query(
            "SELECT id, resource_generation, power_state, lifecycle_state,
                    host(public_ipv4) AS public_ipv4, destroy_protected, manual_lock,
                    circuit_breaker_locked, updated_at
             FROM instances
             WHERE deleted_at IS NULL AND updated_at >= $1
             ORDER BY updated_at ASC, id ASC
             LIMIT $2",
        )
        .bind(since_ts)
        .bind(fetch_per_table)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        for row in inst_rows {
            let id: Uuid = row.try_get("id").map_err(map_db_err)?;
            let generation: i64 = row.try_get("resource_generation").map_err(map_db_err)?;
            let power_state: String = row.try_get("power_state").map_err(map_db_err)?;
            let lifecycle_state: String = row.try_get("lifecycle_state").map_err(map_db_err)?;
            let public_ipv4: Option<String> = row.try_get("public_ipv4").map_err(map_db_err)?;
            let destroy_protected: bool = row.try_get("destroy_protected").map_err(map_db_err)?;
            let manual_lock: bool = row.try_get("manual_lock").map_err(map_db_err)?;
            let breaker_locked: bool = row.try_get("circuit_breaker_locked").map_err(map_db_err)?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_db_err)?;

            let mut active_locks = Vec::new();
            if destroy_protected {
                active_locks.push("destroy_protected");
            }
            if manual_lock {
                active_locks.push("manual_lock");
            }
            if breaker_locked {
                active_locks.push("circuit_breaker");
            }

            let eid = deterministic_event_id(updated_at, b"instance", id.as_bytes());
            collected.push((
                eid,
                SseEventEnvelope {
                    event_id: eid.to_string(),
                    event_type: SseEventType::InstanceUpdated,
                    occurred_at: updated_at,
                    payload: json!({
                        "instance_id": id.to_string(),
                        "generation": generation,
                        "state": power_state,
                        "lifecycle_state": lifecycle_state,
                        "public_ipv4": public_ipv4,
                        "active_lock_types": active_locks,
                    }),
                },
            ));
        }

        // 4. destruction_countdowns (`countdown.updated`)
        let cd_rows = sqlx::query(
            "SELECT id, instance_id, status, version, scheduled_destroy_at, updated_at
             FROM destruction_countdowns
             WHERE updated_at >= $1
             ORDER BY updated_at ASC, id ASC
             LIMIT $2",
        )
        .bind(since_ts)
        .bind(fetch_per_table)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        for row in cd_rows {
            let id: Uuid = row.try_get("id").map_err(map_db_err)?;
            let instance_id: Uuid = row.try_get("instance_id").map_err(map_db_err)?;
            let status: String = row.try_get("status").map_err(map_db_err)?;
            let version: i64 = row.try_get("version").map_err(map_db_err)?;
            let scheduled_destroy_at: Option<DateTime<Utc>> =
                row.try_get("scheduled_destroy_at").map_err(map_db_err)?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_db_err)?;

            let eid = deterministic_event_id(updated_at, b"countdown", id.as_bytes());
            collected.push((
                eid,
                SseEventEnvelope {
                    event_id: eid.to_string(),
                    event_type: SseEventType::CountdownUpdated,
                    occurred_at: updated_at,
                    payload: json!({
                        "countdown_id": id.to_string(),
                        "instance_id": instance_id.to_string(),
                        "status": status,
                        "version": version,
                        "execute_after": scheduled_destroy_at,
                    }),
                },
            ));
        }

        // 5. circuit_breaker_locks (`traffic.breaker_updated`)
        let brk_rows = sqlx::query(
            "SELECT id, instance_id, lock_status, billing_period_month::text AS period, updated_at
             FROM circuit_breaker_locks
             WHERE updated_at >= $1
             ORDER BY updated_at ASC, id ASC
             LIMIT $2",
        )
        .bind(since_ts)
        .bind(fetch_per_table)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        for row in brk_rows {
            let id: Uuid = row.try_get("id").map_err(map_db_err)?;
            let instance_id: Option<Uuid> = row.try_get("instance_id").map_err(map_db_err)?;
            let lock_status: String = row.try_get("lock_status").map_err(map_db_err)?;
            let period: String = row.try_get("period").map_err(map_db_err)?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_db_err)?;

            let eid = deterministic_event_id(updated_at, b"breaker", id.as_bytes());
            collected.push((
                eid,
                SseEventEnvelope {
                    event_id: eid.to_string(),
                    event_type: SseEventType::TrafficBreakerUpdated,
                    occurred_at: updated_at,
                    payload: json!({
                        "lock_id": id.to_string(),
                        "instance_id": instance_id.map(|i| i.to_string()),
                        "status": lock_status,
                        "period": period,
                    }),
                },
            ));
        }

        // 6. notification_outbox (`notification.delivery_updated`)
        let notif_rows = sqlx::query(
            "SELECT id, channel_id, event_id, event_type, status, provider_receipt_id,
                    COALESCE(sent_at, created_at) AS occurred_at
             FROM notification_outbox
             WHERE COALESCE(sent_at, created_at) >= $1
             ORDER BY COALESCE(sent_at, created_at) ASC, id ASC
             LIMIT $2",
        )
        .bind(since_ts)
        .bind(fetch_per_table)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        for row in notif_rows {
            let id: Uuid = row.try_get("id").map_err(map_db_err)?;
            let channel_id: Uuid = row.try_get("channel_id").map_err(map_db_err)?;
            let event_id: Uuid = row.try_get("event_id").map_err(map_db_err)?;
            let event_type: String = row.try_get("event_type").map_err(map_db_err)?;
            let status: String = row.try_get("status").map_err(map_db_err)?;
            let receipt_id: Option<String> =
                row.try_get("provider_receipt_id").map_err(map_db_err)?;
            let occurred_at: DateTime<Utc> = row.try_get("occurred_at").map_err(map_db_err)?;

            let eid = deterministic_event_id(occurred_at, b"notif", id.as_bytes());
            collected.push((
                eid,
                SseEventEnvelope {
                    event_id: eid.to_string(),
                    event_type: SseEventType::NotificationDeliveryUpdated,
                    occurred_at,
                    payload: json!({
                        "delivery_id": id.to_string(),
                        "channel_id": channel_id.to_string(),
                        "notification_event_id": event_id.to_string(),
                        "category": event_type,
                        "status": status,
                        "receipt_id": receipt_id,
                    }),
                },
            ));
        }

        // 7. dns_bindings (`dns.sync_updated`)
        let dns_rows = sqlx::query(
            "SELECT id, status, last_a_status, last_aaaa_status, updated_at
             FROM dns_bindings
             WHERE deleted_at IS NULL AND updated_at >= $1
             ORDER BY updated_at ASC, id ASC
             LIMIT $2",
        )
        .bind(since_ts)
        .bind(fetch_per_table)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        for row in dns_rows {
            let id: Uuid = row.try_get("id").map_err(map_db_err)?;
            let sync_status: String = row.try_get("status").map_err(map_db_err)?;
            let a_status: Option<String> = row.try_get("last_a_status").map_err(map_db_err)?;
            let aaaa_status: Option<String> =
                row.try_get("last_aaaa_status").map_err(map_db_err)?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_db_err)?;

            let eid = deterministic_event_id(updated_at, b"dns", id.as_bytes());
            collected.push((
                eid,
                SseEventEnvelope {
                    event_id: eid.to_string(),
                    event_type: SseEventType::DnsSyncUpdated,
                    occurred_at: updated_at,
                    payload: json!({
                        "binding_id": id.to_string(),
                        "sync_status": sync_status,
                        "a_status": a_status,
                        "aaaa_status": aaaa_status,
                    }),
                },
            ));
        }

        // 8. cloud_region_sync_states (`account.sync_updated`)
        let sync_rows = sqlx::query(
            "SELECT cloud_account_id, region, sync_status, updated_at
             FROM cloud_region_sync_states
             WHERE updated_at >= $1
             ORDER BY updated_at ASC, cloud_account_id ASC, region ASC
             LIMIT $2",
        )
        .bind(since_ts)
        .bind(fetch_per_table)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        for row in sync_rows {
            let account_id: Uuid = row.try_get("cloud_account_id").map_err(map_db_err)?;
            let region: String = row.try_get("region").map_err(map_db_err)?;
            let overall_status: String = row.try_get("sync_status").map_err(map_db_err)?;
            let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_db_err)?;

            let mut key_bytes = Vec::with_capacity(16 + region.len());
            key_bytes.extend_from_slice(account_id.as_bytes());
            key_bytes.extend_from_slice(region.as_bytes());
            let eid = deterministic_event_id(updated_at, b"acct", &key_bytes);
            collected.push((
                eid,
                SseEventEnvelope {
                    event_id: eid.to_string(),
                    event_type: SseEventType::AccountSyncUpdated,
                    occurred_at: updated_at,
                    payload: json!({
                        "account_id": account_id.to_string(),
                        "region": region,
                        "overall_status": overall_status,
                    }),
                },
            ));
        }

        // 9. backup_records (`backup.updated`, super_admin only via Forced RLS)
        if principal.role == Role::SuperAdmin {
            let backup_rows = sqlx::query(
                "SELECT id, status, COALESCE(completed_at, started_at) AS occurred_at
                 FROM backup_records
                 WHERE COALESCE(completed_at, started_at) >= $1
                 ORDER BY COALESCE(completed_at, started_at) ASC, id ASC
                 LIMIT $2",
            )
            .bind(since_ts)
            .bind(fetch_per_table)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_db_err)?;

            for row in backup_rows {
                let id: Uuid = row.try_get("id").map_err(map_db_err)?;
                let status: String = row.try_get("status").map_err(map_db_err)?;
                let occurred_at: DateTime<Utc> = row.try_get("occurred_at").map_err(map_db_err)?;

                let eid = deterministic_event_id(occurred_at, b"backup", id.as_bytes());
                collected.push((
                    eid,
                    SseEventEnvelope {
                        event_id: eid.to_string(),
                        event_type: SseEventType::BackupUpdated,
                        occurred_at,
                        payload: json!({
                            "backup_id": id.to_string(),
                            "status": status,
                        }),
                    },
                ));
            }
        }

        tx.commit().await.map_err(map_db_err)?;

        collected.retain(|(eid, env)| {
            if let Some(cursor) = after_event_id {
                if *eid <= cursor {
                    return false;
                }
            }
            topic_matches(topics, env.event_type)
        });
        collected.sort_by(|(a_id, a_env), (b_id, b_env)| {
            a_env
                .occurred_at
                .cmp(&b_env.occurred_at)
                .then_with(|| a_id.cmp(b_id))
        });

        let limit_usize = usize::try_from(bounded_limit).unwrap_or(500);
        let has_more = collected.len() > limit_usize;
        if has_more {
            collected.truncate(limit_usize);
        }

        Ok(TenantEventFeedResult::Events {
            events: collected.into_iter().map(|(_, env)| env).collect(),
            has_more,
        })
    }
}

fn default_resync_endpoints() -> Vec<String> {
    vec![
        "/api/v1/overview".to_string(),
        "/api/v1/jobs".to_string(),
        "/api/v1/instances".to_string(),
        "/api/v1/destruction-countdowns".to_string(),
    ]
}

fn fnv1a_128(parts: &[&[u8]]) -> u128 {
    let mut hash: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    for slice in parts {
        for &b in *slice {
            hash ^= u128::from(b);
            hash = hash.wrapping_mul(PRIME);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

fn deterministic_event_id(occurred_at: DateTime<Utc>, tag: &[u8], key: &[u8]) -> EventId {
    const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let ts_ms = u64::try_from(occurred_at.timestamp_millis().max(0)).unwrap_or(0);
    let ts_bytes = ts_ms.to_be_bytes();
    let rand80 = fnv1a_128(&[tag, key, &ts_bytes]) & ((1_u128 << 80) - 1);
    let combined: u128 = (u128::from(ts_ms) << 80) | rand80;
    let mut buf = [0_u8; 26];
    for (i, slot) in buf.iter_mut().enumerate() {
        let shift = (25 - i) * 5;
        let idx = usize::try_from((combined >> shift) & 0x1f).unwrap_or(0);
        *slot = CROCKFORD[idx];
    }
    let ulid_str = std::str::from_utf8(&buf).unwrap_or("01ARZ3NDEKTSV4RRFFQ69G5FAV");
    serde_json::from_value::<EventId>(Value::String(ulid_str.to_string()))
        .unwrap_or_else(|_| EventId::new())
}

fn topic_matches(topics: &[String], event_type: SseEventType) -> bool {
    if topics.is_empty() {
        return true;
    }
    let name = sse_event_type_name(event_type);
    topics.iter().any(|t| name.starts_with(t.as_str()))
}

const fn sse_event_type_name(event_type: SseEventType) -> &'static str {
    match event_type {
        SseEventType::Ping => "ping",
        SseEventType::JobUpdated => "job.updated",
        SseEventType::BatchUpdated => "batch.updated",
        SseEventType::InstanceUpdated => "instance.updated",
        SseEventType::TrafficBreakerUpdated => "traffic.breaker_updated",
        SseEventType::CountdownUpdated => "countdown.updated",
        SseEventType::DnsSyncUpdated => "dns.sync_updated",
        SseEventType::AccountSyncUpdated => "account.sync_updated",
        SseEventType::NotificationDeliveryUpdated => "notification.delivery_updated",
        SseEventType::BackupUpdated => "backup.updated",
        SseEventType::SessionRevoked => "session.revoked",
        SseEventType::ResyncRequired => "resync_required",
    }
}

fn subscription_pattern_matches(pattern: &str, category: &str) -> bool {
    let p = pattern.trim();
    let c = category.trim();
    if p.is_empty() || c.is_empty() {
        return false;
    }
    if p == "*" || p.eq_ignore_ascii_case("all") || p == c {
        return true;
    }
    if let Some(prefix) = p.strip_suffix(".*") {
        return c == prefix || c.starts_with(&format!("{prefix}."));
    }
    c.starts_with(&format!("{p}."))
}

fn row_to_outbox(row: &sqlx::postgres::PgRow) -> CoreResult<NotificationOutboxRow> {
    let severity_str: String = row.try_get("severity").map_err(map_db_err)?;
    let status_str: String = row.try_get("status").map_err(map_db_err)?;
    Ok(NotificationOutboxRow {
        id: NotificationOutboxId::from(row.try_get::<Uuid, _>("id").map_err(map_db_err)?),
        tenant_user_id: row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId::from),
        channel_id: NotificationChannelId::from(
            row.try_get::<Uuid, _>("channel_id").map_err(map_db_err)?,
        ),
        event_id: row.try_get("event_id").map_err(map_db_err)?,
        event_type: row.try_get("event_type").map_err(map_db_err)?,
        severity: severity_from_db_str(&severity_str)?,
        dedupe_key: row.try_get("dedupe_key").map_err(map_db_err)?,
        payload_redacted: row.try_get("payload_redacted").map_err(map_db_err)?,
        status: status_from_db_str(&status_str)?,
        attempt_count: row.try_get("attempt_count").map_err(map_db_err)?,
        max_attempts: row.try_get("max_attempts").map_err(map_db_err)?,
        next_attempt_at: row.try_get("next_attempt_at").map_err(map_db_err)?,
        provider_receipt_id: row.try_get("provider_receipt_id").map_err(map_db_err)?,
        last_error: row.try_get("last_error").map_err(map_db_err)?,
        created_at: row.try_get("created_at").map_err(map_db_err)?,
        sent_at: row.try_get("sent_at").map_err(map_db_err)?,
    })
}

fn severity_from_db_str(raw: &str) -> CoreResult<NotificationSeverity> {
    match raw {
        "info" => Ok(NotificationSeverity::Info),
        "warning" => Ok(NotificationSeverity::Warning),
        "high" => Ok(NotificationSeverity::High),
        "critical" => Ok(NotificationSeverity::Critical),
        _ => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected notification severity in database: {raw}"),
        )),
    }
}

fn truncate_error(msg: &str) -> String {
    const MAX_LEN: usize = 1024;
    if msg.len() <= MAX_LEN {
        msg.to_string()
    } else {
        let mut end = MAX_LEN;
        while !msg.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &msg[..end])
    }
}

fn map_db_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(
                ErrorCode::Forbidden,
                "row-level security denied database operation",
            );
        }
    }
    CoreError::new(
        ErrorCode::DatabaseError,
        format!("database operation failed: {err}"),
    )
}
