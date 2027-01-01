//! Task D16: `/api/v1/notifications/*` HTTP routes (`MSG-01`, `MSG-02`).
//!
//! Covers notification channels CRUD + test send, subscription & quiet-hours rules,
//! daily digest configuration, delivery history & resend, and signed one-click unsubscribe.

use crate::common::{
    canonical_params_digest_str, canonical_request_digest, compute_target_scope_digest,
    digest_str_to_bytes, require_recent_reauth, set_request_id_header, ApiError, AppState,
    AuthContext, ExtractedRequestId, KeysetCursor, OptionalConfirmationToken,
    OptionalIdempotencyKey, PaginatedResponse, PaginationParams, ResolvedSort,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use async_trait::async_trait;
use axum::extract::{
    rejection::{JsonRejection, QueryRejection},
    Extension, Path, Query,
};
use axum::http::{header::CONTENT_TYPE, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, NaiveTime, Utc};
use cp_core::vectors::parse_iana_timezone;
use cp_core::{
    Clock, CoreError, CoreResult, EgressValidator, ErrorCode, ErrorDetail, JobStatus,
    NotificationChannelId, NotificationChannelKind, NotificationOutboxId, NotificationOutboxStatus,
    NotificationReceipt, NotificationSeverity, PaginationMeta, RequestId, ResourceGenerationRef,
    ResourceKind, SecretCipher, UserId,
};
use cp_db::db::begin_rls_tx;
use cp_db::repos::c08::{
    C08Repo, EnqueueOutboxInput, IdempotencyLookup, NotificationOutboxRow,
    TerminalIdempotencyRecord,
};
use cp_db::repos::d16::{
    ChannelKeysetCursor, ChannelSortBy, CreateChannelDbInput, CreateOrUpdateRuleDbInput, D16Repo,
    HistoryKeysetCursor, NotificationChannelRecord, NotificationDigestConfigRecord,
    NotificationOutboxFilter, NotificationRuleRecord, NotificationScope, UpdateChannelDbInput,
};
use cp_db::repos::d32::D32Repo;
use cp_jobs::commands::SyncCommandSpec;
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_providers::aws::credentials::SystemClock;
use cp_providers::egress::{EgressAllowlistEntry, EgressAllowlistPurpose, PolicyEgressValidator};
use cp_providers::messaging::core::{
    extract_channel_egress_target, merge_channel_config_update, redact_notification_text,
    validate_and_split_channel_config, verify_unsubscribe_token, ChannelEgressTarget,
    ChannelRegistry, EnqueueOutboxOutcome, EnqueueOutboxRequest, NotificationManager,
    NotificationOutboxBackend, OutboxDispatchItem, QuietHoursPolicy, RoutingChannelInfo,
    RoutingSubscriptionInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

pub const ACTION_CHANNEL_CREATE: &str = "notification_channel.create";
pub const ACTION_CHANNEL_UPDATE: &str = "notification_channel.update";
pub const ACTION_CHANNEL_DELETE: &str = "notification_channel.delete";
pub const ACTION_CHANNEL_TEST: &str = "notification_channel.test";
pub const ACTION_RULE_CREATE: &str = "notification_rule.create";
pub const ACTION_RULE_UPDATE: &str = "notification_rule.update";
pub const ACTION_RULE_DELETE: &str = "notification_rule.delete";
pub const ACTION_DIGEST_UPDATE: &str = "notification_digest.update";
pub const ACTION_HISTORY_RESEND: &str = "notification_history.resend";

// ============================================================================
// PostgreSQL Outbox Backend Adapter for `NotificationManager`
// ============================================================================

#[derive(Clone)]
pub struct PgNotificationOutboxBackend {
    pub repo: D16Repo,
    pub cipher: Arc<dyn SecretCipher>,
}

impl PgNotificationOutboxBackend {
    #[must_use]
    pub fn new(repo: D16Repo, cipher: Arc<dyn SecretCipher>) -> Self {
        Self { repo, cipher }
    }

    fn c08(&self) -> C08Repo {
        C08Repo::new(self.repo.system_pool().clone())
    }
}

#[async_trait]
impl NotificationOutboxBackend for PgNotificationOutboxBackend {
    async fn list_routing_candidates(
        &self,
        tenant_user_id: Option<UserId>,
        include_system_fault: bool,
    ) -> CoreResult<Vec<RoutingChannelInfo>> {
        let rows = self
            .repo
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
            .repo
            .enqueue_outbox_worker(&EnqueueOutboxInput {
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
            .repo
            .buffer_digest_event(&EnqueueOutboxInput {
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
        self.repo.flush_due_digests(now, force_all).await
    }

    async fn claim_pending_batch(
        &self,
        limit: i64,
        now: DateTime<Utc>,
        lease_secs: i64,
    ) -> CoreResult<Vec<OutboxDispatchItem>> {
        let claimed = self
            .repo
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
        self.repo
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

fn parse_or_derive_event_uuid(event_id: &str) -> Uuid {
    if let Ok(u) = Uuid::parse_str(event_id.trim()) {
        return u;
    }
    let hash = sha256_token_bytes(event_id.trim().as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    // Set RFC 4122 version 4/5-style variant bits cleanly
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

// ============================================================================
// Shared HTTP Dependency Bundle & Router
// ============================================================================

#[derive(Clone)]
pub struct D16HttpDeps {
    pub repo: D16Repo,
    pub cipher: Arc<dyn SecretCipher>,
    pub registry: Arc<ChannelRegistry>,
    pub manager: Arc<NotificationManager>,
    pub egress_validator: Option<Arc<dyn EgressValidator>>,
    pub clock: Arc<dyn Clock>,
    pub unsubscribe_secret: Vec<u8>,
    pub enforce_confirmation: bool,
}

impl std::fmt::Debug for D16HttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D16HttpDeps")
            .field("enforce_confirmation", &self.enforce_confirmation)
            .field(
                "has_custom_egress_validator",
                &self.egress_validator.is_some(),
            )
            .finish()
    }
}

impl D16HttpDeps {
    #[must_use]
    pub fn new(
        repo: D16Repo,
        cipher: Arc<dyn SecretCipher>,
        unsubscribe_secret: impl AsRef<[u8]>,
    ) -> Self {
        let registry = Arc::new(ChannelRegistry::new());
        let backend = Arc::new(PgNotificationOutboxBackend::new(
            repo.clone(),
            Arc::clone(&cipher),
        ));
        let manager = Arc::new(NotificationManager::new(backend, Arc::clone(&registry)));
        Self {
            repo,
            cipher,
            registry,
            manager,
            egress_validator: None,
            clock: Arc::new(SystemClock),
            unsubscribe_secret: unsubscribe_secret.as_ref().to_vec(),
            enforce_confirmation: true,
        }
    }

    #[must_use]
    pub fn with_registry(mut self, registry: Arc<ChannelRegistry>) -> Self {
        let backend = Arc::new(PgNotificationOutboxBackend::new(
            self.repo.clone(),
            Arc::clone(&self.cipher),
        ));
        self.manager = Arc::new(NotificationManager::new(backend, Arc::clone(&registry)));
        self.registry = registry;
        self
    }

    #[must_use]
    pub fn with_egress_validator(mut self, validator: Arc<dyn EgressValidator>) -> Self {
        self.egress_validator = Some(validator);
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub const fn with_enforce_confirmation(mut self, enforce: bool) -> Self {
        self.enforce_confirmation = enforce;
        self
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/notifications/channels",
            get(list_notification_channels).post(create_notification_channel),
        )
        .route(
            "/notifications/channels/{id}",
            get(get_notification_channel)
                .patch(update_notification_channel)
                .delete(delete_notification_channel),
        )
        .route(
            "/notifications/channels/{id}/test",
            post(test_notification_channel),
        )
        .route(
            "/notifications/rules",
            get(list_notification_rules).post(create_notification_rule),
        )
        .route(
            "/notifications/rules/{id}",
            get(get_notification_rule)
                .patch(update_notification_rule)
                .delete(delete_notification_rule),
        )
        .route(
            "/notifications/digest",
            get(get_digest_config).put(update_digest_config),
        )
        .route("/notifications/history", get(list_notification_history))
        .route(
            "/notifications/history/{id}",
            get(get_notification_history_item),
        )
        .route(
            "/notifications/history/{id}/resend",
            post(resend_notification),
        )
        .route("/notifications/unsubscribe", post(unsubscribe_notification))
}

pub fn router_with_deps(deps: Arc<D16HttpDeps>) -> Router<AppState> {
    router().layer(Extension(deps))
}

// ============================================================================
// OpenAPI DTOs
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationChannelDto {
    pub id: String,
    pub owner_user_id: String,
    pub name: String,
    pub kind: NotificationChannelKind,
    pub enabled: bool,
    pub is_system_fault_recipient: bool,
    pub masked_target: String,
    pub last_tested_at: Option<DateTime<Utc>>,
    pub last_test_ok: Option<bool>,
    pub created_at: DateTime<Utc>,
}

impl From<NotificationChannelRecord> for NotificationChannelDto {
    fn from(r: NotificationChannelRecord) -> Self {
        let masked_target = r.masked_target();
        let last_test_ok = r.last_test_status.as_deref().map(|s| s == "succeeded");
        Self {
            id: r.id.0.to_string(),
            owner_user_id: r
                .tenant_user_id
                .map_or_else(|| "system".to_string(), |u| u.0.to_string()),
            name: r.name,
            kind: r.channel_type,
            enabled: r.is_enabled,
            is_system_fault_recipient: r.scope == NotificationScope::SystemFault,
            masked_target,
            last_tested_at: r.last_tested_at,
            last_test_ok,
            created_at: r.created_at,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateNotificationChannelRequestDto {
    pub name: String,
    pub kind: NotificationChannelKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub is_system_fault_recipient: bool,
    pub config: Value,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct UpdateNotificationChannelRequestDto {
    pub name: Option<String>,
    pub kind: Option<NotificationChannelKind>,
    pub enabled: Option<bool>,
    pub is_system_fault_recipient: Option<bool>,
    pub config: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationRuleDto {
    pub id: String,
    pub owner_user_id: String,
    pub channel_id: String,
    pub categories: Vec<String>,
    pub min_severity: NotificationSeverity,
    pub quiet_hours_start: Option<String>,
    pub quiet_hours_end: Option<String>,
    pub timezone: String,
    pub urgent_bypass_quiet_hours: bool,
    pub enabled: bool,
}

impl From<NotificationRuleRecord> for NotificationRuleDto {
    fn from(r: NotificationRuleRecord) -> Self {
        Self {
            id: r.id.to_string(),
            owner_user_id: r.owner_user_id.0.to_string(),
            channel_id: r.channel_id.0.to_string(),
            categories: r.categories,
            min_severity: r.min_severity,
            quiet_hours_start: r.quiet_hours_start.map(|t| t.format("%H:%M").to_string()),
            quiet_hours_end: r.quiet_hours_end.map(|t| t.format("%H:%M").to_string()),
            timezone: r.timezone,
            urgent_bypass_quiet_hours: r.urgent_bypass_quiet_hours,
            enabled: r.enabled,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpsertNotificationRuleRequestDto {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub owner_user_id: Option<String>,
    pub channel_id: String,
    pub categories: Vec<String>,
    #[serde(default = "default_info_severity")]
    pub min_severity: NotificationSeverity,
    #[serde(default)]
    pub quiet_hours_start: Option<String>,
    #[serde(default)]
    pub quiet_hours_end: Option<String>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default = "default_true")]
    pub urgent_bypass_quiet_hours: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationDigestConfigDto {
    pub enabled: bool,
    pub send_time_local: String,
    pub timezone: String,
    pub channel_ids: Vec<String>,
}

impl From<NotificationDigestConfigRecord> for NotificationDigestConfigDto {
    fn from(r: NotificationDigestConfigRecord) -> Self {
        Self {
            enabled: r.enabled,
            send_time_local: r.send_time_local,
            timezone: r.timezone,
            channel_ids: r.channel_ids.into_iter().map(|c| c.0.to_string()).collect(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationDeliveryDto {
    pub id: String,
    pub event_id: String,
    pub channel_id: String,
    pub category: String,
    pub severity: NotificationSeverity,
    pub title: String,
    pub status: NotificationOutboxStatus,
    pub receipt_id: Option<String>,
    pub attempt_count: i32,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
}

impl From<NotificationOutboxRow> for NotificationDeliveryDto {
    fn from(r: NotificationOutboxRow) -> Self {
        let title = r
            .payload_redacted
            .get("title")
            .and_then(Value::as_str)
            .map(redact_notification_text)
            .unwrap_or_else(|| r.event_type.clone());
        let delivered_at = r.accepted_at();
        Self {
            id: r.id.0.to_string(),
            event_id: r.event_id.to_string(),
            channel_id: r.channel_id.0.to_string(),
            category: r.event_type,
            severity: r.severity,
            title,
            status: r.status,
            receipt_id: r.provider_receipt_id,
            attempt_count: r.attempt_count,
            last_error: r.last_error.map(|e| redact_notification_text(&e)),
            created_at: r.created_at,
            delivered_at,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct HistoryQueryParams {
    pub status: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UnsubscribeRequestDto {
    pub token: String,
}

#[derive(Clone, Debug, Serialize)]
struct AsyncAcceptedDto {
    job_id: Option<String>,
    batch_id: Option<String>,
    status: JobStatus,
    status_url: String,
    message: Option<String>,
}

const fn default_true() -> bool {
    true
}

const fn default_info_severity() -> NotificationSeverity {
    NotificationSeverity::Info
}

// ============================================================================
// Route Handlers
// ============================================================================

async fn list_notification_channels(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    pagination: PaginationParams,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;

    let sort_by = match pagination.sort_by.as_deref() {
        None | Some("") | Some("created_at") => ChannelSortBy::CreatedAt,
        Some("name") => ChannelSortBy::Name,
        Some(other) => {
            return Err(ApiError::validation(
                request_id,
                format!("unsupported sort_by '{other}'"),
                vec![ErrorDetail {
                    field: "sort_by".to_string(),
                    reason: "must be created_at or name".to_string(),
                    code: Some("INVALID_ENUM".to_string()),
                }],
            ));
        }
    };

    let raw_cursor: Option<KeysetCursor> = pagination
        .decode_keyset_cursor()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let cursor_parsed: Option<ChannelKeysetCursor> = raw_cursor
        .map(|kc| -> Result<ChannelKeysetCursor, ApiError> {
            let id = parse_uuid_param(&kc.tie_id, "cursor.id", &request_id)?;
            match sort_by {
                ChannelSortBy::CreatedAt => {
                    let ts_str = kc.sort_value.as_str().ok_or_else(|| {
                        ApiError::validation(
                            request_id.clone(),
                            "invalid channel pagination cursor timestamp",
                            vec![],
                        )
                    })?;
                    let ts = DateTime::parse_from_rfc3339(ts_str)
                        .map_err(|_| {
                            ApiError::validation(
                                request_id.clone(),
                                "invalid channel pagination cursor timestamp",
                                vec![],
                            )
                        })?
                        .with_timezone(&Utc);
                    Ok(ChannelKeysetCursor {
                        sort_by: "created_at".to_string(),
                        created_at: Some(ts),
                        name: None,
                        id,
                    })
                }
                ChannelSortBy::Name => {
                    let name = kc.sort_value.as_str().ok_or_else(|| {
                        ApiError::validation(
                            request_id.clone(),
                            "invalid channel pagination cursor name",
                            vec![],
                        )
                    })?;
                    Ok(ChannelKeysetCursor {
                        sort_by: "name".to_string(),
                        created_at: None,
                        name: Some(name.to_string()),
                        id,
                    })
                }
            }
        })
        .transpose()?;

    let (rows, has_more) = deps
        .repo
        .list_channels(
            &auth.principal,
            pagination.limit,
            cursor_parsed.as_ref(),
            sort_by,
            pagination.sort_dir,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let items: Vec<NotificationChannelDto> =
        rows.into_iter().map(NotificationChannelDto::from).collect();
    let resolved_sort = ResolvedSort {
        sort_by: match sort_by {
            ChannelSortBy::CreatedAt => "created_at".to_string(),
            ChannelSortBy::Name => "name".to_string(),
        },
        sort_dir: pagination.sort_dir,
        tie_breaker: "id".to_string(),
    };
    let next_cursor = if has_more {
        items.last().and_then(|last| {
            let sort_val = match sort_by {
                ChannelSortBy::CreatedAt => json!(last.created_at),
                ChannelSortBy::Name => json!(last.name),
            };
            KeysetCursor::new(sort_val, last.id.clone()).encode().ok()
        })
    } else {
        None
    };

    let body = PaginatedResponse::new(
        items,
        PaginationMeta {
            limit: pagination.limit,
            next_cursor,
            has_more,
            total_count: None,
            sort_by: resolved_sort.sort_by,
            sort_dir: resolved_sort.sort_dir,
        },
    );
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn get_notification_channel(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id_raw): Path<String>,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let channel_id = parse_channel_id(&id_raw, &request_id)?;

    let rec = deps
        .repo
        .get_channel(&auth.principal, channel_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "Notification channel not found"))?;

    let mut resp = (StatusCode::OK, Json(NotificationChannelDto::from(rec))).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn create_notification_channel(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_write_access(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let now = deps.clock.now_utc();
    let token_hash = if deps.enforce_confirmation {
        require_recent_reauth(&auth.principal, now)
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let raw_tok = confirm_token.as_deref().ok_or_else(|| {
            ApiError::new(
                CoreError::new(
                    ErrorCode::ConfirmationRequired,
                    "X-Confirmation-Token header is required for channel config mutations",
                ),
                request_id.clone(),
            )
        })?;
        sha256_token_bytes(raw_tok.as_bytes())
    } else {
        Vec::new()
    };

    let Json(raw_body) = body.map_err(|e| ApiError::from_json_rejection(e, request_id.clone()))?;
    let dto: CreateNotificationChannelRequestDto = serde_json::from_value(raw_body.clone())
        .map_err(|e| {
            ApiError::validation(
                request_id.clone(),
                format!("Invalid CreateNotificationChannelRequest: {e}"),
                vec![],
            )
        })?;

    if dto.is_system_fault_recipient && !auth.principal.role.is_super_admin() {
        return Err(ApiError::forbidden(
            request_id,
            "FORBIDDEN",
            "only super_admin may create system_fault notification channels",
        ));
    }

    let (safe_config, secrets_json) = validate_and_split_channel_config(dto.kind, &dto.config)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    validate_channel_egress(&deps, dto.kind, &dto.config)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let secrets_bytes = serde_json::to_vec(&secrets_json).map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::InternalError, e.to_string()),
            request_id.clone(),
        )
    })?;

    let scope = if dto.is_system_fault_recipient {
        NotificationScope::SystemFault
    } else {
        NotificationScope::User
    };
    let input = CreateChannelDbInput {
        scope,
        channel_type: dto.kind,
        name: dto.name,
        safe_config_json: safe_config,
        secrets_plaintext: secrets_bytes,
        is_enabled: dto.enabled,
        quiet_hours_start: None,
        quiet_hours_end: None,
        quiet_iana_timezone: if auth.principal.iana_timezone.trim().is_empty() {
            "UTC".to_string()
        } else {
            auth.principal.iana_timezone.clone()
        },
        allow_urgent_override: true,
        daily_digest_enabled: false,
    };

    let params_digest_str =
        canonical_params_digest_str(&raw_body).map_err(|e| ApiError::new(e, request_id.clone()))?;
    let params_digest_bytes = digest_str_to_bytes(&params_digest_str)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let scope_digest_str =
        compute_target_scope_digest(&[]).map_err(|e| ApiError::new(e, request_id.clone()))?;
    let scope_digest_bytes =
        digest_str_to_bytes(&scope_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let req_digest_str = canonical_request_digest(ACTION_CHANNEL_CREATE, None, &raw_body)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let req_digest_bytes =
        digest_str_to_bytes(&req_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let deps_c = Arc::clone(&deps);
        let principal = auth.principal.clone();
        let req_id_str = request_id.0.clone();
        let source_ip = auth.source_ip;
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: ACTION_CHANNEL_CREATE.to_string(),
            request_digest: req_digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["notifications:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let mut tx = begin_rls_tx(deps_c.repo.pool(), &principal).await?;
                if deps_c.enforce_confirmation {
                    D16Repo::verify_and_consume_confirmation_in_tx(
                        &mut tx,
                        &principal,
                        &token_hash,
                        ACTION_CHANNEL_CREATE,
                        &scope_digest_bytes,
                        &params_digest_bytes,
                        now,
                    )
                    .await?;
                }
                let created = D16Repo::create_channel_in_tx(
                    &mut tx,
                    &principal,
                    &input,
                    &*deps_c.cipher,
                    Some(&req_id_str),
                    source_ip,
                )
                .await?;
                tx.commit()
                    .await
                    .map_err(|e| CoreError::new(ErrorCode::DatabaseError, e.to_string()))?;
                Ok((
                    StatusCode::CREATED.as_u16(),
                    NotificationChannelDto::from(created),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let IdempotencyLookup::Replay {
            http_status,
            response_body,
        } = D16Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            ACTION_CHANNEL_CREATE,
            &key.0,
            &req_digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            tx.commit().await.ok();
            return Ok(build_replay_response(
                http_status,
                response_body,
                &request_id,
            ));
        }
    }

    if deps.enforce_confirmation {
        D16Repo::verify_and_consume_confirmation_in_tx(
            &mut tx,
            &auth.principal,
            &token_hash,
            ACTION_CHANNEL_CREATE,
            &scope_digest_bytes,
            &params_digest_bytes,
            now,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    }

    let created = D16Repo::create_channel_in_tx(
        &mut tx,
        &auth.principal,
        &input,
        &*deps.cipher,
        Some(&request_id.0),
        auth.source_ip,
    )
    .await
    .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let resp_dto = NotificationChannelDto::from(created);
    if let Some(ref key) = idem_key {
        let resp_val = serde_json::to_value(&resp_dto).unwrap_or_else(|_| json!({}));
        D16Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: ACTION_CHANNEL_CREATE,
                idempotency_key: &key.0,
                request_digest: &req_digest_bytes,
                http_status: StatusCode::CREATED.as_u16(),
                response_body: &resp_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    }

    tx.commit().await.map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::DatabaseError, e.to_string()),
            request_id.clone(),
        )
    })?;

    let mut resp = (StatusCode::CREATED, Json(resp_dto)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn update_notification_channel(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_write_access(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let now = deps.clock.now_utc();
    let token_hash = if deps.enforce_confirmation {
        require_recent_reauth(&auth.principal, now)
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let raw_tok = confirm_token.as_deref().ok_or_else(|| {
            ApiError::new(
                CoreError::new(
                    ErrorCode::ConfirmationRequired,
                    "X-Confirmation-Token header is required for channel config mutations",
                ),
                request_id.clone(),
            )
        })?;
        sha256_token_bytes(raw_tok.as_bytes())
    } else {
        Vec::new()
    };

    let channel_id = parse_channel_id(&id_raw, &request_id)?;
    let Json(raw_body) = body.map_err(|e| ApiError::from_json_rejection(e, request_id.clone()))?;
    let dto: UpdateNotificationChannelRequestDto = serde_json::from_value(raw_body.clone())
        .map_err(|e| {
            ApiError::validation(
                request_id.clone(),
                format!("Invalid UpdateNotificationChannelRequest: {e}"),
                vec![],
            )
        })?;

    if dto.is_system_fault_recipient == Some(true) && !auth.principal.role.is_super_admin() {
        return Err(ApiError::forbidden(
            request_id,
            "FORBIDDEN",
            "only super_admin may configure system_fault notification channels",
        ));
    }

    let params_digest_str =
        canonical_params_digest_str(&raw_body).map_err(|e| ApiError::new(e, request_id.clone()))?;
    let params_digest_bytes = digest_str_to_bytes(&params_digest_str)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let scope_digest_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: channel_id.0.to_string(),
        generation: 1,
    }])
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let scope_digest_bytes =
        digest_str_to_bytes(&scope_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let target_str = channel_id.0.to_string();
    let req_digest_str =
        canonical_request_digest(ACTION_CHANNEL_UPDATE, Some(&target_str), &raw_body)
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let req_digest_bytes =
        digest_str_to_bytes(&req_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let deps_c = Arc::clone(&deps);
        let principal = auth.principal.clone();
        let req_id_str = request_id.0.clone();
        let source_ip = auth.source_ip;
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: ACTION_CHANNEL_UPDATE.to_string(),
            request_digest: req_digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["notifications:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let existing = deps_c
                    .repo
                    .get_channel(&principal, channel_id)
                    .await?
                    .ok_or_else(|| {
                        CoreError::new(ErrorCode::NotFound, "Notification channel not found")
                    })?;

                let patch = build_channel_update_patch(&deps_c, &existing, &dto).await?;
                let mut tx = begin_rls_tx(deps_c.repo.pool(), &principal).await?;
                if existing.is_enabled && patch.is_enabled == Some(false) {
                    if let Some(owner_uid) = existing.tenant_user_id {
                        if D32Repo::would_leave_zero_critical_channels_with_auto_destroy(
                            &mut tx,
                            owner_uid,
                            channel_id.0,
                        )
                        .await?
                        {
                            return Err(CoreError::new(
                                ErrorCode::ResourceConflict,
                                "cannot disable last active critical notification channel while auto-destroy rules or countdowns are active",
                            ));
                        }
                    }
                }
                if deps_c.enforce_confirmation {
                    D16Repo::verify_and_consume_confirmation_in_tx(
                        &mut tx,
                        &principal,
                        &token_hash,
                        ACTION_CHANNEL_UPDATE,
                        &scope_digest_bytes,
                        &params_digest_bytes,
                        now,
                    )
                    .await?;
                }
                let updated = D16Repo::update_channel_in_tx(
                    &mut tx,
                    &principal,
                    channel_id,
                    &patch,
                    &*deps_c.cipher,
                    Some(&req_id_str),
                    source_ip,
                )
                .await?
                .ok_or_else(|| {
                    CoreError::new(ErrorCode::NotFound, "Notification channel not found")
                })?;
                tx.commit()
                    .await
                    .map_err(|e| CoreError::new(ErrorCode::DatabaseError, e.to_string()))?;
                Ok((
                    StatusCode::OK.as_u16(),
                    NotificationChannelDto::from(updated),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let IdempotencyLookup::Replay {
            http_status,
            response_body,
        } = D16Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            ACTION_CHANNEL_UPDATE,
            &key.0,
            &req_digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            tx.commit().await.ok();
            return Ok(build_replay_response(
                http_status,
                response_body,
                &request_id,
            ));
        }
    }

    let existing = deps
        .repo
        .get_channel(&auth.principal, channel_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "Notification channel not found"))?;

    let patch = build_channel_update_patch(&deps, &existing, &dto)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if existing.is_enabled && patch.is_enabled == Some(false) {
        if let Some(owner_uid) = existing.tenant_user_id {
            if D32Repo::would_leave_zero_critical_channels_with_auto_destroy(
                &mut tx,
                owner_uid,
                channel_id.0,
            )
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?
            {
                return Err(ApiError::new(
                    CoreError::new(
                        ErrorCode::ResourceConflict,
                        "cannot disable last active critical notification channel while auto-destroy rules or countdowns are active",
                    ),
                    request_id,
                ));
            }
        }
    }

    if deps.enforce_confirmation {
        D16Repo::verify_and_consume_confirmation_in_tx(
            &mut tx,
            &auth.principal,
            &token_hash,
            ACTION_CHANNEL_UPDATE,
            &scope_digest_bytes,
            &params_digest_bytes,
            now,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    }

    let updated = D16Repo::update_channel_in_tx(
        &mut tx,
        &auth.principal,
        channel_id,
        &patch,
        &*deps.cipher,
        Some(&request_id.0),
        auth.source_ip,
    )
    .await
    .map_err(|e| ApiError::new(e, request_id.clone()))?
    .ok_or_else(|| ApiError::not_found(request_id.clone(), "Notification channel not found"))?;

    let resp_dto = NotificationChannelDto::from(updated);
    if let Some(ref key) = idem_key {
        let resp_val = serde_json::to_value(&resp_dto).unwrap_or_else(|_| json!({}));
        D16Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: ACTION_CHANNEL_UPDATE,
                idempotency_key: &key.0,
                request_digest: &req_digest_bytes,
                http_status: StatusCode::OK.as_u16(),
                response_body: &resp_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    }

    tx.commit().await.map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::DatabaseError, e.to_string()),
            request_id.clone(),
        )
    })?;

    let mut resp = (StatusCode::OK, Json(resp_dto)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn delete_notification_channel(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalConfirmationToken(confirm_token): OptionalConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    require_write_access(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let now = deps.clock.now_utc();
    let token_hash = if deps.enforce_confirmation {
        require_recent_reauth(&auth.principal, now)
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let raw_tok = confirm_token.as_deref().ok_or_else(|| {
            ApiError::new(
                CoreError::new(
                    ErrorCode::ConfirmationRequired,
                    "X-Confirmation-Token header is required for channel config mutations",
                ),
                request_id.clone(),
            )
        })?;
        sha256_token_bytes(raw_tok.as_bytes())
    } else {
        Vec::new()
    };

    let channel_id = parse_channel_id(&id_raw, &request_id)?;
    let empty_params = json!({});
    let params_digest_str = canonical_params_digest_str(&empty_params)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let params_digest_bytes = digest_str_to_bytes(&params_digest_str)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let scope_digest_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: channel_id.0.to_string(),
        generation: 1,
    }])
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let scope_digest_bytes =
        digest_str_to_bytes(&scope_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let target_str = channel_id.0.to_string();
    let req_digest_str =
        canonical_request_digest(ACTION_CHANNEL_DELETE, Some(&target_str), &empty_params)
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let req_digest_bytes =
        digest_str_to_bytes(&req_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let deps_c = Arc::clone(&deps);
        let principal = auth.principal.clone();
        let req_id_str = request_id.0.clone();
        let source_ip = auth.source_ip;
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: ACTION_CHANNEL_DELETE.to_string(),
            request_digest: req_digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["notifications:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let mut tx = begin_rls_tx(deps_c.repo.pool(), &principal).await?;
                if let Some(existing) = deps_c.repo.get_channel(&principal, channel_id).await? {
                    if let Some(owner_uid) = existing.tenant_user_id {
                        if D32Repo::would_leave_zero_critical_channels_with_auto_destroy(
                            &mut tx,
                            owner_uid,
                            channel_id.0,
                        )
                        .await?
                        {
                            return Err(CoreError::new(
                                ErrorCode::ResourceConflict,
                                "cannot delete last active critical notification channel while auto-destroy rules or countdowns are active",
                            ));
                        }
                    }
                }
                if deps_c.enforce_confirmation {
                    D16Repo::verify_and_consume_confirmation_in_tx(
                        &mut tx,
                        &principal,
                        &token_hash,
                        ACTION_CHANNEL_DELETE,
                        &scope_digest_bytes,
                        &params_digest_bytes,
                        now,
                    )
                    .await?;
                }
                let deleted = D16Repo::delete_channel_in_tx(
                    &mut tx,
                    &principal,
                    channel_id,
                    Some(&req_id_str),
                    source_ip,
                )
                .await?;
                if !deleted {
                    return Err(CoreError::new(
                        ErrorCode::NotFound,
                        "Notification channel not found",
                    ));
                }
                tx.commit()
                    .await
                    .map_err(|e| CoreError::new(ErrorCode::DatabaseError, e.to_string()))?;
                Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let IdempotencyLookup::Replay {
            http_status,
            response_body,
        } = D16Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            ACTION_CHANNEL_DELETE,
            &key.0,
            &req_digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            tx.commit().await.ok();
            return Ok(build_replay_response(
                http_status,
                response_body,
                &request_id,
            ));
        }
    }

    if let Some(existing) = deps
        .repo
        .get_channel(&auth.principal, channel_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
    {
        if let Some(owner_uid) = existing.tenant_user_id {
            if D32Repo::would_leave_zero_critical_channels_with_auto_destroy(
                &mut tx,
                owner_uid,
                channel_id.0,
            )
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?
            {
                return Err(ApiError::new(
                    CoreError::new(
                        ErrorCode::ResourceConflict,
                        "cannot delete last active critical notification channel while auto-destroy rules or countdowns are active",
                    ),
                    request_id,
                ));
            }
        }
    }

    if deps.enforce_confirmation {
        D16Repo::verify_and_consume_confirmation_in_tx(
            &mut tx,
            &auth.principal,
            &token_hash,
            ACTION_CHANNEL_DELETE,
            &scope_digest_bytes,
            &params_digest_bytes,
            now,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    }

    let deleted = D16Repo::delete_channel_in_tx(
        &mut tx,
        &auth.principal,
        channel_id,
        Some(&request_id.0),
        auth.source_ip,
    )
    .await
    .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if !deleted {
        return Err(ApiError::not_found(
            request_id,
            "Notification channel not found",
        ));
    }

    let body_val = json!({ "deleted": true });
    if let Some(ref key) = idem_key {
        D16Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: ACTION_CHANNEL_DELETE,
                idempotency_key: &key.0,
                request_digest: &req_digest_bytes,
                http_status: StatusCode::OK.as_u16(),
                response_body: &body_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    }

    tx.commit().await.map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::DatabaseError, e.to_string()),
            request_id.clone(),
        )
    })?;

    let mut resp = (StatusCode::OK, Json(body_val)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn test_notification_channel(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    require_write_access(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let channel_id = parse_channel_id(&id_raw, &request_id)?;
    let now = deps.clock.now_utc();

    let target_str = channel_id.0.to_string();
    let empty_params = json!({});
    let req_digest_str =
        canonical_request_digest(ACTION_CHANNEL_TEST, Some(&target_str), &empty_params)
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let req_digest_bytes =
        digest_str_to_bytes(&req_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let deps_c = Arc::clone(&deps);
        let principal = auth.principal.clone();
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: ACTION_CHANNEL_TEST.to_string(),
            request_digest: req_digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["notifications:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let delivery = execute_channel_test(&deps_c, &principal, channel_id, now).await?;
                Ok((StatusCode::OK.as_u16(), delivery))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    if let Some(ref key) = idem_key {
        let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        if let IdempotencyLookup::Replay {
            http_status,
            response_body,
        } = D16Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            ACTION_CHANNEL_TEST,
            &key.0,
            &req_digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            tx.commit().await.ok();
            return Ok(build_replay_response(
                http_status,
                response_body,
                &request_id,
            ));
        }
        tx.commit().await.ok();
    }

    let delivery = execute_channel_test(&deps, &auth.principal, channel_id, now)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(ref key) = idem_key {
        let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let resp_val = serde_json::to_value(&delivery).unwrap_or_else(|_| json!({}));
        D16Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: ACTION_CHANNEL_TEST,
                idempotency_key: &key.0,
                request_digest: &req_digest_bytes,
                http_status: StatusCode::OK.as_u16(),
                response_body: &resp_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
        tx.commit().await.ok();
    }

    let mut resp = (StatusCode::OK, Json(delivery)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn execute_channel_test(
    deps: &D16HttpDeps,
    principal: &cp_core::AuthPrincipal,
    channel_id: NotificationChannelId,
    now: DateTime<Utc>,
) -> CoreResult<NotificationDeliveryDto> {
    let channel = deps
        .repo
        .get_channel(principal, channel_id)
        .await?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Notification channel not found"))?;

    let secrets_json = D16Repo::decrypt_channel_secrets(&channel, &*deps.cipher)?;
    let mut merged_for_egress = channel.config_json.clone();
    if let (Some(dst), Some(src)) = (merged_for_egress.as_object_mut(), secrets_json.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    validate_channel_egress(deps, channel.channel_type, &merged_for_egress).await?;

    let event_id = Uuid::new_v4();
    let outbox = deps
        .repo
        .enqueue_outbox_worker(&EnqueueOutboxInput {
            tenant_user_id: channel.tenant_user_id,
            channel_id: channel.id,
            event_id,
            event_type: "notification.test".to_string(),
            severity: NotificationSeverity::Info,
            dedupe_key: Some(format!("test:{}:{}", channel.id.0, event_id)),
            payload_redacted: json!({
                "event_id": event_id.to_string(),
                "category": "notification.test",
                "severity": "info",
                "title": "CloudPilot Notification Channel Test",
                "summary": format!("Test delivery to {}", channel.masked_target()),
            }),
            max_attempts: 1,
            next_attempt_at: Some(now),
        })
        .await?;

    let c08 = C08Repo::new(deps.repo.system_pool().clone());
    let _claimed = c08.claim_pending_outbox_batch(10, now, 60).await?;

    let send_res: CoreResult<NotificationReceipt> = deps
        .manager
        .send_test(
            channel.id,
            channel.channel_type,
            &channel.config_json,
            &secrets_json,
            channel.tenant_user_id,
            now,
        )
        .await;

    let final_row = match send_res {
        Ok(receipt) if receipt.accepted => {
            let _ = deps
                .repo
                .record_channel_test_result(principal, channel.id, true, now)
                .await?;
            c08.mark_outbox_accepted(
                outbox.row.id,
                Some(&receipt.receipt_id),
                receipt.received_at,
            )
            .await?
        }
        Ok(receipt) => {
            let _ = deps
                .repo
                .record_channel_test_result(principal, channel.id, false, now)
                .await?;
            let reason = redact_notification_text(
                receipt
                    .message
                    .as_deref()
                    .unwrap_or("test delivery rejected by provider"),
            );
            c08.mark_outbox_retry_or_failed(outbox.row.id, &reason, false, now, 15)
                .await?
        }
        Err(err) => {
            let _ = deps
                .repo
                .record_channel_test_result(principal, channel.id, false, now)
                .await?;
            let reason = redact_notification_text(&err.message);
            c08.mark_outbox_retry_or_failed(outbox.row.id, &reason, false, now, 15)
                .await?
        }
    };

    Ok(NotificationDeliveryDto::from(final_row))
}

// ============================================================================
// Rules / Subscriptions Handlers
// ============================================================================

async fn list_notification_rules(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    pagination: PaginationParams,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;

    if let Some(ref sb) = pagination.sort_by {
        if !sb.is_empty() && sb != "id" {
            return Err(ApiError::validation(
                request_id,
                format!("unsupported sort_by '{sb}'"),
                vec![ErrorDetail {
                    field: "sort_by".to_string(),
                    reason: "must be id".to_string(),
                    code: Some("INVALID_ENUM".to_string()),
                }],
            ));
        }
    }

    let raw_cursor: Option<KeysetCursor> = pagination
        .decode_keyset_cursor()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let cursor_id: Option<Uuid> = raw_cursor
        .map(|kc| parse_uuid_param(&kc.tie_id, "cursor.id", &request_id))
        .transpose()?;

    let (rows, has_more) = deps
        .repo
        .list_rules(
            &auth.principal,
            pagination.limit,
            cursor_id,
            pagination.sort_dir,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let items: Vec<NotificationRuleDto> = rows.into_iter().map(NotificationRuleDto::from).collect();
    let resolved_sort = ResolvedSort {
        sort_by: "id".to_string(),
        sort_dir: pagination.sort_dir,
        tie_breaker: "id".to_string(),
    };
    let next_cursor = if has_more {
        items.last().and_then(|last| {
            KeysetCursor::new(json!(last.id), last.id.clone())
                .encode()
                .ok()
        })
    } else {
        None
    };

    let body = PaginatedResponse::new(
        items,
        PaginationMeta {
            limit: pagination.limit,
            next_cursor,
            has_more,
            total_count: None,
            sort_by: resolved_sort.sort_by,
            sort_dir: resolved_sort.sort_dir,
        },
    );
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn get_notification_rule(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id_raw): Path<String>,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let rule_id = parse_uuid_param(&id_raw, "rule id", &request_id)?;

    let rule = deps
        .repo
        .get_rule(&auth.principal, rule_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| ApiError::not_found(request_id.clone(), "Notification rule not found"))?;

    let mut resp = (StatusCode::OK, Json(NotificationRuleDto::from(rule))).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn create_notification_rule(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_write_access(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let now = deps.clock.now_utc();

    let Json(raw_body) = body.map_err(|e| ApiError::from_json_rejection(e, request_id.clone()))?;
    let dto: UpsertNotificationRuleRequestDto =
        serde_json::from_value(raw_body.clone()).map_err(|e| {
            ApiError::validation(
                request_id.clone(),
                format!("Invalid NotificationRule payload: {e}"),
                vec![],
            )
        })?;
    let db_input = parse_rule_input(dto, &request_id)?;

    let req_digest_str = canonical_request_digest(ACTION_RULE_CREATE, None, &raw_body)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let req_digest_bytes =
        digest_str_to_bytes(&req_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let deps_c = Arc::clone(&deps);
        let principal = auth.principal.clone();
        let req_id_str = request_id.0.clone();
        let source_ip = auth.source_ip;
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: ACTION_RULE_CREATE.to_string(),
            request_digest: req_digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["notifications:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let created = deps_c
                    .repo
                    .create_rule(&principal, &db_input, Some(&req_id_str), source_ip)
                    .await?;
                Ok((
                    StatusCode::CREATED.as_u16(),
                    NotificationRuleDto::from(created),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let IdempotencyLookup::Replay {
            http_status,
            response_body,
        } = D16Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            ACTION_RULE_CREATE,
            &key.0,
            &req_digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            tx.commit().await.ok();
            return Ok(build_replay_response(
                http_status,
                response_body,
                &request_id,
            ));
        }
    }

    let created = D16Repo::create_rule_in_tx(
        &mut tx,
        &auth.principal,
        &db_input,
        Some(&request_id.0),
        auth.source_ip,
    )
    .await
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let resp_dto = NotificationRuleDto::from(created);

    if let Some(ref key) = idem_key {
        let resp_val = serde_json::to_value(&resp_dto).unwrap_or_else(|_| json!({}));
        D16Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: ACTION_RULE_CREATE,
                idempotency_key: &key.0,
                request_digest: &req_digest_bytes,
                http_status: StatusCode::CREATED.as_u16(),
                response_body: &resp_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    }

    tx.commit().await.map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::DatabaseError, e.to_string()),
            request_id.clone(),
        )
    })?;

    let mut resp = (StatusCode::CREATED, Json(resp_dto)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn update_notification_rule(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_write_access(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let now = deps.clock.now_utc();
    let rule_id = parse_uuid_param(&id_raw, "rule id", &request_id)?;

    let Json(raw_body) = body.map_err(|e| ApiError::from_json_rejection(e, request_id.clone()))?;
    let dto: UpsertNotificationRuleRequestDto =
        serde_json::from_value(raw_body.clone()).map_err(|e| {
            ApiError::validation(
                request_id.clone(),
                format!("Invalid NotificationRule payload: {e}"),
                vec![],
            )
        })?;
    let db_input = parse_rule_input(dto, &request_id)?;

    let target_str = rule_id.to_string();
    let req_digest_str = canonical_request_digest(ACTION_RULE_UPDATE, Some(&target_str), &raw_body)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let req_digest_bytes =
        digest_str_to_bytes(&req_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let deps_c = Arc::clone(&deps);
        let principal = auth.principal.clone();
        let req_id_str = request_id.0.clone();
        let source_ip = auth.source_ip;
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: ACTION_RULE_UPDATE.to_string(),
            request_digest: req_digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["notifications:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let updated = deps_c
                    .repo
                    .update_rule(&principal, rule_id, &db_input, Some(&req_id_str), source_ip)
                    .await?
                    .ok_or_else(|| {
                        CoreError::new(ErrorCode::NotFound, "Notification rule not found")
                    })?;
                Ok((StatusCode::OK.as_u16(), NotificationRuleDto::from(updated)))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let IdempotencyLookup::Replay {
            http_status,
            response_body,
        } = D16Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            ACTION_RULE_UPDATE,
            &key.0,
            &req_digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            tx.commit().await.ok();
            return Ok(build_replay_response(
                http_status,
                response_body,
                &request_id,
            ));
        }
    }

    let updated = D16Repo::update_rule_in_tx(
        &mut tx,
        &auth.principal,
        rule_id,
        &db_input,
        Some(&request_id.0),
        auth.source_ip,
    )
    .await
    .map_err(|e| ApiError::new(e, request_id.clone()))?
    .ok_or_else(|| ApiError::not_found(request_id.clone(), "Notification rule not found"))?;
    let resp_dto = NotificationRuleDto::from(updated);

    if let Some(ref key) = idem_key {
        let resp_val = serde_json::to_value(&resp_dto).unwrap_or_else(|_| json!({}));
        D16Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: ACTION_RULE_UPDATE,
                idempotency_key: &key.0,
                request_digest: &req_digest_bytes,
                http_status: StatusCode::OK.as_u16(),
                response_body: &resp_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    }

    tx.commit().await.map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::DatabaseError, e.to_string()),
            request_id.clone(),
        )
    })?;

    let mut resp = (StatusCode::OK, Json(resp_dto)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn delete_notification_rule(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    require_write_access(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let now = deps.clock.now_utc();
    let rule_id = parse_uuid_param(&id_raw, "rule id", &request_id)?;

    let target_str = rule_id.to_string();
    let empty = json!({});
    let req_digest_str = canonical_request_digest(ACTION_RULE_DELETE, Some(&target_str), &empty)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let req_digest_bytes =
        digest_str_to_bytes(&req_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let deps_c = Arc::clone(&deps);
        let principal = auth.principal.clone();
        let req_id_str = request_id.0.clone();
        let source_ip = auth.source_ip;
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: ACTION_RULE_DELETE.to_string(),
            request_digest: req_digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["notifications:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let deleted = deps_c
                    .repo
                    .delete_rule(&principal, rule_id, Some(&req_id_str), source_ip)
                    .await?;
                if !deleted {
                    return Err(CoreError::new(
                        ErrorCode::NotFound,
                        "Notification rule not found",
                    ));
                }
                Ok((StatusCode::OK.as_u16(), json!({ "deleted": true })))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let IdempotencyLookup::Replay {
            http_status,
            response_body,
        } = D16Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            ACTION_RULE_DELETE,
            &key.0,
            &req_digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            tx.commit().await.ok();
            return Ok(build_replay_response(
                http_status,
                response_body,
                &request_id,
            ));
        }
    }

    let deleted = D16Repo::delete_rule_in_tx(
        &mut tx,
        &auth.principal,
        rule_id,
        Some(&request_id.0),
        auth.source_ip,
    )
    .await
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    if !deleted {
        return Err(ApiError::not_found(
            request_id,
            "Notification rule not found",
        ));
    }

    let body_val = json!({ "deleted": true });
    if let Some(ref key) = idem_key {
        D16Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: ACTION_RULE_DELETE,
                idempotency_key: &key.0,
                request_digest: &req_digest_bytes,
                http_status: StatusCode::OK.as_u16(),
                response_body: &body_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    }

    tx.commit().await.map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::DatabaseError, e.to_string()),
            request_id.clone(),
        )
    })?;

    let mut resp = (StatusCode::OK, Json(body_val)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

// ============================================================================
// Daily Digest Config Handlers
// ============================================================================

async fn get_digest_config(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;

    let cfg = deps
        .repo
        .get_digest_config(&auth.principal)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut resp = (StatusCode::OK, Json(NotificationDigestConfigDto::from(cfg))).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn update_digest_config(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    require_write_access(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let now = deps.clock.now_utc();

    let Json(raw_body) = body.map_err(|e| ApiError::from_json_rejection(e, request_id.clone()))?;
    let dto: NotificationDigestConfigDto =
        serde_json::from_value(raw_body.clone()).map_err(|e| {
            ApiError::validation(
                request_id.clone(),
                format!("Invalid NotificationDigestConfig: {e}"),
                vec![],
            )
        })?;

    let mut parsed_channels = Vec::with_capacity(dto.channel_ids.len());
    for raw_cid in &dto.channel_ids {
        parsed_channels.push(parse_channel_id(raw_cid, &request_id)?);
    }

    let db_cfg = NotificationDigestConfigRecord {
        enabled: dto.enabled,
        send_time_local: dto.send_time_local,
        timezone: dto.timezone,
        channel_ids: parsed_channels,
    };

    let req_digest_str = canonical_request_digest(ACTION_DIGEST_UPDATE, None, &raw_body)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let req_digest_bytes =
        digest_str_to_bytes(&req_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let deps_c = Arc::clone(&deps);
        let principal = auth.principal.clone();
        let req_id_str = request_id.0.clone();
        let source_ip = auth.source_ip;
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: ACTION_DIGEST_UPDATE.to_string(),
            request_digest: req_digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["notifications:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let updated = deps_c
                    .repo
                    .update_digest_config(&principal, &db_cfg, Some(&req_id_str), source_ip)
                    .await?;
                Ok((
                    StatusCode::OK.as_u16(),
                    NotificationDigestConfigDto::from(updated),
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(ref key) = idem_key {
        if let IdempotencyLookup::Replay {
            http_status,
            response_body,
        } = D16Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            ACTION_DIGEST_UPDATE,
            &key.0,
            &req_digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            tx.commit().await.ok();
            return Ok(build_replay_response(
                http_status,
                response_body,
                &request_id,
            ));
        }
    }

    let updated = D16Repo::update_digest_config_in_tx(
        &mut tx,
        &auth.principal,
        &db_cfg,
        Some(&request_id.0),
        auth.source_ip,
    )
    .await
    .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let resp_dto = NotificationDigestConfigDto::from(updated);

    if let Some(ref key) = idem_key {
        let resp_val = serde_json::to_value(&resp_dto).unwrap_or_else(|_| json!({}));
        D16Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: ACTION_DIGEST_UPDATE,
                idempotency_key: &key.0,
                request_digest: &req_digest_bytes,
                http_status: StatusCode::OK.as_u16(),
                response_body: &resp_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    }

    tx.commit().await.map_err(|e| {
        ApiError::new(
            CoreError::new(ErrorCode::DatabaseError, e.to_string()),
            request_id.clone(),
        )
    })?;

    let mut resp = (StatusCode::OK, Json(resp_dto)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

// ============================================================================
// Delivery History, Resend & Signed Unsubscribe Handlers
// ============================================================================

async fn list_notification_history(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    pagination: PaginationParams,
    query: Result<Query<HistoryQueryParams>, QueryRejection>,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let Query(q) = query.map_err(|e| ApiError::from_query_rejection(e, request_id.clone()))?;

    if let Some(ref sb) = pagination.sort_by {
        if !sb.is_empty() && sb != "created_at" {
            return Err(ApiError::validation(
                request_id,
                format!("unsupported sort_by '{sb}'"),
                vec![ErrorDetail {
                    field: "sort_by".to_string(),
                    reason: "must be created_at".to_string(),
                    code: Some("INVALID_ENUM".to_string()),
                }],
            ));
        }
    }

    let status_filter = match q.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some("pending") => Some(NotificationOutboxStatus::Pending),
        Some("sending") => Some(NotificationOutboxStatus::Sending),
        Some("accepted") => Some(NotificationOutboxStatus::Accepted),
        Some("delivered") => Some(NotificationOutboxStatus::Delivered),
        Some("failed") => Some(NotificationOutboxStatus::Failed),
        Some("suppressed") => Some(NotificationOutboxStatus::Suppressed),
        Some(other) => {
            return Err(ApiError::validation(
                request_id,
                format!("invalid notification status '{other}'"),
                vec![ErrorDetail {
                    field: "status".to_string(),
                    reason: "invalid status enum".to_string(),
                    code: Some("INVALID_ENUM".to_string()),
                }],
            ));
        }
    };

    let raw_cursor: Option<KeysetCursor> = pagination
        .decode_keyset_cursor()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let cursor_parsed: Option<HistoryKeysetCursor> = raw_cursor
        .map(|kc| -> Result<HistoryKeysetCursor, ApiError> {
            let id = parse_uuid_param(&kc.tie_id, "cursor.id", &request_id)?;
            let ts_str = kc.sort_value.as_str().ok_or_else(|| {
                ApiError::validation(
                    request_id.clone(),
                    "invalid history pagination cursor timestamp",
                    vec![],
                )
            })?;
            let created_at = DateTime::parse_from_rfc3339(ts_str)
                .map_err(|_| {
                    ApiError::validation(
                        request_id.clone(),
                        "invalid history pagination cursor timestamp",
                        vec![],
                    )
                })?
                .with_timezone(&Utc);
            Ok(HistoryKeysetCursor { created_at, id })
        })
        .transpose()?;

    let (rows, has_more) = deps
        .repo
        .list_history(
            &auth.principal,
            &NotificationOutboxFilter {
                status: status_filter,
            },
            pagination.limit,
            cursor_parsed.as_ref(),
            pagination.sort_dir,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let items: Vec<NotificationDeliveryDto> = rows
        .into_iter()
        .map(NotificationDeliveryDto::from)
        .collect();
    let resolved_sort = ResolvedSort {
        sort_by: "created_at".to_string(),
        sort_dir: pagination.sort_dir,
        tie_breaker: "id".to_string(),
    };
    let next_cursor = if has_more {
        items.last().and_then(|last| {
            KeysetCursor::new(json!(last.created_at), last.id.clone())
                .encode()
                .ok()
        })
    } else {
        None
    };

    let body = PaginatedResponse::new(
        items,
        PaginationMeta {
            limit: pagination.limit,
            next_cursor,
            has_more,
            total_count: None,
            sort_by: resolved_sort.sort_by,
            sort_dir: resolved_sort.sort_dir,
        },
    );
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn get_notification_history_item(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    Path(id_raw): Path<String>,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let outbox_id =
        NotificationOutboxId::from(parse_uuid_param(&id_raw, "delivery id", &request_id)?);

    let row = deps
        .repo
        .get_history_item(&auth.principal, outbox_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::not_found(request_id.clone(), "Notification delivery not found")
        })?;

    let mut resp = (StatusCode::OK, Json(NotificationDeliveryDto::from(row))).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn resend_notification(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    Path(id_raw): Path<String>,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    require_write_access(&auth, &request_id)?;
    let deps = require_deps(maybe_deps, &request_id)?;
    let now = deps.clock.now_utc();
    let outbox_id =
        NotificationOutboxId::from(parse_uuid_param(&id_raw, "delivery id", &request_id)?);

    let target_str = outbox_id.0.to_string();
    let empty = json!({});
    let req_digest_str = canonical_request_digest(ACTION_HISTORY_RESEND, Some(&target_str), &empty)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let req_digest_bytes =
        digest_str_to_bytes(&req_digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    let accepted_dto = AsyncAcceptedDto {
        job_id: None,
        batch_id: None,
        status: JobStatus::Queued,
        status_url: format!("/api/v1/notifications/history/{}", outbox_id.0),
        message: Some("Notification resend queued".to_string()),
    };

    if let Some(Extension(c12)) = maybe_c12 {
        let deps_c = Arc::clone(&deps);
        let principal = auth.principal.clone();
        let req_id_str = request_id.0.clone();
        let source_ip = auth.source_ip;
        let dto_c = accepted_dto.clone();
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key: idem_key,
            action: ACTION_HISTORY_RESEND.to_string(),
            request_digest: req_digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["notifications:write", "admin", "*"],
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, move || async move {
                let _ = deps_c
                    .repo
                    .resend_history_item(&principal, outbox_id, now, Some(&req_id_str), source_ip)
                    .await?;
                Ok((StatusCode::ACCEPTED.as_u16(), dto_c))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    if let Some(ref key) = idem_key {
        let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        if let IdempotencyLookup::Replay {
            http_status,
            response_body,
        } = D16Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            ACTION_HISTORY_RESEND,
            &key.0,
            &req_digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        {
            tx.commit().await.ok();
            return Ok(build_replay_response(
                http_status,
                response_body,
                &request_id,
            ));
        }
        tx.commit().await.ok();
    }

    let _ = deps
        .repo
        .resend_history_item(
            &auth.principal,
            outbox_id,
            now,
            Some(&request_id.0),
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(ref key) = idem_key {
        let mut tx = begin_rls_tx(deps.repo.pool(), &auth.principal)
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        let resp_val = serde_json::to_value(&accepted_dto).unwrap_or_else(|_| json!({}));
        D16Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: ACTION_HISTORY_RESEND,
                idempotency_key: &key.0,
                request_digest: &req_digest_bytes,
                http_status: StatusCode::ACCEPTED.as_u16(),
                response_body: &resp_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
        tx.commit().await.ok();
    }

    let mut resp = (StatusCode::ACCEPTED, Json(accepted_dto)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn unsubscribe_notification(
    ExtractedRequestId(request_id): ExtractedRequestId,
    maybe_deps: Option<Extension<Arc<D16HttpDeps>>>,
    body: Result<Json<UnsubscribeRequestDto>, JsonRejection>,
) -> Result<Response, ApiError> {
    let deps = require_deps(maybe_deps, &request_id)?;
    let Json(req) = body.map_err(|e| ApiError::from_json_rejection(e, request_id.clone()))?;

    if req.token.trim().len() < 16 {
        return Err(ApiError::validation(
            request_id,
            "unsubscribe token must be at least 16 characters",
            vec![ErrorDetail {
                field: "token".to_string(),
                reason: "minLength 16".to_string(),
                code: Some("TOO_SHORT".to_string()),
            }],
        ));
    }

    let now = deps.clock.now_utc();
    let claims = verify_unsubscribe_token(&deps.unsubscribe_secret, &req.token, now)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let unsubscribed = deps
        .repo
        .unsubscribe_channel_event_verified(claims.user_id, claims.channel_id, &claims.event_type)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut resp = (
        StatusCode::OK,
        Json(json!({ "unsubscribed": unsubscribed })),
    )
        .into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

// ============================================================================
// Validation & Helper Utilities
// ============================================================================

fn require_deps(
    maybe: Option<Extension<Arc<D16HttpDeps>>>,
    request_id: &RequestId,
) -> Result<Arc<D16HttpDeps>, ApiError> {
    maybe.map(|Extension(d)| d).ok_or_else(|| {
        ApiError::service_unavailable(request_id.clone(), "Notification service is not configured")
    })
}

fn require_read_scope(auth: &AuthContext, request_id: &RequestId) -> Result<(), ApiError> {
    if !auth.principal.has_scope("notifications:read")
        && !auth.principal.has_scope("notifications:write")
        && !auth.principal.has_scope("admin")
    {
        return Err(ApiError::forbidden(
            request_id.clone(),
            "FORBIDDEN_SCOPE",
            "API token lacks notifications:read scope",
        ));
    }
    Ok(())
}

fn require_write_access(auth: &AuthContext, request_id: &RequestId) -> Result<(), ApiError> {
    auth.require_can_mutate()
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    if !auth.principal.has_scope("notifications:write") && !auth.principal.has_scope("admin") {
        return Err(ApiError::forbidden(
            request_id.clone(),
            "FORBIDDEN_SCOPE",
            "API token lacks notifications:write scope",
        ));
    }
    Ok(())
}

fn parse_uuid_param(raw: &str, label: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::validation(
            request_id.clone(),
            format!("invalid {label} UUID"),
            vec![ErrorDetail {
                field: "id".to_string(),
                reason: "must be a valid UUID".to_string(),
                code: Some("INVALID_UUID".to_string()),
            }],
        )
    })
}

fn parse_channel_id(raw: &str, request_id: &RequestId) -> Result<NotificationChannelId, ApiError> {
    Ok(NotificationChannelId::from(parse_uuid_param(
        raw,
        "channel_id",
        request_id,
    )?))
}

fn parse_hh_mm(
    raw: Option<&str>,
    field: &str,
    request_id: &RequestId,
) -> Result<Option<NaiveTime>, ApiError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    NaiveTime::parse_from_str(s, "%H:%M")
        .map(Some)
        .map_err(|_| {
            ApiError::validation(
                request_id.clone(),
                format!("{field} must be HH:MM (24-hour)"),
                vec![ErrorDetail {
                    field: field.to_string(),
                    reason: "invalid HH:MM format".to_string(),
                    code: Some("INVALID_TIME".to_string()),
                }],
            )
        })
}

fn parse_rule_input(
    dto: UpsertNotificationRuleRequestDto,
    request_id: &RequestId,
) -> Result<CreateOrUpdateRuleDbInput, ApiError> {
    let channel_id = parse_channel_id(&dto.channel_id, request_id)?;
    let qh_start = parse_hh_mm(
        dto.quiet_hours_start.as_deref(),
        "quiet_hours_start",
        request_id,
    )?;
    let qh_end = parse_hh_mm(
        dto.quiet_hours_end.as_deref(),
        "quiet_hours_end",
        request_id,
    )?;
    if let Some(ref tz) = dto.timezone {
        if !tz.trim().is_empty() {
            parse_iana_timezone(tz.trim()).map_err(|e| ApiError::new(e, request_id.clone()))?;
        }
    }
    Ok(CreateOrUpdateRuleDbInput {
        channel_id,
        categories: dto.categories,
        min_severity: dto.min_severity,
        quiet_hours_start: qh_start,
        quiet_hours_end: qh_end,
        timezone: dto.timezone,
        urgent_bypass_quiet_hours: dto.urgent_bypass_quiet_hours,
        enabled: dto.enabled,
    })
}

async fn validate_channel_egress(
    deps: &D16HttpDeps,
    kind: NotificationChannelKind,
    raw_config: &Value,
) -> CoreResult<()> {
    let Some(target) = extract_channel_egress_target(kind, raw_config)? else {
        return Ok(());
    };
    if let Some(ref validator) = deps.egress_validator {
        match target {
            ChannelEgressTarget::Url { url, purpose } => {
                let _ = validator.validate_url(&url, purpose).await?;
            }
            ChannelEgressTarget::Socket {
                host,
                port,
                purpose,
            } => {
                let _ = validator
                    .resolve_and_verify_socket(&host, port, purpose)
                    .await?;
            }
        }
        return Ok(());
    }

    let raw_allowlist = deps.repo.list_egress_allowlist_entries().await?;
    let mut entries = Vec::with_capacity(raw_allowlist.len());
    for (cidr, purpose_str, description) in raw_allowlist {
        if let Ok(purpose) = EgressAllowlistPurpose::from_db_str(&purpose_str) {
            entries.push(EgressAllowlistEntry {
                cidr,
                purpose,
                description,
            });
        }
    }
    let validator = PolicyEgressValidator::new().with_allowlist(entries);
    match target {
        ChannelEgressTarget::Url { url, purpose } => {
            let _ = validator.validate_url(&url, purpose).await?;
        }
        ChannelEgressTarget::Socket {
            host,
            port,
            purpose,
        } => {
            let _ = validator
                .resolve_and_verify_socket(&host, port, purpose)
                .await?;
        }
    }
    Ok(())
}

async fn build_channel_update_patch(
    deps: &D16HttpDeps,
    existing: &NotificationChannelRecord,
    dto: &UpdateNotificationChannelRequestDto,
) -> CoreResult<UpdateChannelDbInput> {
    if let Some(k) = dto.kind {
        if k != existing.channel_type {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "notification channel kind cannot be changed",
            ));
        }
    }

    let (safe_config_json, secrets_plaintext) = if let Some(ref patch_cfg) = dto.config {
        let existing_secrets = D16Repo::decrypt_channel_secrets(existing, &*deps.cipher)?;
        let (safe, secrets) = merge_channel_config_update(
            existing.channel_type,
            &existing.config_json,
            &existing_secrets,
            patch_cfg,
        )?;
        let mut merged_for_egress = safe.clone();
        if let (Some(dst), Some(src)) = (merged_for_egress.as_object_mut(), secrets.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        validate_channel_egress(deps, existing.channel_type, &merged_for_egress).await?;
        let bytes = serde_json::to_vec(&secrets).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize channel secrets: {e}"),
            )
        })?;
        (Some(safe), Some(bytes))
    } else {
        (None, None)
    };

    let scope = dto.is_system_fault_recipient.map(|b| {
        if b {
            NotificationScope::SystemFault
        } else {
            NotificationScope::User
        }
    });

    Ok(UpdateChannelDbInput {
        name: dto.name.clone(),
        safe_config_json,
        secrets_plaintext,
        is_enabled: dto.enabled,
        scope,
    })
}

fn build_replay_response(
    http_status: u16,
    response_body: Value,
    request_id: &RequestId,
) -> Response {
    let status = StatusCode::from_u16(http_status).unwrap_or(StatusCode::OK);
    let body_bytes = serde_json::to_vec(&response_body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (status, [(CONTENT_TYPE, "application/json")], body_bytes).into_response();
    resp.headers_mut().insert(
        X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
        HeaderValue::from_static("true"),
    );
    set_request_id_header(resp.headers_mut(), request_id);
    resp
}
