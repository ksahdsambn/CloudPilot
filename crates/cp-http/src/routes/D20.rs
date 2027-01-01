//! Task D20: Discord Webhook notification adapter HTTP route & OpenAPI helpers (`MSG-01`).
//!
//! Notification CRUD/test/history routes (`/api/v1/notifications/*`) are owned and mounted by
//! `D16` (`crates/cp-http/src/routes/D16.rs`). `D20::router()` therefore returns an empty
//! `Router<AppState>` for `routes::build_router` assembly while exporting Discord channel config
//! validation, secret masking, `NotificationDelivery` OpenAPI DTO mapping, and `429` error helpers.

use crate::common::{ApiError, AppState};
use axum::Router;
use chrono::{DateTime, Utc};
use cp_core::{
    AuthPrincipal, CoreError, CoreResult, EgressPurpose, EgressValidator, ErrorCode,
    NotificationChannelId, NotificationMessage, NotificationOutboxStatus, NotificationReceipt,
    NotificationSeverity, RequestId,
};
use cp_providers::messaging::discord::{
    mask_discord_webhook_url, redact_url_credentials_and_tokens,
    validate_discord_webhook_url_shape, DiscordChannelConfig, DISCORD_MAX_USERNAME_CHARS,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use uuid::Uuid;

/// Pre-mounted D20 router for `cp_http::routes::build_router` (non-overlapping with `D16`).
pub fn router() -> Router<AppState> {
    Router::new()
}

/// Write-only Discord channel configuration payload inside `CreateNotificationChannelRequest.config`.
#[derive(Clone, Deserialize)]
pub struct DiscordChannelConfigInput {
    pub webhook_url: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub wait: Option<bool>,
    #[serde(default)]
    pub channel_label: Option<String>,
}

impl fmt::Debug for DiscordChannelConfigInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscordChannelConfigInput")
            .field("webhook_url", &mask_discord_webhook_url(&self.webhook_url))
            .field("username", &self.username)
            .field(
                "avatar_url",
                &self
                    .avatar_url
                    .as_deref()
                    .map(|u| redact_url_credentials_and_tokens(u, None)),
            )
            .field("thread_id", &self.thread_id)
            .field("wait", &self.wait)
            .field("channel_label", &self.channel_label)
            .finish()
    }
}

/// OpenAPI `NotificationDelivery` DTO (`design/http/openapi.yaml`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

/// Parse and validate `CreateNotificationChannelRequest.config` for `kind == discord`.
pub fn parse_discord_channel_config(raw: &Value) -> CoreResult<DiscordChannelConfig> {
    let input: DiscordChannelConfigInput = serde_json::from_value(raw.clone()).map_err(|e| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!(
                "invalid discord channel config: {}",
                redact_url_credentials_and_tokens(&e.to_string(), None)
            ),
        )
        .with_detail("config", "must contain a valid Discord webhook_url")
    })?;

    validate_discord_webhook_url_shape(&input.webhook_url)?;

    let mut cfg = DiscordChannelConfig::new(input.webhook_url.trim());
    if let Some(username) = input.username {
        let trimmed = username.trim();
        if !trimmed.is_empty() {
            if trimmed.chars().count() > DISCORD_MAX_USERNAME_CHARS {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("discord username must be <= {DISCORD_MAX_USERNAME_CHARS} characters"),
                )
                .with_detail("username", "exceeds 80 characters"));
            }
            cfg = cfg.with_username(trimmed);
        }
    }

    if let Some(avatar_url) = input.avatar_url {
        let trimmed = avatar_url.trim();
        if !trimmed.is_empty() {
            cfg = cfg.with_avatar_url(trimmed);
        }
    }

    if let Some(thread_id) = input.thread_id {
        let trimmed = thread_id.trim();
        if !trimmed.is_empty() {
            if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "discord thread_id must contain digits only",
                )
                .with_detail("thread_id", "must be a numeric Discord snowflake"));
            }
            cfg = cfg.with_thread_id(trimmed);
        }
    }

    if let Some(wait) = input.wait {
        cfg = cfg.with_wait(wait);
    }

    Ok(cfg)
}

/// Validate Discord channel config via `C08` [`EgressValidator`] and return `(DiscordChannelConfig, masked_target)`.
pub async fn validate_and_mask_discord_config(
    raw: &Value,
    validator: &dyn EgressValidator,
) -> CoreResult<(DiscordChannelConfig, String)> {
    let label = raw
        .get("channel_label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let cfg = parse_discord_channel_config(raw)?;
    validator
        .validate_url(cfg.webhook_url.as_str(), EgressPurpose::NotificationWebhook)
        .await
        .map_err(|mut err| {
            err.message = redact_url_credentials_and_tokens(&err.message, None);
            for d in &mut err.details {
                d.reason = redact_url_credentials_and_tokens(&d.reason, None);
            }
            err
        })?;

    let masked = mask_discord_channel_target(cfg.webhook_url.as_str(), label.as_deref());
    Ok((cfg, masked))
}

/// Format `NotificationChannel.masked_target` per `openapi.yaml` without leaking the webhook token.
#[must_use]
pub fn mask_discord_channel_target(webhook_url: &str, channel_label: Option<&str>) -> String {
    let masked_url = mask_discord_webhook_url(webhook_url);
    match channel_label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(label) => format!("{label} ({masked_url})"),
        None => masked_url,
    }
}

/// Build a sanitized test [`NotificationMessage`] for `POST /api/v1/notifications/channels/{id}/test`.
#[must_use]
pub fn build_discord_test_message(
    channel_id: NotificationChannelId,
    principal: &AuthPrincipal,
) -> NotificationMessage {
    let event_uuid = Uuid::new_v4();
    let delivery_uuid = Uuid::new_v4();
    NotificationMessage {
        event_id: event_uuid.to_string(),
        delivery_id: delivery_uuid.to_string(),
        dedup_key: format!("test:discord:{}:{}", channel_id.0, event_uuid),
        timestamp: Utc::now(),
        category: "notification.test".to_string(),
        severity: NotificationSeverity::Info,
        title: "CloudPilot 测试通知".to_string(),
        summary: "这是一条测试消息，确认当前 Discord Webhook 渠道已就绪。".to_string(),
        beneficiary_user_id: Some(principal.user_id),
        resource: None,
        details: serde_json::json!({
            "channel_id": channel_id.0.to_string(),
            "initiated_by_user_id": principal.user_id.0.to_string(),
        }),
        action_url: None,
    }
}

/// Convert a [`NotificationReceipt`] into an OpenAPI [`NotificationDeliveryDto`].
#[must_use]
pub fn receipt_to_delivery_dto(
    delivery_id: impl Into<String>,
    message: &NotificationMessage,
    channel_id: NotificationChannelId,
    receipt: &NotificationReceipt,
    attempt_count: i32,
    created_at: DateTime<Utc>,
) -> NotificationDeliveryDto {
    let status = if receipt.accepted {
        NotificationOutboxStatus::Accepted
    } else {
        NotificationOutboxStatus::Failed
    };

    NotificationDeliveryDto {
        id: delivery_id.into(),
        event_id: message.event_id.clone(),
        channel_id: channel_id.0.to_string(),
        category: message.category.clone(),
        severity: message.severity,
        title: message.title.clone(),
        status,
        receipt_id: if receipt.receipt_id.is_empty() {
            None
        } else {
            Some(receipt.receipt_id.clone())
        },
        attempt_count,
        last_error: None,
        created_at,
        delivered_at: if receipt.accepted {
            Some(receipt.received_at)
        } else {
            None
        },
    }
}

/// Map a sanitized Discord [`CoreError`] to an HTTP [`ApiError`], preserving `Retry-After` on `429`.
#[must_use]
pub fn discord_error_to_api_error(mut err: CoreError, request_id: RequestId) -> ApiError {
    err.message = redact_url_credentials_and_tokens(&err.message, None);
    for detail in &mut err.details {
        detail.reason = redact_url_credentials_and_tokens(&detail.reason, None);
    }

    let retry_after_secs = err
        .details
        .iter()
        .find(|d| d.field == "retry_after_secs")
        .and_then(|d| d.reason.parse::<u64>().ok())
        .filter(|&s| s > 0);

    let mut api_err = ApiError::new(err, request_id);
    if let Some(secs) = retry_after_secs {
        api_err = api_err.with_retry_after(secs);
    }
    api_err
}
