//! Task D21: Generic Webhook notification adapter HTTP helpers & route module (`MSG-01`).
//!
//! Shared `/api/v1/notifications/*` endpoints (`listNotificationChannels`,
//! `createNotificationChannel`, `getNotificationChannel`, `updateNotificationChannel`,
//! `deleteNotificationChannel`, `testNotificationChannel`, etc.) are mounted in `d16::router()`
//! to avoid overlapping Axum route registration in `build_router()`.
//!
//! This module provides `router()` plus OpenAPI-aligned config validation, target masking,
//! delivery DTO mapping, and error classification helpers for `kind = custom_webhook`.

use crate::common::{
    sanitize_audit_summary, sanitize_audit_summary_str, ApiError, AppState, REDACTED_VALUE,
};
use axum::Router;
use chrono::{DateTime, Utc};
use cp_core::{
    CoreError, CoreResult, EgressPurpose, EgressValidator, ErrorCode, NotificationDeliveryStatus,
    NotificationReceipt, NotificationSeverity, RequestId,
};
use cp_providers::egress::{PolicyEgressValidator, WebhookDeliveryConfig};
use cp_providers::messaging::webhook::{
    redact_webhook_text, sanitize_url_for_display, GenericWebhookChannel, GenericWebhookConfig,
};
use cp_providers::secrets::RedactedString;
use http::{StatusCode, Uri};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

pub const CUSTOM_WEBHOOK_CONNECT_TIMEOUT_DEFAULT_SECS: u64 = 5;
pub const CUSTOM_WEBHOOK_REQUEST_TIMEOUT_DEFAULT_SECS: u64 = 10;
pub const CUSTOM_WEBHOOK_CONNECT_TIMEOUT_MAX_SECS: u64 = 30;
pub const CUSTOM_WEBHOOK_REQUEST_TIMEOUT_MAX_SECS: u64 = 60;
pub const CUSTOM_WEBHOOK_MAX_SECRET_BYTES: usize = 4096;

/// Pre-mounted D21 router under `/api/v1`.
///
/// `/api/v1/notifications/*` CRUD and `/test` routes are mounted by `d16::router()` so all
/// five notification channel kinds share one path tree without Axum route collisions.
pub fn router() -> Router<AppState> {
    Router::new()
}

/// Incoming `CreateNotificationChannelRequest.config` / `UpdateNotificationChannelRequest.config`
/// shape for `NotificationChannelKind::CustomWebhook` (`openapi.yaml`).
#[derive(Clone, Deserialize)]
pub struct CustomWebhookConfigInput {
    pub url: String,
    #[serde(default)]
    pub signing_secret: Option<String>,
    #[serde(default)]
    pub connect_timeout_secs: Option<u64>,
    #[serde(default)]
    pub request_timeout_secs: Option<u64>,
}

impl fmt::Debug for CustomWebhookConfigInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomWebhookConfigInput")
            .field("url", &sanitize_url_for_display(&self.url))
            .field(
                "signing_secret",
                &self.signing_secret.as_ref().map(|_| REDACTED_VALUE),
            )
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .finish()
    }
}

/// Validated, SSRF-checked configuration for a `custom_webhook` notification channel.
#[derive(Clone)]
pub struct ValidatedCustomWebhookConfig {
    pub normalized_url: String,
    pub masked_target: String,
    signing_secret: Option<RedactedString>,
    pub connect_timeout_secs: u64,
    pub request_timeout_secs: u64,
    pub resolved_ips: Vec<IpAddr>,
}

impl ValidatedCustomWebhookConfig {
    #[must_use]
    pub const fn signing_secret(&self) -> Option<&RedactedString> {
        self.signing_secret.as_ref()
    }

    #[must_use]
    pub const fn has_signing_secret(&self) -> bool {
        self.signing_secret.is_some()
    }
}

impl fmt::Debug for ValidatedCustomWebhookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedCustomWebhookConfig")
            .field(
                "normalized_url",
                &sanitize_url_for_display(&self.normalized_url),
            )
            .field("masked_target", &self.masked_target)
            .field(
                "signing_secret",
                &self.signing_secret.as_ref().map(|_| REDACTED_VALUE),
            )
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("resolved_ips", &self.resolved_ips)
            .finish()
    }
}

/// OpenAPI `NotificationDelivery` DTO returned by `/api/v1/notifications/channels/{id}/test`
/// and `/api/v1/notifications/history*`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotificationDeliveryDto {
    pub id: String,
    pub event_id: String,
    pub channel_id: String,
    pub category: String,
    pub severity: NotificationSeverity,
    pub title: String,
    pub status: NotificationDeliveryStatus,
    pub receipt_id: Option<String>,
    pub attempt_count: i32,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
}

/// Parse, validate, and SSRF-check a `custom_webhook` channel config object against `C08`.
pub async fn validate_custom_webhook_config(
    raw_config: &Value,
    validator: &PolicyEgressValidator,
) -> CoreResult<ValidatedCustomWebhookConfig> {
    let input: CustomWebhookConfigInput =
        serde_json::from_value(raw_config.clone()).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid custom_webhook config payload: {e}"),
            )
            .with_detail(
                "config",
                "must contain a valid 'url' and optional 'signing_secret'",
            )
        })?;

    let secret_opt = match input.signing_secret {
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "webhook signing_secret must not be empty when provided",
                )
                .with_detail("config.signing_secret", "must not be empty"));
            }
            if raw.len() > CUSTOM_WEBHOOK_MAX_SECRET_BYTES {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "webhook signing_secret exceeds maximum length",
                )
                .with_detail("config.signing_secret", "exceeds 4096 bytes"));
            }
            Some(RedactedString::new(raw))
        }
        None => None,
    };

    let connect_timeout_secs = input
        .connect_timeout_secs
        .unwrap_or(CUSTOM_WEBHOOK_CONNECT_TIMEOUT_DEFAULT_SECS);
    if connect_timeout_secs == 0 || connect_timeout_secs > CUSTOM_WEBHOOK_CONNECT_TIMEOUT_MAX_SECS {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!(
                "connect_timeout_secs must be between 1 and {CUSTOM_WEBHOOK_CONNECT_TIMEOUT_MAX_SECS}"
            ),
        )
        .with_detail("config.connect_timeout_secs", "out of range"));
    }

    let request_timeout_secs = input
        .request_timeout_secs
        .unwrap_or(CUSTOM_WEBHOOK_REQUEST_TIMEOUT_DEFAULT_SECS);
    if request_timeout_secs == 0 || request_timeout_secs > CUSTOM_WEBHOOK_REQUEST_TIMEOUT_MAX_SECS {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!(
                "request_timeout_secs must be between 1 and {CUSTOM_WEBHOOK_REQUEST_TIMEOUT_MAX_SECS}"
            ),
        )
        .with_detail("config.request_timeout_secs", "out of range"));
    }

    let trimmed_url = input.url.trim();
    if trimmed_url.is_empty() {
        return Err(
            CoreError::new(ErrorCode::ValidationError, "webhook url must not be empty")
                .with_detail("config.url", "must not be empty"),
        );
    }

    let target = validator
        .validate_url(trimmed_url, EgressPurpose::NotificationWebhook)
        .await
        .map_err(|mut err| {
            let secret_str = secret_opt.as_ref().map(RedactedString::expose);
            err.message = redact_webhook_text(&err.message, secret_str);
            for d in &mut err.details {
                d.reason = redact_webhook_text(&d.reason, secret_str);
            }
            err
        })?;

    let masked_target = mask_webhook_target(&target.normalized_url);

    Ok(ValidatedCustomWebhookConfig {
        normalized_url: target.normalized_url,
        masked_target,
        signing_secret: secret_opt,
        connect_timeout_secs,
        request_timeout_secs,
        resolved_ips: target.resolved_ips,
    })
}

/// Construct a [`GenericWebhookChannel`] from a [`ValidatedCustomWebhookConfig`].
pub fn build_webhook_channel(
    validated: &ValidatedCustomWebhookConfig,
    validator: Arc<PolicyEgressValidator>,
) -> CoreResult<GenericWebhookChannel> {
    let delivery = WebhookDeliveryConfig {
        connect_timeout: Duration::from_secs(validated.connect_timeout_secs),
        request_timeout: Duration::from_secs(validated.request_timeout_secs),
        ..WebhookDeliveryConfig::default()
    };
    let config = GenericWebhookConfig::new(validated.normalized_url.clone())
        .with_optional_signing_secret(validated.signing_secret.clone())
        .with_delivery_config(delivery);
    GenericWebhookChannel::new(config, validator)
}

/// Mask a webhook URL for `NotificationChannel.masked_target` (`openapi.yaml`), stripping
/// embedded credentials, query parameters, fragments, and trailing secret path segments.
#[must_use]
pub fn mask_webhook_target(raw_url: &str) -> String {
    let sanitized = sanitize_url_for_display(raw_url);
    let Ok(uri) = sanitized.parse::<Uri>() else {
        return REDACTED_VALUE.to_string();
    };
    let Some(scheme) = uri.scheme_str() else {
        return REDACTED_VALUE.to_string();
    };
    let Some(authority) = uri.authority() else {
        return REDACTED_VALUE.to_string();
    };
    let path = uri.path();
    let trimmed_path = path.trim_matches('/');
    if trimmed_path.is_empty() {
        return format!("{scheme}://{authority}/");
    }
    let segments: Vec<&str> = trimmed_path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() <= 1 {
        format!("{scheme}://{authority}/***")
    } else {
        format!("{scheme}://{authority}/{}/***", segments[0])
    }
}

/// Sanitize a `custom_webhook` config JSON object for audit logs / API inspection.
#[must_use]
pub fn redact_webhook_config_for_audit(raw_config: &Value) -> Value {
    let mut sanitized = sanitize_audit_summary(raw_config);
    if let Value::Object(ref mut map) = sanitized {
        if let Some(Value::String(url)) = map.get("url") {
            let masked = mask_webhook_target(url);
            map.insert("url".to_string(), Value::String(masked));
        }
    }
    sanitized
}

/// Convert a [`GenericWebhookChannel`] test delivery result into an OpenAPI
/// [`NotificationDeliveryDto`] (`POST /api/v1/notifications/channels/{id}/test`).
#[must_use]
pub fn receipt_to_test_delivery(
    delivery_id: &str,
    event_id: &str,
    channel_id: &str,
    result: &CoreResult<NotificationReceipt>,
    now: DateTime<Utc>,
    signing_secret: Option<&str>,
) -> NotificationDeliveryDto {
    match result {
        Ok(receipt) => NotificationDeliveryDto {
            id: delivery_id.to_string(),
            event_id: event_id.to_string(),
            channel_id: channel_id.to_string(),
            category: "system.channel_test".to_string(),
            severity: NotificationSeverity::Info,
            title: "CloudPilot Webhook Connection Test".to_string(),
            status: if receipt.accepted {
                NotificationDeliveryStatus::Accepted
            } else {
                NotificationDeliveryStatus::Failed
            },
            receipt_id: Some(redact_webhook_text(&receipt.receipt_id, signing_secret)),
            attempt_count: 1,
            last_error: None,
            created_at: now,
            delivered_at: Some(receipt.received_at),
        },
        Err(err) => {
            let scrubbed = redact_webhook_text(&err.message, signing_secret);
            let safe_err = sanitize_audit_summary_str(&scrubbed);
            NotificationDeliveryDto {
                id: delivery_id.to_string(),
                event_id: event_id.to_string(),
                channel_id: channel_id.to_string(),
                category: "system.channel_test".to_string(),
                severity: NotificationSeverity::Info,
                title: "CloudPilot Webhook Connection Test".to_string(),
                status: NotificationDeliveryStatus::Failed,
                receipt_id: None,
                attempt_count: 1,
                last_error: Some(safe_err),
                created_at: now,
                delivered_at: None,
            }
        }
    }
}

/// Map a webhook [`CoreError`] to an OpenAPI-compliant [`ApiError`] with zero secret leakage.
#[must_use]
pub fn map_webhook_core_error(
    mut err: CoreError,
    request_id: RequestId,
    signing_secret: Option<&str>,
) -> ApiError {
    err.message = sanitize_audit_summary_str(&redact_webhook_text(&err.message, signing_secret));
    for detail in &mut err.details {
        detail.reason =
            sanitize_audit_summary_str(&redact_webhook_text(&detail.reason, signing_secret));
    }

    match err.code {
        ErrorCode::EgressBlocked => ApiError::new(err, request_id)
            .with_status(StatusCode::UNPROCESSABLE_ENTITY)
            .with_code("EGRESS_TARGET_BLOCKED")
            .with_retryable(false),
        ErrorCode::ProviderThrottled => ApiError::new(err, request_id)
            .with_code("UPSTREAM_THROTTLED")
            .with_retryable(true),
        ErrorCode::ProviderTimeout => ApiError::new(err, request_id)
            .with_status(StatusCode::SERVICE_UNAVAILABLE)
            .with_code("UPSTREAM_TIMEOUT")
            .with_retryable(true),
        _ => ApiError::new(err, request_id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use serde_json::json;

    #[test]
    fn d21_router_merges_with_build_router_without_collision() {
        let _router = crate::routes::build_router(AppState::default());
        let _standalone = router();
    }

    #[test]
    fn mask_webhook_target_hides_tokens_and_query() {
        assert_eq!(
            mask_webhook_target(
                "https://user:pass@hooks.example.com/services/T00/B00/XYZ?token=abc"
            ),
            "https://hooks.example.com/services/***"
        );
        assert_eq!(
            mask_webhook_target("https://hooks.example.com/secret_hook_token"),
            "https://hooks.example.com/***"
        );
        assert_eq!(
            mask_webhook_target("https://hooks.example.com:8443/"),
            "https://hooks.example.com:8443/"
        );
    }

    #[tokio::test]
    async fn validate_config_blocks_ssrf_and_redacts_secrets() {
        let validator = PolicyEgressValidator::new();
        let secret = "whsec_d21_http_secret_12345";
        let raw = json!({
            "url": "https://169.254.169.254/latest/meta-data",
            "signing_secret": secret,
        });

        let err = validate_custom_webhook_config(&raw, &validator)
            .await
            .expect_err("metadata URL must be blocked");
        assert_eq!(err.code, ErrorCode::EgressBlocked);

        let api_err = map_webhook_core_error(err, RequestId("req_d21_1".into()), Some(secret));
        assert_eq!(api_err.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = api_err.to_error_response();
        assert_eq!(body.code, "EGRESS_TARGET_BLOCKED");
        assert!(!body.retryable);
        assert!(!body.message.contains(secret));

        let resp = api_err.into_response();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[test]
    fn audit_redaction_and_test_delivery_hide_secrets() {
        let secret = "whsec_route_secret_xyz";
        let raw = json!({
            "url": "https://hooks.example.com/wh/private_token?auth=123",
            "signing_secret": secret
        });
        let redacted = redact_webhook_config_for_audit(&raw);
        let s = serde_json::to_string(&redacted).expect("serialize");
        assert!(!s.contains(secret));
        assert!(!s.contains("private_token"));
        assert!(!s.contains("auth=123"));

        let err = CoreError::new(
            ErrorCode::ProviderTimeout,
            format!("timed out talking to webhook with {secret}"),
        );
        let dto = receipt_to_test_delivery(
            "dlv_1",
            "evt_1",
            "ch_1",
            &Err(err),
            Utc::now(),
            Some(secret),
        );
        assert_eq!(dto.status, NotificationDeliveryStatus::Failed);
        let last_err = dto.last_error.as_deref().unwrap_or("");
        assert!(!last_err.contains(secret));
    }
}
