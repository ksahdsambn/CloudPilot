//! Task D21: Versioned signed custom notification Webhook adapter (`MSG-01`).
//!
//! Implements [`NotificationChannel`] for `NotificationChannelKind::CustomWebhook` by reusing
//! C08's pinned-IP SSRF egress validator, strict redirect blocking, and timestamped HMAC-SHA256
//! webhook signing (`X-CloudPilot-Timestamp`, `X-CloudPilot-Signature`, `X-CloudPilot-Delivery-Id`).

use crate::egress::{
    sign_webhook_payload, NotificationWebhookAckResponse, NotificationWebhookPayload,
    PinnedClientConfig, PolicyEgressValidator, RedirectPolicy, ValidatedRequestOptions,
    WebhookDeliveryConfig, HEADER_CLOUDPILOT_EVENT_ID, HEADER_CLOUDPILOT_SCHEMA_VERSION,
    HEADER_CLOUDPILOT_SIGNATURE, HEADER_CLOUDPILOT_TIMESTAMP, HEADER_IDEMPOTENCY_KEY,
    WEBHOOK_SCHEMA_VERSION,
};
use crate::secrets::RedactedString;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    Clock, CoreError, CoreResult, EgressPurpose, EgressValidator, ErrorCode, EventId,
    NotificationChannel, NotificationChannelKind, NotificationMessage, NotificationReceipt,
    NotificationSeverity, ValidatedEgressTarget,
};
use reqwest::header::{HeaderName, HeaderValue, RETRY_AFTER};
use reqwest::Method;
use serde_json::{json, Value};
use std::fmt;
use std::sync::Arc;
use url::Url;

/// Canonical HTTP header carrying the per-delivery identifier (`X-CloudPilot-Delivery-Id`).
pub const HEADER_CLOUDPILOT_DELIVERY_ID: &str = "x-cloudpilot-delivery-id";

/// Re-exported canonical webhook header constants from C08 egress module.
pub const WEBHOOK_HEADER_SIGNATURE: &str = HEADER_CLOUDPILOT_SIGNATURE;
pub const WEBHOOK_HEADER_TIMESTAMP: &str = HEADER_CLOUDPILOT_TIMESTAMP;
pub const WEBHOOK_HEADER_EVENT_ID: &str = HEADER_CLOUDPILOT_EVENT_ID;
pub const WEBHOOK_HEADER_IDEMPOTENCY_KEY: &str = HEADER_IDEMPOTENCY_KEY;
pub const WEBHOOK_HEADER_SCHEMA_VERSION: &str = HEADER_CLOUDPILOT_SCHEMA_VERSION;

const REDACTED_MARKER: &str = "[REDACTED]";

/// Normalized lowercase/underscore JSON keys redacted from outbound webhook envelopes.
const SENSITIVE_JSON_KEYS: &[&str] = &[
    "password",
    "new_password",
    "current_password",
    "old_password",
    "rdp_password",
    "smtp_password",
    "passphrase",
    "secret",
    "client_secret",
    "secret_key",
    "secret_access_key",
    "aws_secret_access_key",
    "access_key_secret",
    "session_token",
    "aws_session_token",
    "api_token",
    "access_token",
    "refresh_token",
    "csrf_token",
    "confirmation_token",
    "setup_token",
    "bootstrap_token",
    "invite_token",
    "reset_token",
    "token",
    "bot_token",
    "device_key",
    "api_key",
    "x_api_key",
    "x_confirmation_token",
    "x_csrf_token",
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "totp_secret",
    "encrypted_secret",
    "recovery_code",
    "recovery_codes",
    "webhook_secret",
    "signing_secret",
    "hmac_secret",
    "encryption_key",
    "master_key",
    "backup_key",
    "private_key",
    "private_key_pem",
    "ssh_private_key",
    "cert_key",
    "client_key",
    "user_data",
    "startup_script",
    "launch_script",
    "init_script",
];

#[derive(Clone, Copy, Debug)]
struct WebhookSystemClock;

impl Clock for WebhookSystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

#[derive(Clone, Debug)]
pub struct WebhookMessagingModuleMarker;

impl WebhookMessagingModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D21"
    }
}

pub fn _check_core_dep(_kind: NotificationChannelKind) {}

/// Configuration for [`GenericWebhookChannel`].
///
/// Signing secrets are wrapped in [`RedactedString`] so they are zeroized on drop and
/// never appear in [`fmt::Debug`] output.
#[derive(Clone)]
pub struct GenericWebhookConfig {
    pub url: String,
    signing_secret: Option<RedactedString>,
    pub delivery: WebhookDeliveryConfig,
    pub purpose: EgressPurpose,
}

impl GenericWebhookConfig {
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            signing_secret: None,
            delivery: WebhookDeliveryConfig::default(),
            purpose: EgressPurpose::NotificationWebhook,
        }
    }

    #[must_use]
    pub fn with_signing_secret(mut self, secret: impl Into<String>) -> Self {
        self.signing_secret = Some(RedactedString::new(secret));
        self
    }

    #[must_use]
    pub fn with_optional_signing_secret(mut self, secret: Option<RedactedString>) -> Self {
        self.signing_secret = secret;
        self
    }

    #[must_use]
    pub const fn with_delivery_config(mut self, delivery: WebhookDeliveryConfig) -> Self {
        self.delivery = delivery;
        self
    }

    #[must_use]
    pub const fn with_purpose(mut self, purpose: EgressPurpose) -> Self {
        self.purpose = purpose;
        self
    }

    #[must_use]
    pub const fn has_signing_secret(&self) -> bool {
        self.signing_secret.is_some()
    }

    #[must_use]
    pub const fn signing_secret(&self) -> Option<&RedactedString> {
        self.signing_secret.as_ref()
    }
}

impl fmt::Debug for GenericWebhookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenericWebhookConfig")
            .field("url", &sanitize_url_for_display(&self.url))
            .field(
                "signing_secret",
                &self.signing_secret.as_ref().map(|_| REDACTED_MARKER),
            )
            .field("delivery", &self.delivery)
            .field("purpose", &self.purpose)
            .finish()
    }
}

/// Generic signed HTTPS Webhook [`NotificationChannel`] adapter (`MSG-01`).
#[derive(Clone)]
pub struct GenericWebhookChannel {
    config: GenericWebhookConfig,
    validator: Arc<PolicyEgressValidator>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for GenericWebhookChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenericWebhookChannel")
            .field("config", &self.config)
            .field("allowlist_entries", &self.validator.allowlist().len())
            .finish()
    }
}

impl GenericWebhookChannel {
    /// Construct a new [`GenericWebhookChannel`] backed by the system UTC clock.
    pub fn new(
        config: GenericWebhookConfig,
        validator: Arc<PolicyEgressValidator>,
    ) -> CoreResult<Self> {
        Self::with_clock(config, validator, Arc::new(WebhookSystemClock))
    }

    /// Construct a new [`GenericWebhookChannel`] with an injectable [`Clock`].
    pub fn with_clock(
        config: GenericWebhookConfig,
        validator: Arc<PolicyEgressValidator>,
        clock: Arc<dyn Clock>,
    ) -> CoreResult<Self> {
        validate_webhook_config(&config)?;
        Ok(Self {
            config,
            validator,
            clock,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &GenericWebhookConfig {
        &self.config
    }

    /// Validate the webhook endpoint URL and DNS resolution against C08 SSRF egress policy.
    pub async fn validate_target(&self) -> CoreResult<ValidatedEgressTarget> {
        self.validator
            .validate_url(&self.config.url, self.config.purpose)
            .await
            .map_err(|e| scrub_secret_from_error(e, self.config.signing_secret.as_ref()))
    }

    /// Construct the versioned, redacted v1.0 JSON envelope (`NotificationWebhookPayload`).
    #[must_use]
    pub fn build_envelope(&self, message: &NotificationMessage) -> NotificationWebhookPayload {
        let secret = self
            .config
            .signing_secret
            .as_ref()
            .map(RedactedString::expose);
        build_redacted_webhook_payload(message, secret)
    }

    async fn deliver_payload(
        &self,
        message: &NotificationMessage,
    ) -> CoreResult<NotificationReceipt> {
        if message.event_id.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "notification event_id must not be empty",
            ));
        }
        if message.delivery_id.trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "notification delivery_id must not be empty",
            ));
        }

        let payload = self.build_envelope(message);
        let body = serde_json::to_vec(&payload).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize webhook payload: {e}"),
            )
        })?;

        let delivery_now = self.clock.now_utc();
        let idempotency_key = if message.dedup_key.trim().is_empty() {
            message.delivery_id.as_str()
        } else {
            message.dedup_key.as_str()
        };

        let sig_headers = sign_webhook_payload(
            self.config
                .signing_secret
                .as_ref()
                .map(RedactedString::expose),
            delivery_now,
            &message.event_id,
            idempotency_key,
            &body,
        );
        let mut headers = sig_headers.to_header_map()?;
        let delivery_hdr = HeaderValue::from_str(message.delivery_id.trim()).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid webhook delivery id header: {e}"),
            )
        })?;
        headers.insert(
            HeaderName::from_static(HEADER_CLOUDPILOT_DELIVERY_ID),
            delivery_hdr,
        );

        // Enforce pinned-IP SSRF guard and strict redirect blocking on every delivery.
        let options = ValidatedRequestOptions {
            client: PinnedClientConfig {
                connect_timeout: self.config.delivery.connect_timeout,
                request_timeout: self.config.delivery.request_timeout,
                ..PinnedClientConfig::default()
            },
            redirect_policy: RedirectPolicy::BlockAll,
        };

        let resp = self
            .validator
            .send_validated_request(
                Method::POST,
                &self.config.url,
                self.config.purpose,
                headers,
                Some(body),
                &options,
            )
            .await?;

        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string);

        let bytes = tokio::time::timeout(self.config.delivery.request_timeout, resp.bytes())
            .await
            .map_err(|_| {
                CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "timed out reading webhook response body",
                )
            })?
            .map_err(|e| {
                if e.is_timeout() {
                    CoreError::new(
                        ErrorCode::ProviderTimeout,
                        "timed out reading webhook response body",
                    )
                } else {
                    CoreError::new(
                        ErrorCode::InternalError,
                        "failed reading webhook response body",
                    )
                }
            })?;

        let max_bytes = self.config.delivery.max_response_bytes;
        let bounded = if bytes.len() > max_bytes {
            &bytes[..max_bytes]
        } else {
            &bytes[..]
        };

        classify_webhook_response(
            status.as_u16(),
            bounded,
            retry_after.as_deref(),
            &message.delivery_id,
            delivery_now,
            self.config
                .signing_secret
                .as_ref()
                .map(RedactedString::expose),
        )
    }
}

#[async_trait]
impl NotificationChannel for GenericWebhookChannel {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::CustomWebhook
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        self.deliver_payload(message)
            .await
            .map_err(|e| scrub_secret_from_error(e, self.config.signing_secret.as_ref()))
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        let now = self.clock.now_utc();
        let test_uid = EventId::new().to_string();
        let msg = NotificationMessage {
            event_id: format!("evt_test_{test_uid}"),
            delivery_id: format!("dlv_test_{test_uid}"),
            dedup_key: format!("channel_test:{test_uid}"),
            timestamp: now,
            category: "system.channel_test".to_string(),
            severity: NotificationSeverity::Info,
            title: "CloudPilot Webhook Connection Test".to_string(),
            summary: "Synthetic test notification from CloudPilot.".to_string(),
            beneficiary_user_id: None,
            resource: None,
            details: json!({
                "test": true,
                "schema_version": WEBHOOK_SCHEMA_VERSION,
            }),
            action_url: None,
        };
        self.send(&msg).await
    }
}

fn validate_webhook_config(config: &GenericWebhookConfig) -> CoreResult<()> {
    let trimmed_url = config.url.trim();
    if trimmed_url.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "webhook URL must not be empty",
        ));
    }
    let parsed = Url::parse(trimmed_url).map_err(|e| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid webhook URL: {e}"),
        )
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::new(
            ErrorCode::EgressBlocked,
            "webhook URL must not contain embedded credentials",
        ));
    }
    if let Some(ref secret) = config.signing_secret {
        if secret.expose().trim().is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "webhook signing secret must not be empty when configured",
            ));
        }
    }
    if config.delivery.max_response_bytes == 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "webhook max_response_bytes must be positive",
        ));
    }
    Ok(())
}

fn classify_webhook_response(
    status_code: u16,
    body: &[u8],
    retry_after: Option<&str>,
    delivery_id: &str,
    now: DateTime<Utc>,
    secret: Option<&str>,
) -> CoreResult<NotificationReceipt> {
    if (200..300).contains(&status_code) {
        if let Ok(ack) = serde_json::from_slice::<NotificationWebhookAckResponse>(body) {
            if !ack.accepted {
                let msg = ack
                    .message
                    .as_deref()
                    .map(|m| redact_webhook_text(m, secret))
                    .filter(|m| !m.trim().is_empty())
                    .unwrap_or_else(|| "webhook endpoint returned accepted=false".to_string());
                return Err(CoreError::new(ErrorCode::ValidationError, msg));
            }
            let receipt_id = if ack.receipt_id.trim().is_empty() {
                format!("wh-{delivery_id}")
            } else {
                redact_webhook_text(ack.receipt_id.trim(), secret)
            };
            let message = ack.message.map(|m| redact_webhook_text(&m, secret));
            return Ok(NotificationReceipt {
                accepted: true,
                receipt_id,
                received_at: ack.received_at.unwrap_or(now),
                message,
            });
        }

        return Ok(NotificationReceipt {
            accepted: true,
            receipt_id: format!("wh-{delivery_id}"),
            received_at: now,
            message: Some(format!("HTTP {status_code}")),
        });
    }

    if status_code == 429 {
        let mut err = CoreError::new(
            ErrorCode::ProviderThrottled,
            "webhook endpoint returned HTTP 429 Too Many Requests",
        );
        if let Some(ra) = retry_after {
            err = err.with_detail("retry_after", redact_webhook_text(ra, secret));
        }
        return Err(err);
    }

    if (500..600).contains(&status_code) {
        let mut err = CoreError::new(
            ErrorCode::ProviderTimeout,
            format!("webhook endpoint returned HTTP {status_code}"),
        );
        err.retryable = true;
        return Err(err);
    }

    if (300..400).contains(&status_code) {
        return Err(CoreError::new(
            ErrorCode::EgressBlocked,
            format!("HTTP redirect ({status_code}) blocked by egress SSRF policy"),
        ));
    }

    if (400..500).contains(&status_code) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("webhook endpoint rejected payload with HTTP {status_code}"),
        ));
    }

    Err(CoreError::new(
        ErrorCode::ValidationError,
        format!("webhook endpoint returned unexpected HTTP {status_code}"),
    ))
}

/// Build a redacted v1.0 [`NotificationWebhookPayload`] from a [`NotificationMessage`].
#[must_use]
pub fn build_redacted_webhook_payload(
    message: &NotificationMessage,
    signing_secret: Option<&str>,
) -> NotificationWebhookPayload {
    let redacted_details = match &message.details {
        Value::Null => json!({}),
        other => redact_webhook_payload_value(other, signing_secret),
    };
    NotificationWebhookPayload {
        schema_version: WEBHOOK_SCHEMA_VERSION.to_string(),
        event_id: message.event_id.clone(),
        delivery_id: message.delivery_id.clone(),
        dedup_key: message.dedup_key.clone(),
        timestamp: message.timestamp,
        category: message.category.clone(),
        severity: message.severity,
        title: redact_webhook_text(&message.title, signing_secret),
        summary: redact_webhook_text(&message.summary, signing_secret),
        beneficiary_user_id: message.beneficiary_user_id.map(|id| id.to_string()),
        resource: message
            .resource
            .as_ref()
            .map(|r| redact_webhook_payload_value(r, signing_secret)),
        details: Some(redacted_details),
        action_url: message
            .action_url
            .as_deref()
            .map(|u| redact_url_in_text(u, signing_secret)),
    }
}

/// Recursively redact sensitive keys and secret values inside a JSON payload.
#[must_use]
pub fn redact_webhook_payload_value(value: &Value, signing_secret: Option<&str>) -> Value {
    match value {
        Value::Null => Value::Null,
        Value::Bool(b) => Value::Bool(*b),
        Value::Number(n) => Value::Number(n.clone()),
        Value::String(s) => Value::String(redact_webhook_text(s, signing_secret)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_webhook_payload_value(item, signing_secret))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_json_key(k) {
                    out.insert(k.clone(), Value::String(REDACTED_MARKER.to_string()));
                } else {
                    out.insert(k.clone(), redact_webhook_payload_value(v, signing_secret));
                }
            }
            Value::Object(out)
        }
    }
}

/// Scrub any signing secret or inline credential patterns from free-form text.
#[must_use]
pub fn redact_webhook_text(input: &str, signing_secret: Option<&str>) -> String {
    let mut out = input.to_string();
    if let Some(secret) = signing_secret {
        if !secret.is_empty() {
            out = out.replace(secret, REDACTED_MARKER);
        }
    }
    redact_url_userinfo_tokens(&out)
}

fn redact_url_in_text(raw: &str, signing_secret: Option<&str>) -> String {
    let scrubbed = redact_webhook_text(raw, signing_secret);
    if let Ok(mut parsed) = Url::parse(&scrubbed) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username(REDACTED_MARKER);
            let _ = parsed.set_password(None);
            return parsed.to_string();
        }
    }
    scrubbed
}

fn redact_url_userinfo_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("://") {
        let scheme_end = pos + 3;
        out.push_str(&rest[..scheme_end]);
        let after_scheme = &rest[scheme_end..];
        let end_idx = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
            .unwrap_or(after_scheme.len());
        let candidate = &after_scheme[..end_idx];
        if let Some(at_pos) = candidate.find('@') {
            if !candidate[..at_pos].contains('/') {
                out.push_str(REDACTED_MARKER);
                out.push('@');
                out.push_str(&candidate[at_pos + 1..]);
            } else {
                out.push_str(candidate);
            }
        } else {
            out.push_str(candidate);
        }
        rest = &after_scheme[end_idx..];
    }
    out.push_str(rest);
    out
}

/// Sanitize a webhook URL for `Debug` / logs by stripping userinfo, query string, and fragment.
#[must_use]
pub fn sanitize_url_for_display(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url.trim()) else {
        return REDACTED_MARKER.to_string();
    };
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_query(None);
    parsed.set_fragment(None);
    parsed.to_string()
}

fn is_sensitive_json_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('-', "_");
    SENSITIVE_JSON_KEYS.contains(&normalized.as_str())
}

fn scrub_secret_from_error(
    mut err: CoreError,
    signing_secret: Option<&RedactedString>,
) -> CoreError {
    let secret = signing_secret.map(RedactedString::expose);
    err.message = redact_webhook_text(&err.message, secret);
    for detail in &mut err.details {
        detail.reason = redact_webhook_text(&detail.reason, secret);
    }
    err
}

#[cfg(test)]
mod tests {
    use super::*;
    use cp_core::UserId;

    #[test]
    fn debug_and_errors_never_leak_signing_secret() {
        let secret = "whsec_super_secret_d21_never_leak";
        let cfg =
            GenericWebhookConfig::new("https://hooks.example.com/notify?token=secret_query_param")
                .with_signing_secret(secret);
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(secret));
        assert!(!dbg.contains("secret_query_param"));
        assert!(dbg.contains(REDACTED_MARKER));

        let validator = Arc::new(PolicyEgressValidator::new());
        let ch = GenericWebhookChannel::new(cfg, validator).expect("construct channel");
        let ch_dbg = format!("{ch:?}");
        assert!(!ch_dbg.contains(secret));
        assert!(!ch_dbg.contains("secret_query_param"));
        assert!(ch_dbg.contains(REDACTED_MARKER));
    }

    #[test]
    fn envelope_redacts_sensitive_fields_and_secret() {
        let secret = "whsec_envelope_secret_987";
        let cfg = GenericWebhookConfig::new("https://hooks.example.com/notify")
            .with_signing_secret(secret);
        let validator = Arc::new(PolicyEgressValidator::new());
        let ch = GenericWebhookChannel::new(cfg, validator).expect("construct channel");

        let msg = NotificationMessage {
            event_id: "evt_1".to_string(),
            delivery_id: "dlv_1".to_string(),
            dedup_key: "dedup_1".to_string(),
            timestamp: Utc::now(),
            category: "traffic.threshold".to_string(),
            severity: NotificationSeverity::High,
            title: format!("Alert with {secret}"),
            summary: "Credentials https://admin:toppass@example.com/hook".to_string(),
            beneficiary_user_id: Some(UserId::new_v4()),
            resource: Some(json!({
                "id": "inst_1",
                "api_key": "raw_api_key_val"
            })),
            details: json!({
                "signing_secret": secret,
                "nested": {
                    "password": "hunter2",
                    "usage_gb": 42
                }
            }),
            action_url: Some("https://user:pass@panel.example.com/instances/1".to_string()),
        };

        let env = ch.build_envelope(&msg);
        let serialized = serde_json::to_string(&env).expect("serialize");
        assert!(!serialized.contains(secret));
        assert!(!serialized.contains("toppass"));
        assert!(!serialized.contains("raw_api_key_val"));
        assert!(!serialized.contains("hunter2"));
        assert!(!serialized.contains("pass@panel"));
        assert!(serialized.contains("42"));
        assert_eq!(env.schema_version, "1.0");
    }

    #[test]
    fn response_classification_matches_contract() {
        let now = Utc::now();
        let err_429 =
            classify_webhook_response(429, b"{}", Some("15"), "dlv_1", now, None).expect_err("429");
        assert_eq!(err_429.code, ErrorCode::ProviderThrottled);
        assert!(err_429.retryable);

        let err_502 =
            classify_webhook_response(502, b"bad gw", None, "dlv_1", now, None).expect_err("502");
        assert_eq!(err_502.code, ErrorCode::ProviderTimeout);
        assert!(err_502.retryable);

        let err_400 =
            classify_webhook_response(400, b"bad req", None, "dlv_1", now, None).expect_err("400");
        assert_eq!(err_400.code, ErrorCode::ValidationError);
        assert!(!err_400.retryable);

        let err_404 =
            classify_webhook_response(404, b"missing", None, "dlv_1", now, None).expect_err("404");
        assert_eq!(err_404.code, ErrorCode::ValidationError);
        assert!(!err_404.retryable);

        let ack_body = br#"{"accepted":true,"receipt_id":"rcpt-99","message":"ok"}"#;
        let ok = classify_webhook_response(200, ack_body, None, "dlv_1", now, None).expect("200");
        assert!(ok.accepted);
        assert_eq!(ok.receipt_id, "rcpt-99");
    }
}
