use crate::egress::validator::{
    PinnedClientConfig, PolicyEgressValidator, RedirectPolicy, ValidatedRequestOptions,
};
use chrono::{DateTime, Utc};
use cp_core::{CoreError, CoreResult, EgressPurpose, ErrorCode, NotificationSeverity};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

pub const WEBHOOK_SCHEMA_VERSION: &str = "1.0";
pub const DEFAULT_REPLAY_WINDOW_SECS: i64 = 300;
pub const DEFAULT_MAX_WEBHOOK_RESPONSE_BYTES: usize = 64 * 1024;

pub const HEADER_CLOUDPILOT_SIGNATURE: &str = "x-cloudpilot-signature";
pub const HEADER_CLOUDPILOT_TIMESTAMP: &str = "x-cloudpilot-timestamp";
pub const HEADER_CLOUDPILOT_EVENT_ID: &str = "x-cloudpilot-event-id";
pub const HEADER_IDEMPOTENCY_KEY: &str = "idempotency-key";
pub const HEADER_CLOUDPILOT_SCHEMA_VERSION: &str = "x-cloudpilot-schema-version";

/// Versioned notification webhook JSON payload (`openapi.yaml` `NotificationWebhookPayload` v1.0).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationWebhookPayload {
    pub schema_version: String,
    pub event_id: String,
    pub delivery_id: String,
    pub dedup_key: String,
    pub timestamp: DateTime<Utc>,
    pub category: String,
    pub severity: NotificationSeverity,
    pub title: String,
    pub summary: String,
    pub beneficiary_user_id: Option<String>,
    pub resource: Option<serde_json::Value>,
    pub details: Option<serde_json::Value>,
    pub action_url: Option<String>,
}

/// Versioned webhook acknowledgment JSON response (`openapi.yaml` `NotificationWebhookAckResponse`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationWebhookAckResponse {
    pub accepted: bool,
    pub receipt_id: String,
    pub received_at: Option<DateTime<Utc>>,
    pub message: Option<String>,
}

/// Signed CloudPilot webhook request headers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookSignatureHeaders {
    pub signature: Option<String>,
    pub timestamp: String,
    pub event_id: String,
    pub idempotency_key: String,
    pub schema_version: String,
}

impl WebhookSignatureHeaders {
    pub fn to_header_map(&self) -> CoreResult<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static(HEADER_CLOUDPILOT_TIMESTAMP),
            HeaderValue::from_str(&self.timestamp).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid webhook timestamp header: {e}"),
                )
            })?,
        );
        headers.insert(
            HeaderName::from_static(HEADER_CLOUDPILOT_EVENT_ID),
            HeaderValue::from_str(&self.event_id).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid webhook event id header: {e}"),
                )
            })?,
        );
        headers.insert(
            HeaderName::from_static(HEADER_IDEMPOTENCY_KEY),
            HeaderValue::from_str(&self.idempotency_key).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid webhook idempotency key header: {e}"),
                )
            })?,
        );
        headers.insert(
            HeaderName::from_static(HEADER_CLOUDPILOT_SCHEMA_VERSION),
            HeaderValue::from_str(&self.schema_version).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid webhook schema version header: {e}"),
                )
            })?,
        );
        if let Some(ref sig) = self.signature {
            headers.insert(
                HeaderName::from_static(HEADER_CLOUDPILOT_SIGNATURE),
                HeaderValue::from_str(sig).map_err(|e| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        format!("invalid webhook signature header: {e}"),
                    )
                })?,
            );
        }
        Ok(headers)
    }
}

/// Configuration for bounded webhook delivery.
#[derive(Clone, Debug)]
pub struct WebhookDeliveryConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
    pub redirect_policy: RedirectPolicy,
}

impl Default for WebhookDeliveryConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            max_response_bytes: DEFAULT_MAX_WEBHOOK_RESPONSE_BYTES,
            redirect_policy: RedirectPolicy::BlockAll,
        }
    }
}

/// Delivery receipt returned after an HTTP webhook endpoint accepts a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookDeliveryOutcome {
    pub status_code: u16,
    pub receipt_id: Option<String>,
    pub accepted_at: DateTime<Utc>,
    pub response_excerpt: Option<String>,
}

/// Compute `sha256=<hex>` HMAC-SHA256 signature over `"{timestamp}.{body}"`.
#[must_use]
pub fn compute_hmac_sha256_signature(secret: &str, timestamp: &str, body: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any size");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(digest))
}

/// Sign a webhook payload and produce canonical CloudPilot webhook headers (`X-CloudPilot-*`, `Idempotency-Key`).
#[must_use]
pub fn sign_webhook_payload(
    secret: Option<&str>,
    timestamp: DateTime<Utc>,
    event_id: &str,
    idempotency_key: &str,
    body: &[u8],
) -> WebhookSignatureHeaders {
    let ts_str = timestamp.timestamp().to_string();
    let signature = secret
        .filter(|s| !s.is_empty())
        .map(|s| compute_hmac_sha256_signature(s, &ts_str, body));

    WebhookSignatureHeaders {
        signature,
        timestamp: ts_str,
        event_id: event_id.to_string(),
        idempotency_key: idempotency_key.to_string(),
        schema_version: WEBHOOK_SCHEMA_VERSION.to_string(),
    }
}

/// Verify an incoming webhook HMAC-SHA256 signature (`sha256=<hex>`) against `"{ts}.{body}"`
/// and enforce a strict timestamp replay window (`|now - ts| <= max_skew_secs`).
pub fn verify_webhook_signature(
    secret: &str,
    timestamp_header: &str,
    signature_header: &str,
    body: &[u8],
    now: DateTime<Utc>,
    max_skew_secs: i64,
) -> CoreResult<()> {
    if secret.is_empty() {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "webhook verification secret must not be empty",
        ));
    }

    let parsed_ts = parse_webhook_timestamp(timestamp_header)?;
    let skew_secs = (now - parsed_ts).num_seconds().abs();
    if skew_secs > max_skew_secs.max(0) {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "webhook timestamp outside allowed replay window",
        ));
    }

    let hex_sig = signature_header
        .trim()
        .strip_prefix("sha256=")
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::Unauthorized,
                "webhook signature must have 'sha256=' prefix",
            )
        })?;
    let sig_bytes = hex::decode(hex_sig).map_err(|_| {
        CoreError::new(
            ErrorCode::Unauthorized,
            "webhook signature contains invalid hex encoding",
        )
    })?;

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| {
        CoreError::new(
            ErrorCode::EncryptionError,
            "failed to initialize HMAC verifier",
        )
    })?;
    mac.update(timestamp_header.trim().as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&sig_bytes).map_err(|_| {
        CoreError::new(
            ErrorCode::Unauthorized,
            "webhook HMAC signature verification failed",
        )
    })
}

fn parse_webhook_timestamp(raw: &str) -> CoreResult<DateTime<Utc>> {
    let trimmed = raw.trim();
    if let Ok(epoch_secs) = trimmed.parse::<i64>() {
        return DateTime::<Utc>::from_timestamp(epoch_secs, 0).ok_or_else(|| {
            CoreError::new(
                ErrorCode::Unauthorized,
                "webhook Unix timestamp out of range",
            )
        });
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| CoreError::new(ErrorCode::Unauthorized, "invalid webhook timestamp format"))
}

/// Input parameters for [`deliver_signed_webhook`].
#[derive(Clone, Copy, Debug)]
pub struct WebhookDeliveryRequest<'a> {
    pub url: &'a str,
    pub purpose: EgressPurpose,
    pub secret: Option<&'a str>,
    pub event_id: &'a str,
    pub idempotency_key: &'a str,
    pub body: &'a [u8],
    pub now: DateTime<Utc>,
}

/// Deliver a signed webhook payload via the SSRF-guarded pinned-IP HTTP client.
pub async fn deliver_signed_webhook(
    validator: &PolicyEgressValidator,
    req: &WebhookDeliveryRequest<'_>,
    cfg: &WebhookDeliveryConfig,
) -> CoreResult<WebhookDeliveryOutcome> {
    let sig_headers = sign_webhook_payload(
        req.secret,
        req.now,
        req.event_id,
        req.idempotency_key,
        req.body,
    );
    let headers = sig_headers.to_header_map()?;
    let options = ValidatedRequestOptions {
        client: PinnedClientConfig {
            connect_timeout: cfg.connect_timeout,
            request_timeout: cfg.request_timeout,
            ..PinnedClientConfig::default()
        },
        redirect_policy: cfg.redirect_policy,
    };

    let resp = validator
        .send_validated_request(
            Method::POST,
            req.url,
            req.purpose,
            headers,
            Some(req.body.to_vec()),
            &options,
        )
        .await?;

    let status = resp.status();
    let bytes = resp.bytes().await.map_err(|e| {
        if e.is_timeout() {
            CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("timed out reading webhook response body: {e}"),
            )
        } else {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed reading webhook response body: {e}"),
            )
        }
    })?;

    let bounded = if bytes.len() > cfg.max_response_bytes {
        &bytes[..cfg.max_response_bytes]
    } else {
        &bytes[..]
    };
    let excerpt = if bounded.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(bounded).into_owned())
    };

    if status.as_u16() == 429 {
        return Err(CoreError::new(
            ErrorCode::ProviderThrottled,
            "webhook endpoint returned 429 Too Many Requests",
        ));
    }
    if status.is_server_error() {
        let mut err = CoreError::new(
            ErrorCode::ProviderTimeout,
            format!("webhook endpoint returned HTTP {}", status.as_u16()),
        );
        err.retryable = true;
        return Err(err);
    }
    if !status.is_success() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!(
                "webhook endpoint rejected payload with HTTP {}",
                status.as_u16()
            ),
        ));
    }

    let mut receipt_id: Option<String> = None;
    let mut accepted_at = Utc::now();
    if let Ok(ack) = serde_json::from_slice::<NotificationWebhookAckResponse>(bounded) {
        if !ack.accepted {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                ack.message
                    .unwrap_or_else(|| "webhook endpoint returned accepted=false".to_string()),
            ));
        }
        receipt_id = Some(ack.receipt_id);
        if let Some(ts) = ack.received_at {
            accepted_at = ts;
        }
    }

    Ok(WebhookDeliveryOutcome {
        status_code: status.as_u16(),
        receipt_id,
        accepted_at,
        response_excerpt: excerpt,
    })
}
