//! Task D19: SMTP Mail notification route module & OpenAPI mail helpers (`MSG-01`).
//!
//! Channel CRUD/test endpoints (`/api/v1/notifications/channels*`) are owned by D16;
//! this module exposes the pre-mounted `router()` and OpenAPI-aligned Email/SMTP
//! config parsing, SSRF pre-validation, target masking, secret redaction, and
//! `NotificationDelivery` response helpers.

use crate::common::{ApiError, AppState, REDACTED_VALUE};
use axum::Router;
use chrono::{DateTime, Utc};
use cp_core::{
    CoreError, CoreResult, EgressPurpose, ErrorCode, NotificationMessage, NotificationReceipt,
    NotificationSeverity, RequestId,
};
use cp_providers::egress::PolicyEgressValidator;
use cp_providers::messaging::mail::{
    validate_no_header_injection, SmtpAuthMethod, SmtpMailConfig, SmtpTlsMode, Zeroizing,
    DEFAULT_SMTP_CONNECT_TIMEOUT_SECS, DEFAULT_SMTP_REQUEST_TIMEOUT_SECS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

pub fn router() -> Router<AppState> {
    Router::new()
}

/// Raw JSON `config` payload for `CreateNotificationChannelRequest` when `kind == "email"`.
#[derive(Clone, Deserialize)]
pub struct EmailChannelConfigInput {
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub tls_mode: Option<SmtpTlsMode>,
    #[serde(default)]
    pub auth_method: Option<SmtpAuthMethod>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default, alias = "smtp_password")]
    pub password: Option<String>,
    pub from: String,
    #[serde(default, alias = "recipients")]
    pub to: EmailRecipientsInput,
    #[serde(default)]
    pub reply_to: Option<String>,
    #[serde(default)]
    pub subject_prefix: Option<String>,
    #[serde(default)]
    pub ehlo_domain: Option<String>,
    #[serde(default)]
    pub connect_timeout_secs: Option<u64>,
    #[serde(default)]
    pub request_timeout_secs: Option<u64>,
}

impl fmt::Debug for EmailChannelConfigInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailChannelConfigInput")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("auth_method", &self.auth_method)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| REDACTED_VALUE))
            .field("from", &self.from)
            .field("to", &self.to)
            .field("reply_to", &self.reply_to)
            .field("subject_prefix", &self.subject_prefix)
            .field("ehlo_domain", &self.ehlo_domain)
            .finish()
    }
}

/// Accepts either a JSON array of recipient addresses or a single recipient string.
#[derive(Clone, Debug, Deserialize, Default)]
#[serde(untagged)]
pub enum EmailRecipientsInput {
    #[default]
    Empty,
    Single(String),
    Many(Vec<String>),
}

impl EmailRecipientsInput {
    #[must_use]
    pub fn into_vec(self) -> Vec<String> {
        match self {
            Self::Empty => Vec::new(),
            Self::Single(s) => {
                let t = s.trim();
                if t.is_empty() {
                    Vec::new()
                } else {
                    vec![t.to_string()]
                }
            }
            Self::Many(list) => list
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        }
    }
}

/// OpenAPI `NotificationDelivery` projection for email test/send results.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmailNotificationDeliveryDto {
    pub id: String,
    pub event_id: String,
    pub channel_id: String,
    pub category: String,
    pub severity: NotificationSeverity,
    pub title: String,
    pub status: String,
    pub receipt_id: Option<String>,
    pub attempt_count: i32,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
}

/// Parse and validate `CreateNotificationChannelRequest.config` for `kind == email`.
pub fn parse_and_validate_email_channel_config(config: &Value) -> CoreResult<SmtpMailConfig> {
    let input: EmailChannelConfigInput = serde_json::from_value(config.clone()).map_err(|e| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid email channel config payload: {e}"),
        )
        .with_detail("config", "invalid email channel JSON schema")
    })?;

    let tls_mode = input.tls_mode.unwrap_or_default();
    let port = input.port.unwrap_or_else(|| tls_mode.default_port());
    let auth_method = input.auth_method.unwrap_or_default();
    let connect_secs = input
        .connect_timeout_secs
        .unwrap_or(DEFAULT_SMTP_CONNECT_TIMEOUT_SECS)
        .clamp(1, 30);
    let request_secs = input
        .request_timeout_secs
        .unwrap_or(DEFAULT_SMTP_REQUEST_TIMEOUT_SECS)
        .clamp(1, 60);

    let cfg = SmtpMailConfig {
        host: input.host.trim().to_string(),
        port,
        tls_mode,
        auth_method,
        username: input
            .username
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty()),
        password: input.password.filter(|p| !p.is_empty()).map(Zeroizing::new),
        from: input.from.trim().to_string(),
        to: input.to.into_vec(),
        reply_to: input
            .reply_to
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty()),
        subject_prefix: input
            .subject_prefix
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty()),
        ehlo_domain: input
            .ehlo_domain
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty()),
        extra_ca_pem: None,
        connect_timeout: Duration::from_secs(connect_secs),
        request_timeout: Duration::from_secs(request_secs),
    };

    cfg.validate()?;
    Ok(cfg)
}

/// Pre-validate SMTP host:port through the C08 `PolicyEgressValidator` when creating or
/// updating an Email notification channel (`openapi.yaml` `createNotificationChannel`).
pub async fn validate_email_channel_egress(
    config: &SmtpMailConfig,
    validator: &PolicyEgressValidator,
) -> CoreResult<Vec<SocketAddr>> {
    config.validate()?;
    let bare_host = config
        .host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| config.host.trim());

    let addrs = validator
        .validate_socket_target(bare_host, config.port, EgressPurpose::NotificationSmtp)
        .await?;

    if config.tls_mode == SmtpTlsMode::Plain {
        for addr in &addrs {
            let matched = validator.verify_peer_ip(addr.ip(), EgressPurpose::NotificationSmtp)?;
            if matched.is_none() && !addr.ip().is_loopback() {
                return Err(CoreError::new(
                    ErrorCode::EgressBlocked,
                    "plaintext SMTP is blocked for non-allowlisted public targets; use STARTTLS or SMTPS",
                ));
            }
        }
    }

    Ok(addrs)
}

/// Build `NotificationChannel.masked_target` for an Email/SMTP channel without exposing secrets.
#[must_use]
pub fn mask_email_channel_target(config: &SmtpMailConfig) -> String {
    let scheme = match config.tls_mode {
        SmtpTlsMode::StartTls => "smtp+starttls",
        SmtpTlsMode::Smtps => "smtps",
        SmtpTlsMode::Plain => "smtp",
    };
    let masked_recipients: Vec<String> = config
        .to
        .iter()
        .map(|addr| mask_email_address(addr))
        .collect();
    let rcpt_display = if masked_recipients.is_empty() {
        "[none]".to_string()
    } else {
        masked_recipients.join(", ")
    };
    format!(
        "{scheme}://{}:{} -> {rcpt_display}",
        config.host.trim(),
        config.port
    )
}

fn mask_email_address(raw: &str) -> String {
    let addr_part = if let (Some(s), Some(e)) = (raw.find('<'), raw.rfind('>')) {
        if e > s {
            &raw[s + 1..e]
        } else {
            raw.trim()
        }
    } else {
        raw.trim()
    };

    if let Some((local, domain)) = addr_part.split_once('@') {
        let first = local.chars().next().unwrap_or('*');
        format!("{first}***@{domain}")
    } else {
        REDACTED_VALUE.to_string()
    }
}

/// Scrub `password` / `smtp_password` from JSON channel config prior to persistence/logging/response.
#[must_use]
pub fn redact_email_config_for_response(config: &Value) -> Value {
    let mut cloned = config.clone();
    if let Some(obj) = cloned.as_object_mut() {
        for key in ["password", "smtp_password", "secret"] {
            if obj.contains_key(key) {
                obj.insert(key.to_string(), Value::String(REDACTED_VALUE.to_string()));
            }
        }
    }
    cloned
}

/// Convert a [`NotificationMessage`] and [`NotificationReceipt`] into an OpenAPI `NotificationDelivery` DTO.
pub fn receipt_to_notification_delivery(
    msg: &NotificationMessage,
    channel_id: &str,
    receipt: &NotificationReceipt,
    created_at: DateTime<Utc>,
) -> CoreResult<EmailNotificationDeliveryDto> {
    validate_no_header_injection("title", &msg.title)?;
    Ok(EmailNotificationDeliveryDto {
        id: msg.delivery_id.clone(),
        event_id: msg.event_id.clone(),
        channel_id: channel_id.to_string(),
        category: msg.category.clone(),
        severity: msg.severity,
        title: msg.title.clone(),
        status: if receipt.accepted {
            "accepted".to_string()
        } else {
            "failed".to_string()
        },
        receipt_id: Some(receipt.receipt_id.clone()),
        attempt_count: 1,
        last_error: if receipt.accepted {
            None
        } else {
            receipt.message.clone()
        },
        created_at,
        delivered_at: if receipt.accepted {
            Some(receipt.received_at)
        } else {
            None
        },
    })
}

/// Map a D19 SMTP [`CoreError`] to an HTTP [`ApiError`] (`ErrorResponse` with `X-Request-Id`).
#[must_use]
pub fn mail_error_to_api_error(err: CoreError, request_id: RequestId) -> ApiError {
    ApiError::new(err, request_id)
}

/// Build an OpenAPI `NotificationDelivery` JSON payload directly.
pub fn receipt_to_notification_delivery_json(
    msg: &NotificationMessage,
    channel_id: &str,
    receipt: &NotificationReceipt,
    created_at: DateTime<Utc>,
) -> CoreResult<Value> {
    let dto = receipt_to_notification_delivery(msg, channel_id, receipt, created_at)?;
    Ok(json!(dto))
}
