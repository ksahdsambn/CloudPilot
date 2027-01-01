//! Task D16: Notification core manager, subscriptions, quiet hours, digest, redaction, and receipts.

use crate::secrets::mask_access_key_id;
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{
    DateTime, Duration as ChronoDuration, LocalResult, NaiveDate, NaiveTime, TimeZone, Utc,
};
use cp_core::vectors::parse_iana_timezone;
use cp_core::{
    CoreError, CoreResult, EgressPurpose, ErrorCode, NotificationChannel, NotificationChannelId,
    NotificationChannelKind, NotificationMessage, NotificationOutboxId, NotificationOutboxStatus,
    NotificationReceipt, NotificationSeverity, UserId,
};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";
pub const DEFAULT_BARK_BASE_URL: &str = "https://api.day.app";
pub const DEFAULT_SMTP_PORT: u16 = 587;
pub const DEFAULT_MAX_OUTBOX_ATTEMPTS: i32 = 5;
pub const DEFAULT_BASE_BACKOFF_SECS: i64 = 15;
pub const DEFAULT_CLAIM_LEASE_SECS: i64 = 60;

/// Canonical 12+ notification event types covered by `MSG-01`.
pub const CANONICAL_EVENT_TYPES: &[&str] = &[
    "instance.created",
    "instance.destroyed",
    "traffic.threshold",
    "traffic.breaker",
    "instance.state_changed",
    "instance.ip_rotated",
    "dns.sync",
    "instance.expiring",
    "cost.alert",
    "permission.invalid",
    "account.sync_error",
    "job.failed",
    "backup.failed",
    "cloud_credential.revoked",
    "digest.daily_summary",
    "notification.test",
];

#[derive(Clone, Debug)]
pub struct CoreMessagingModuleMarker;

impl CoreMessagingModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D16"
    }
}

pub fn _check_core_dep(_kind: NotificationChannelKind) {}

/// Canonical `(event_id, channel_id)` dedupe key matching `C08Repo::canonical_event_channel_dedupe_key`.
#[must_use]
pub fn canonical_event_channel_dedupe_key(
    event_id: &str,
    channel_id: NotificationChannelId,
) -> String {
    format!("evt:{}:ch:{}", event_id.trim(), channel_id.0)
}

/// Returns `true` when an event represents a critical or high-severity safety alert
/// (e.g. circuit-breaker auto-destroy, credential compromise/revocation, imminent destruction).
#[must_use]
pub fn is_critical_safety_event(category: &str, severity: NotificationSeverity) -> bool {
    if severity == NotificationSeverity::Critical {
        return true;
    }
    if severity >= NotificationSeverity::High {
        let cat = category.trim().to_ascii_lowercase();
        return cat.starts_with("traffic.breaker")
            || cat.starts_with("cloud_credential.revoked")
            || cat.starts_with("credential.compromised")
            || cat.starts_with("destruction.imminent")
            || cat.starts_with("security.");
    }
    false
}

/// Evaluate whether a subscription rule matches an incoming event category & severity.
#[must_use]
pub fn subscription_matches_event(
    sub_event_type: &str,
    sub_min_severity: NotificationSeverity,
    sub_enabled: bool,
    event_category: &str,
    event_severity: NotificationSeverity,
) -> bool {
    if !sub_enabled || event_severity < sub_min_severity {
        return false;
    }
    let pattern = sub_event_type.trim();
    let category = event_category.trim();
    if pattern.is_empty() || category.is_empty() {
        return false;
    }
    if pattern == "*" || pattern.eq_ignore_ascii_case("all") || pattern == category {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return category == prefix || category.starts_with(&format!("{prefix}."));
    }
    category.starts_with(&format!("{pattern}."))
}

// ============================================================================
// Strict Secret & PII Redaction
// ============================================================================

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
    "cloud_init",
    "webhook_url",
    "smtp_url",
    "database_url",
    "dsn",
];

fn is_sensitive_json_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('-', "_");
    if matches!(
        normalized.as_str(),
        "idempotency_key"
            | "request_id"
            | "aws_request_id"
            | "dedup_key"
            | "dedupe_key"
            | "key_version"
            | "token_version"
            | "key_pair_name"
            | "ssh_key_id"
            | "equivalence_group_key"
            | "masked_target"
            | "has_user_data"
            | "user_data_sha256"
    ) {
        return false;
    }
    if SENSITIVE_JSON_KEYS.contains(&normalized.as_str()) {
        return true;
    }
    normalized.contains("secret")
        || normalized.contains("password")
        || normalized.contains("passwd")
        || normalized.contains("private_key")
        || normalized.contains("bot_token")
        || normalized.contains("device_key")
        || normalized.contains("session_token")
        || normalized.contains("access_token")
        || normalized.contains("refresh_token")
        || normalized.contains("api_token")
        || normalized.contains("signing_key")
        || normalized.contains("webhook_url")
}

/// Redact inline secrets, credentials, tokens, URLs with userinfo, and private keys from text.
#[must_use]
pub fn redact_notification_text(input: &str) -> String {
    let mut out = input.to_string();

    if out.contains("-----BEGIN") && out.contains("PRIVATE KEY-----") {
        return REDACTED_PLACEHOLDER.to_string();
    }

    // Mask AWS Access Key IDs (AKIA / ASIA / AROA)
    for prefix in ["AKIA", "ASIA", "AROA"] {
        let mut search_from = 0;
        while let Some(rel_idx) = out[search_from..].find(prefix) {
            let start = search_from + rel_idx;
            let rest = &out[start..];
            let key_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric())
                .count();
            if (16..=32).contains(&key_len) {
                let candidate = &out[start..start + key_len];
                if candidate
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                {
                    let masked = mask_access_key_id(candidate);
                    out.replace_range(start..start + key_len, &masked);
                    search_from = start + masked.len();
                    continue;
                }
            }
            search_from = start + prefix.len();
        }
    }

    // Mask URLs with embedded userinfo or sensitive webhook paths
    for scheme in [
        "https://",
        "http://",
        "postgres://",
        "postgresql://",
        "smtps://",
        "smtp://",
    ] {
        let mut search_from = 0;
        while let Some(rel_idx) = out[search_from..].find(scheme) {
            let start = search_from + rel_idx;
            let rest = &out[start..];
            let end_rel = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '>' | ')' | ','))
                .unwrap_or(rest.len());
            let raw_url = &out[start..start + end_rel];
            if let Ok(mut parsed) = Url::parse(raw_url) {
                let mut changed = false;
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    let _ = parsed.set_username("redacted");
                    let _ = parsed.set_password(Some("redacted"));
                    changed = true;
                }
                let host_lower = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
                if (host_lower.contains("discord.com") || host_lower.contains("discordapp.com"))
                    && parsed.path().contains("/api/webhooks/")
                {
                    parsed.set_path("/api/webhooks/[REDACTED]");
                    parsed.set_query(None);
                    changed = true;
                }
                if host_lower.contains("api.telegram.org") && parsed.path().contains("/bot") {
                    parsed.set_path("/bot[REDACTED]");
                    parsed.set_query(None);
                    changed = true;
                }
                if changed {
                    let replacement = parsed.to_string();
                    out.replace_range(start..start + end_rel, &replacement);
                    search_from = start + replacement.len();
                    continue;
                }
            }
            search_from = start + end_rel.max(scheme.len());
        }
    }

    // Mask inline key=value secret assignments
    for marker in [
        "bot_token=",
        "device_key=",
        "signing_secret=",
        "webhook_secret=",
        "smtp_password=",
        "password=",
        "aws_secret_access_key=",
        "AWS_SECRET_ACCESS_KEY=",
        "Authorization: Bearer ",
        "authorization: bearer ",
        "Bearer ",
    ] {
        let mut search_from = 0;
        while let Some(rel_idx) = out[search_from..].find(marker) {
            let val_start = search_from + rel_idx + marker.len();
            let val_len = out[val_start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '&' | ';' | '"' | '\'' | ','))
                .unwrap_or(out.len() - val_start);
            if val_len > 0 {
                out.replace_range(val_start..val_start + val_len, REDACTED_PLACEHOLDER);
                search_from = val_start + REDACTED_PLACEHOLDER.len();
            } else {
                search_from = val_start;
            }
        }
    }

    // Mask Telegram bot<id>:<token> literal patterns
    let mut tg_from = 0;
    while let Some(rel_idx) = out[tg_from..].find("bot") {
        let start = tg_from + rel_idx;
        let rest = &out[start + 3..];
        let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len >= 5 && rest.as_bytes().get(digits_len) == Some(&b':') {
            let after_colon = &rest[digits_len + 1..];
            let tok_len = after_colon
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count();
            if tok_len >= 12 {
                let total_end = start + 3 + digits_len + 1 + tok_len;
                out.replace_range(start..total_end, "bot[REDACTED]");
                tg_from = start + "bot[REDACTED]".len();
                continue;
            }
        }
        tg_from = start + 3;
    }

    out
}

/// Recursively redact secrets and sensitive fields inside a JSON value.
#[must_use]
pub fn redact_notification_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let key_norm = k.trim().to_ascii_lowercase().replace('-', "_");
                if is_sensitive_json_key(k) {
                    out.insert(k.clone(), Value::String(REDACTED_PLACEHOLDER.to_string()));
                } else if matches!(key_norm.as_str(), "access_key_id" | "aws_access_key_id") {
                    if let Some(s) = v.as_str() {
                        out.insert(k.clone(), Value::String(mask_access_key_id(s)));
                    } else {
                        out.insert(k.clone(), Value::String(REDACTED_PLACEHOLDER.to_string()));
                    }
                } else {
                    out.insert(k.clone(), redact_notification_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_notification_value).collect()),
        Value::String(s) => Value::String(redact_notification_text(s)),
        other => other.clone(),
    }
}

/// Produce a strictly redacted copy of [`NotificationMessage`] prior to rendering or storage.
#[must_use]
pub fn redact_notification_message(msg: &NotificationMessage) -> NotificationMessage {
    let mut out = msg.clone();
    out.title = redact_notification_text(&msg.title);
    out.summary = redact_notification_text(&msg.summary);
    out.resource = msg.resource.as_ref().map(redact_notification_value);
    out.details = redact_notification_value(&msg.details);
    out.action_url = msg.action_url.as_deref().map(redact_notification_text);
    out
}

// ============================================================================
// Channel Config Validation, Secret Splitting & Masking
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelEgressTarget {
    Url {
        url: String,
        purpose: EgressPurpose,
    },
    Socket {
        host: String,
        port: u16,
        purpose: EgressPurpose,
    },
}

fn non_empty_str_field<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(Value::String(s)) = obj.get(*k) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    None
}

fn mask_keep_tail(s: &str, keep: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= keep {
        return "****".to_string();
    }
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("****{tail}")
}

fn mask_email_addr(email: &str) -> String {
    let t = email.trim();
    if let Some((local, domain)) = t.split_once('@') {
        let first = local.chars().next().unwrap_or('*');
        format!("{first}***@{domain}")
    } else {
        REDACTED_PLACEHOLDER.to_string()
    }
}

fn mask_url_target(raw: &str) -> String {
    match Url::parse(raw.trim()) {
        Ok(u) => {
            let scheme = u.scheme();
            let host = u.host_str().unwrap_or("unknown");
            let port_part = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            format!("{scheme}://{host}{port_part}/****")
        }
        Err(_) => REDACTED_PLACEHOLDER.to_string(),
    }
}

/// Produce a masked display target string (`openapi.yaml` `NotificationChannel.masked_target`).
#[must_use]
pub fn mask_channel_target(kind: NotificationChannelKind, config: &Value) -> String {
    let Some(obj) = config.as_object() else {
        return REDACTED_PLACEHOLDER.to_string();
    };
    if let Some(Value::String(existing)) = obj.get("masked_target") {
        if !existing.trim().is_empty() {
            return existing.clone();
        }
    }
    match kind {
        NotificationChannelKind::Telegram => {
            let chat = obj
                .get("chat_id")
                .and_then(|v| match v {
                    Value::String(s) => Some(s.trim().to_string()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .unwrap_or_default();
            if chat.is_empty() {
                "telegram:****".to_string()
            } else {
                format!("chat:{}", mask_keep_tail(&chat, 4))
            }
        }
        NotificationChannelKind::Bark => {
            let base = non_empty_str_field(obj, &["server_url", "url", "base_url"])
                .unwrap_or(DEFAULT_BARK_BASE_URL);
            mask_url_target(base)
        }
        NotificationChannelKind::Email => {
            let recipient = if let Some(Value::String(s)) = obj.get("to") {
                Some(s.as_str())
            } else if let Some(Value::Array(arr)) = obj.get("to") {
                arr.first().and_then(Value::as_str)
            } else {
                None
            };
            recipient
                .map(mask_email_addr)
                .unwrap_or_else(|| "email:****".to_string())
        }
        NotificationChannelKind::Discord => {
            let raw = non_empty_str_field(obj, &["webhook_url", "url"]).unwrap_or("");
            if raw.is_empty() {
                "discord:****".to_string()
            } else {
                mask_url_target(raw)
            }
        }
        NotificationChannelKind::CustomWebhook => {
            let raw = non_empty_str_field(obj, &["url", "webhook_url"]).unwrap_or("");
            if raw.is_empty() {
                "webhook:****".to_string()
            } else {
                mask_url_target(raw)
            }
        }
    }
}

/// Extract outbound SSRF validation target from a channel config, if applicable.
pub fn extract_channel_egress_target(
    kind: NotificationChannelKind,
    raw_config: &Value,
) -> CoreResult<Option<ChannelEgressTarget>> {
    let obj = raw_config.as_object().ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            "channel config must be a JSON object",
        )
    })?;
    match kind {
        NotificationChannelKind::Telegram => {
            if let Some(base_url) = non_empty_str_field(obj, &["api_base_url", "base_url"]) {
                Ok(Some(ChannelEgressTarget::Url {
                    url: base_url.to_string(),
                    purpose: EgressPurpose::PublicProviderApi,
                }))
            } else {
                Ok(None)
            }
        }
        NotificationChannelKind::Bark => {
            let url = non_empty_str_field(obj, &["server_url", "url", "base_url"])
                .unwrap_or(DEFAULT_BARK_BASE_URL);
            Ok(Some(ChannelEgressTarget::Url {
                url: url.to_string(),
                purpose: EgressPurpose::NotificationBark,
            }))
        }
        NotificationChannelKind::Email => {
            let host = non_empty_str_field(obj, &["smtp_host", "host"]).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "email channel requires smtp_host",
                )
            })?;
            let port_val = obj
                .get("smtp_port")
                .or_else(|| obj.get("port"))
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(DEFAULT_SMTP_PORT));
            let port = u16::try_from(port_val).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "smtp_port must be 1..=65535")
            })?;
            if port == 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "smtp_port must be 1..=65535",
                ));
            }
            Ok(Some(ChannelEgressTarget::Socket {
                host: host.to_string(),
                port,
                purpose: EgressPurpose::NotificationSmtp,
            }))
        }
        NotificationChannelKind::Discord => {
            let url = non_empty_str_field(obj, &["webhook_url", "url"]).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "discord channel requires webhook_url",
                )
            })?;
            Ok(Some(ChannelEgressTarget::Url {
                url: url.to_string(),
                purpose: EgressPurpose::NotificationWebhook,
            }))
        }
        NotificationChannelKind::CustomWebhook => {
            let url = non_empty_str_field(obj, &["url", "webhook_url"]).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "custom_webhook channel requires url",
                )
            })?;
            Ok(Some(ChannelEgressTarget::Url {
                url: url.to_string(),
                purpose: EgressPurpose::NotificationWebhook,
            }))
        }
    }
}

/// Validate channel configuration and split into `(safe_config_json, secrets_json)`.
/// `safe_config_json` never contains raw secrets, passwords, bot tokens, device keys, or webhook URLs.
pub fn validate_and_split_channel_config(
    kind: NotificationChannelKind,
    raw_config: &Value,
) -> CoreResult<(Value, Value)> {
    let obj = raw_config.as_object().ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            "channel config must be a JSON object",
        )
    })?;

    let mut safe = Map::new();
    let mut secrets = Map::new();

    match kind {
        NotificationChannelKind::Telegram => {
            let bot_token = non_empty_str_field(obj, &["bot_token", "token"]).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "telegram channel requires non-empty bot_token",
                )
                .with_detail("config.bot_token", "required")
            })?;
            let chat_id = match obj.get("chat_id") {
                Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
                Some(Value::Number(n)) => n.to_string(),
                _ => {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "telegram channel requires chat_id",
                    )
                    .with_detail("config.chat_id", "required"));
                }
            };
            secrets.insert("bot_token".into(), Value::String(bot_token.to_string()));
            safe.insert("chat_id".into(), Value::String(chat_id));
            if let Some(tid) = obj.get("message_thread_id").and_then(Value::as_i64) {
                safe.insert("message_thread_id".into(), json!(tid));
            }
            if let Some(base) = non_empty_str_field(obj, &["api_base_url", "base_url"]) {
                safe.insert("api_base_url".into(), Value::String(base.to_string()));
            }
        }
        NotificationChannelKind::Bark => {
            let device_key = non_empty_str_field(obj, &["device_key"]).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "bark channel requires non-empty device_key",
                )
                .with_detail("config.device_key", "required")
            })?;
            let server_url = non_empty_str_field(obj, &["server_url", "url", "base_url"])
                .unwrap_or(DEFAULT_BARK_BASE_URL);
            let parsed = Url::parse(server_url).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "bark server_url must be a valid URL",
                )
            })?;
            if !matches!(parsed.scheme(), "https" | "http") {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "bark server_url must use http or https",
                ));
            }
            secrets.insert("device_key".into(), Value::String(device_key.to_string()));
            secrets.insert("server_url".into(), Value::String(server_url.to_string()));
            safe.insert(
                "server_host".into(),
                Value::String(parsed.host_str().unwrap_or("").to_string()),
            );
            if let Some(group) = non_empty_str_field(obj, &["group"]) {
                safe.insert("group".into(), Value::String(group.to_string()));
            }
        }
        NotificationChannelKind::Email => {
            let smtp_host = non_empty_str_field(obj, &["smtp_host", "host"]).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "email channel requires smtp_host",
                )
                .with_detail("config.smtp_host", "required")
            })?;
            let port_val = obj
                .get("smtp_port")
                .or_else(|| obj.get("port"))
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(DEFAULT_SMTP_PORT));
            let smtp_port = u16::try_from(port_val).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "smtp_port must be 1..=65535")
            })?;
            if smtp_port == 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "smtp_port must be 1..=65535",
                ));
            }
            let from = non_empty_str_field(obj, &["from"]).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "email channel requires from address",
                )
            })?;
            if !from.contains('@') {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "email 'from' must be a valid email address",
                ));
            }
            let to_list: Vec<String> = match obj.get("to") {
                Some(Value::String(s)) if s.trim().contains('@') => vec![s.trim().to_string()],
                Some(Value::Array(arr)) => {
                    let mut items = Vec::new();
                    for item in arr {
                        if let Some(s) = item.as_str().map(str::trim) {
                            if !s.contains('@') {
                                return Err(CoreError::new(
                                    ErrorCode::ValidationError,
                                    "all email 'to' entries must be valid email addresses",
                                ));
                            }
                            items.push(s.to_string());
                        }
                    }
                    if items.is_empty() {
                        return Err(CoreError::new(
                            ErrorCode::ValidationError,
                            "email channel requires at least one 'to' address",
                        ));
                    }
                    items
                }
                _ => {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "email channel requires valid 'to' address",
                    ));
                }
            };
            let tls_mode = non_empty_str_field(obj, &["tls_mode"]).unwrap_or("starttls");
            if !matches!(tls_mode, "starttls" | "smtps" | "none") {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "email tls_mode must be starttls, smtps, or none",
                ));
            }

            safe.insert("smtp_host".into(), Value::String(smtp_host.to_string()));
            safe.insert("smtp_port".into(), json!(smtp_port));
            safe.insert("tls_mode".into(), Value::String(tls_mode.to_string()));
            safe.insert("from".into(), Value::String(from.to_string()));
            safe.insert(
                "to_masked".into(),
                Value::Array(
                    to_list
                        .iter()
                        .map(|e| Value::String(mask_email_addr(e)))
                        .collect(),
                ),
            );

            secrets.insert("to".into(), json!(to_list));
            if let Some(username) = non_empty_str_field(obj, &["username", "smtp_username"]) {
                secrets.insert("username".into(), Value::String(username.to_string()));
            }
            if let Some(password) = non_empty_str_field(obj, &["password", "smtp_password"]) {
                secrets.insert("password".into(), Value::String(password.to_string()));
            }
        }
        NotificationChannelKind::Discord => {
            let webhook_url =
                non_empty_str_field(obj, &["webhook_url", "url"]).ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "discord channel requires non-empty webhook_url",
                    )
                    .with_detail("config.webhook_url", "required")
                })?;
            let parsed = Url::parse(webhook_url).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "discord webhook_url must be a valid URL",
                )
            })?;
            if !matches!(parsed.scheme(), "https" | "http") {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "discord webhook_url must use https",
                ));
            }
            secrets.insert("webhook_url".into(), Value::String(webhook_url.to_string()));
            if let Some(ch_name) = non_empty_str_field(obj, &["channel_name", "username"]) {
                safe.insert("channel_name".into(), Value::String(ch_name.to_string()));
            }
        }
        NotificationChannelKind::CustomWebhook => {
            let url = non_empty_str_field(obj, &["url", "webhook_url"]).ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "custom_webhook channel requires non-empty url",
                )
                .with_detail("config.url", "required")
            })?;
            let signing_secret =
                non_empty_str_field(obj, &["signing_secret", "webhook_secret", "secret"])
                    .ok_or_else(|| {
                        CoreError::new(
                            ErrorCode::ValidationError,
                            "custom_webhook channel requires signing_secret",
                        )
                        .with_detail("config.signing_secret", "required")
                    })?;
            if signing_secret.len() < 8 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "signing_secret must be at least 8 characters",
                ));
            }
            let parsed = Url::parse(url).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "custom_webhook url must be a valid URL",
                )
            })?;
            if !matches!(parsed.scheme(), "https" | "http") {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "custom_webhook url must use https",
                ));
            }
            secrets.insert("url".into(), Value::String(url.to_string()));
            secrets.insert(
                "signing_secret".into(),
                Value::String(signing_secret.to_string()),
            );
            if let Some(host) = parsed.host_str() {
                safe.insert("host".into(), Value::String(host.to_string()));
            }
        }
    }

    safe.insert(
        "masked_target".into(),
        Value::String(mask_channel_target(kind, raw_config)),
    );
    Ok((Value::Object(safe), Value::Object(secrets)))
}

/// Merge an updated config patch into existing `(safe_config, secrets)`, preserving secrets that
/// were omitted or passed as `"[REDACTED]"` while replacing any newly supplied secrets.
pub fn merge_channel_config_update(
    kind: NotificationChannelKind,
    existing_safe: &Value,
    existing_secrets: &Value,
    patch_config: &Value,
) -> CoreResult<(Value, Value)> {
    let patch_obj = patch_config.as_object().ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            "channel config must be a JSON object",
        )
    })?;

    let mut merged = Map::new();
    if let Some(s_obj) = existing_safe.as_object() {
        for (k, v) in s_obj {
            if !matches!(
                k.as_str(),
                "masked_target" | "rule_groups" | "digest_send_time_local" | "digest_timezone"
            ) {
                merged.insert(k.clone(), v.clone());
            }
        }
    }
    if let Some(sec_obj) = existing_secrets.as_object() {
        for (k, v) in sec_obj {
            merged.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in patch_obj {
        let is_redacted_marker = v.as_str().is_some_and(|s| s.trim() == REDACTED_PLACEHOLDER);
        if !is_redacted_marker {
            merged.insert(k.clone(), v.clone());
        }
    }

    let (mut new_safe, new_secrets) =
        validate_and_split_channel_config(kind, &Value::Object(merged))?;

    if let (Some(new_obj), Some(old_obj)) = (new_safe.as_object_mut(), existing_safe.as_object()) {
        for meta_key in ["rule_groups", "digest_send_time_local", "digest_timezone"] {
            if let Some(val) = old_obj.get(meta_key) {
                new_obj.insert(meta_key.to_string(), val.clone());
            }
        }
    }

    Ok((new_safe, new_secrets))
}

// ============================================================================
// Quiet Hours & Digest Timezone Evaluation
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHoursPolicy {
    pub start: Option<NaiveTime>,
    pub end: Option<NaiveTime>,
    pub timezone: String,
    pub allow_urgent_override: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuietHoursDecision {
    Immediate,
    DeferredUntil(DateTime<Utc>),
}

fn resolve_local_datetime<Tz: TimeZone>(
    tz: &Tz,
    date: NaiveDate,
    time: NaiveTime,
    fallback: DateTime<Utc>,
) -> DateTime<Utc> {
    let naive = date.and_time(time);
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => dt.with_timezone(&Utc),
        LocalResult::Ambiguous(dt1, _dt2) => dt1.with_timezone(&Utc),
        LocalResult::None => {
            for mins in (15..=120).step_by(15) {
                let shifted = naive + ChronoDuration::minutes(mins);
                if let LocalResult::Single(dt) | LocalResult::Ambiguous(dt, _) =
                    tz.from_local_datetime(&shifted)
                {
                    return dt.with_timezone(&Utc);
                }
            }
            fallback + ChronoDuration::hours(1)
        }
    }
}

/// Evaluate whether an event should be dispatched immediately or deferred until quiet hours end.
pub fn evaluate_quiet_hours(
    policy: &QuietHoursPolicy,
    category: &str,
    severity: NotificationSeverity,
    now: DateTime<Utc>,
) -> CoreResult<QuietHoursDecision> {
    let (Some(start), Some(end)) = (policy.start, policy.end) else {
        return Ok(QuietHoursDecision::Immediate);
    };
    if start == end {
        return Ok(QuietHoursDecision::Immediate);
    }

    if policy.allow_urgent_override && is_critical_safety_event(category, severity) {
        return Ok(QuietHoursDecision::Immediate);
    }

    let tz = parse_iana_timezone(if policy.timezone.trim().is_empty() {
        "UTC"
    } else {
        policy.timezone.trim()
    })?;
    let local_dt = now.with_timezone(&tz);
    let local_time = local_dt.time();
    let local_date = local_dt.date_naive();

    if start < end {
        if local_time >= start && local_time < end {
            let resume = resolve_local_datetime(&tz, local_date, end, now);
            return Ok(QuietHoursDecision::DeferredUntil(resume.max(now)));
        }
    } else {
        if local_time >= start {
            let next_day = local_date
                .succ_opt()
                .ok_or_else(|| CoreError::new(ErrorCode::InternalError, "date overflow"))?;
            let resume = resolve_local_datetime(&tz, next_day, end, now);
            return Ok(QuietHoursDecision::DeferredUntil(resume.max(now)));
        }
        if local_time < end {
            let resume = resolve_local_datetime(&tz, local_date, end, now);
            return Ok(QuietHoursDecision::DeferredUntil(resume.max(now)));
        }
    }

    Ok(QuietHoursDecision::Immediate)
}

/// Determine whether a daily digest is due to flush at `now` in the channel's IANA timezone.
pub fn is_digest_due(
    send_time_local: NaiveTime,
    timezone: &str,
    last_flushed_local_date: Option<NaiveDate>,
    now: DateTime<Utc>,
) -> CoreResult<bool> {
    let tz = parse_iana_timezone(if timezone.trim().is_empty() {
        "UTC"
    } else {
        timezone.trim()
    })?;
    let local_dt = now.with_timezone(&tz);
    let today = local_dt.date_naive();
    if last_flushed_local_date == Some(today) {
        return Ok(false);
    }
    Ok(local_dt.time() >= send_time_local)
}

// ============================================================================
// Signed Unsubscribe Token (HMAC-SHA256)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsubscribeClaims {
    pub user_id: UserId,
    pub channel_id: NotificationChannelId,
    pub event_type: String,
    pub expires_at: i64,
}

/// Create a signed, URL-safe one-click unsubscribe token for non-urgent alerts.
pub fn sign_unsubscribe_token(secret: &[u8], claims: &UnsubscribeClaims) -> CoreResult<String> {
    if secret.is_empty() {
        return Err(CoreError::new(
            ErrorCode::InternalError,
            "unsubscribe signing secret must not be empty",
        ));
    }
    let payload_bytes = serde_json::to_vec(claims).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to serialize unsubscribe claims: {e}"),
        )
    })?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to initialize unsubscribe HMAC: {e}"),
        )
    })?;
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{payload_b64}.{sig_b64}"))
}

/// Verify and decode an unsubscribe token using constant-time HMAC validation.
pub fn verify_unsubscribe_token(
    secret: &[u8],
    token: &str,
    now: DateTime<Utc>,
) -> CoreResult<UnsubscribeClaims> {
    let trimmed = token.trim();
    let Some((payload_b64, sig_b64)) = trimmed.split_once('.') else {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "invalid unsubscribe token format",
        ));
    };
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).map_err(|_| {
        CoreError::new(
            ErrorCode::Unauthorized,
            "invalid unsubscribe token signature encoding",
        )
    })?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to initialize unsubscribe HMAC: {e}"),
        )
    })?;
    mac.update(payload_b64.as_bytes());
    mac.verify_slice(&sig_bytes).map_err(|_| {
        CoreError::new(
            ErrorCode::Unauthorized,
            "unsubscribe token signature verification failed",
        )
    })?;

    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).map_err(|_| {
        CoreError::new(
            ErrorCode::Unauthorized,
            "invalid unsubscribe token payload encoding",
        )
    })?;
    let claims: UnsubscribeClaims = serde_json::from_slice(&payload_bytes).map_err(|_| {
        CoreError::new(ErrorCode::Unauthorized, "invalid unsubscribe token payload")
    })?;

    if claims.expires_at <= now.timestamp() {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "unsubscribe token has expired",
        ));
    }
    if claims.event_type.trim().is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "unsubscribe token event_type must not be empty",
        ));
    }
    Ok(claims)
}

// ============================================================================
// Channel Registry & Pluggable Dispatch Manager
// ============================================================================

#[async_trait]
pub trait ChannelFactory: Send + Sync {
    fn kind(&self) -> NotificationChannelKind;
    async fn build_channel(
        &self,
        channel_id: NotificationChannelId,
        config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>>;
}

/// Thread-safe registry of channel instances (test mocks or live overrides) and per-kind factories.
#[derive(Default)]
pub struct ChannelRegistry {
    instances: RwLock<HashMap<NotificationChannelId, Arc<dyn NotificationChannel>>>,
    factories: RwLock<BTreeMap<String, Arc<dyn ChannelFactory>>>,
}

impl std::fmt::Debug for ChannelRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inst_count = self.instances.read().map(|g| g.len()).unwrap_or(0);
        let fac_count = self.factories.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("ChannelRegistry")
            .field("registered_instances", &inst_count)
            .field("registered_factories", &fac_count)
            .finish()
    }
}

fn kind_key(kind: NotificationChannelKind) -> &'static str {
    match kind {
        NotificationChannelKind::Telegram => "telegram",
        NotificationChannelKind::Bark => "bark",
        NotificationChannelKind::Email => "email",
        NotificationChannelKind::Discord => "discord",
        NotificationChannelKind::CustomWebhook => "custom_webhook",
    }
}

impl ChannelRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_instance(
        &self,
        channel_id: NotificationChannelId,
        channel: Arc<dyn NotificationChannel>,
    ) {
        if let Ok(mut guard) = self.instances.write() {
            guard.insert(channel_id, channel);
        }
    }

    pub fn unregister_instance(&self, channel_id: NotificationChannelId) {
        if let Ok(mut guard) = self.instances.write() {
            guard.remove(&channel_id);
        }
    }

    pub fn register_factory(&self, factory: Arc<dyn ChannelFactory>) {
        if let Ok(mut guard) = self.factories.write() {
            guard.insert(kind_key(factory.kind()).to_string(), factory);
        }
    }

    pub fn get_instance(
        &self,
        channel_id: NotificationChannelId,
    ) -> Option<Arc<dyn NotificationChannel>> {
        self.instances
            .read()
            .ok()
            .and_then(|g| g.get(&channel_id).cloned())
    }

    pub async fn resolve_channel(
        &self,
        channel_id: NotificationChannelId,
        kind: NotificationChannelKind,
        config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        if let Some(inst) = self.get_instance(channel_id) {
            return Ok(inst);
        }
        let factory = self
            .factories
            .read()
            .ok()
            .and_then(|g| g.get(kind_key(kind)).cloned())
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::MaintenanceMode,
                    format!(
                        "no notification adapter registered for kind '{}'",
                        kind_key(kind)
                    ),
                )
            })?;
        factory
            .build_channel(channel_id, config_json, secrets_json)
            .await
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationEventInput {
    pub event_id: String,
    pub category: String,
    pub severity: NotificationSeverity,
    pub title: String,
    pub summary: String,
    pub tenant_user_id: Option<UserId>,
    pub include_system_fault: bool,
    pub resource: Option<Value>,
    pub details: Value,
    pub action_url: Option<String>,
    pub max_attempts: i32,
}

#[derive(Clone, Debug)]
pub struct RoutingSubscriptionInfo {
    pub event_type: String,
    pub min_severity: NotificationSeverity,
    pub is_enabled: bool,
}

#[derive(Clone, Debug)]
pub struct RoutingChannelInfo {
    pub id: NotificationChannelId,
    pub tenant_user_id: Option<UserId>,
    pub is_system_fault: bool,
    pub channel_type: NotificationChannelKind,
    pub is_enabled: bool,
    pub quiet_hours: QuietHoursPolicy,
    pub daily_digest_enabled: bool,
    pub subscriptions: Vec<RoutingSubscriptionInfo>,
}

#[derive(Clone, Debug)]
pub struct OutboxDispatchItem {
    pub id: NotificationOutboxId,
    pub tenant_user_id: Option<UserId>,
    pub channel_id: NotificationChannelId,
    pub channel_type: NotificationChannelKind,
    pub event_id: String,
    pub event_type: String,
    pub severity: NotificationSeverity,
    pub dedupe_key: String,
    pub payload_redacted: Value,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub config_json: Value,
    pub secrets_json: Value,
}

#[derive(Clone, Debug)]
pub struct EnqueueOutboxRequest {
    pub tenant_user_id: Option<UserId>,
    pub channel_id: NotificationChannelId,
    pub event_id: String,
    pub event_type: String,
    pub severity: NotificationSeverity,
    pub dedupe_key: String,
    pub payload_redacted: Value,
    pub max_attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct EnqueueOutboxOutcome {
    pub outbox_id: NotificationOutboxId,
    pub deduplicated: bool,
    pub status: NotificationOutboxStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteDispatchReport {
    pub enqueued_immediate: usize,
    pub deferred_quiet_hours: usize,
    pub buffered_digest: usize,
    pub deduplicated: usize,
    pub skipped_unmatched: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DispatchBatchReport {
    pub claimed: usize,
    pub accepted: usize,
    pub delivered: usize,
    pub retried: usize,
    pub failed: usize,
    pub suppressed: usize,
}

/// Persistence backend abstraction implemented over `D16Repo` + `C08Repo` + `SecretCipher`.
#[async_trait]
pub trait NotificationOutboxBackend: Send + Sync {
    async fn list_routing_candidates(
        &self,
        tenant_user_id: Option<UserId>,
        include_system_fault: bool,
    ) -> CoreResult<Vec<RoutingChannelInfo>>;

    async fn enqueue_outbox(&self, req: &EnqueueOutboxRequest) -> CoreResult<EnqueueOutboxOutcome>;

    async fn buffer_digest_event(
        &self,
        req: &EnqueueOutboxRequest,
    ) -> CoreResult<EnqueueOutboxOutcome>;

    async fn flush_due_digests(
        &self,
        now: DateTime<Utc>,
        force_all: bool,
    ) -> CoreResult<Vec<NotificationOutboxId>>;

    async fn claim_pending_batch(
        &self,
        limit: i64,
        now: DateTime<Utc>,
        lease_secs: i64,
    ) -> CoreResult<Vec<OutboxDispatchItem>>;

    async fn check_recipient_authorized(&self, item: &OutboxDispatchItem) -> CoreResult<bool>;

    async fn mark_accepted(
        &self,
        id: NotificationOutboxId,
        receipt_id: Option<&str>,
        accepted_at: DateTime<Utc>,
    ) -> CoreResult<()>;

    async fn mark_delivered(
        &self,
        id: NotificationOutboxId,
        receipt_id: Option<&str>,
        delivered_at: DateTime<Utc>,
    ) -> CoreResult<()>;

    async fn mark_retry_or_failed(
        &self,
        id: NotificationOutboxId,
        error_message: &str,
        retryable: bool,
        now: DateTime<Utc>,
        backoff_secs: i64,
    ) -> CoreResult<NotificationOutboxStatus>;

    async fn mark_suppressed(&self, id: NotificationOutboxId, reason: &str) -> CoreResult<()>;
}

/// Core notification orchestrator coordinating routing, redaction, quiet hours,
/// daily digest batching, deduplication, channel registry dispatch, and receipt tracking.
pub struct NotificationManager {
    backend: Arc<dyn NotificationOutboxBackend>,
    registry: Arc<ChannelRegistry>,
    base_backoff_secs: i64,
    claim_lease_secs: i64,
}

impl std::fmt::Debug for NotificationManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationManager")
            .field("registry", &self.registry)
            .field("base_backoff_secs", &self.base_backoff_secs)
            .field("claim_lease_secs", &self.claim_lease_secs)
            .finish()
    }
}

impl NotificationManager {
    #[must_use]
    pub fn new(
        backend: Arc<dyn NotificationOutboxBackend>,
        registry: Arc<ChannelRegistry>,
    ) -> Self {
        Self {
            backend,
            registry,
            base_backoff_secs: DEFAULT_BASE_BACKOFF_SECS,
            claim_lease_secs: DEFAULT_CLAIM_LEASE_SECS,
        }
    }

    #[must_use]
    pub const fn with_backoff_secs(mut self, secs: i64) -> Self {
        self.base_backoff_secs = if secs < 1 { 1 } else { secs };
        self
    }

    #[must_use]
    pub const fn with_claim_lease_secs(mut self, secs: i64) -> Self {
        self.claim_lease_secs = if secs < 5 { 5 } else { secs };
        self
    }

    /// Route an event across matching channels, redact payload before storage,
    /// apply quiet-hours deferral + critical override and digest batching, and persist to outbox.
    pub async fn publish_event(
        &self,
        event: &NotificationEventInput,
        now: DateTime<Utc>,
    ) -> CoreResult<RouteDispatchReport> {
        let candidates = self
            .backend
            .list_routing_candidates(event.tenant_user_id, event.include_system_fault)
            .await?;

        let mut report = RouteDispatchReport::default();
        let urgent = is_critical_safety_event(&event.category, event.severity);

        let redacted_msg = redact_notification_message(&NotificationMessage {
            event_id: event.event_id.clone(),
            delivery_id: String::new(),
            dedup_key: String::new(),
            timestamp: now,
            category: event.category.clone(),
            severity: event.severity,
            title: event.title.clone(),
            summary: event.summary.clone(),
            beneficiary_user_id: event.tenant_user_id,
            resource: event.resource.clone(),
            details: event.details.clone(),
            action_url: event.action_url.clone(),
        });

        for ch in candidates {
            if !ch.is_enabled {
                report.skipped_unmatched += 1;
                continue;
            }

            let matched = if ch.is_system_fault {
                event.include_system_fault || event.tenant_user_id.is_none()
            } else {
                ch.subscriptions.iter().any(|s| {
                    subscription_matches_event(
                        &s.event_type,
                        s.min_severity,
                        s.is_enabled,
                        &event.category,
                        event.severity,
                    )
                })
            };

            if !matched {
                report.skipped_unmatched += 1;
                continue;
            }

            let dedupe_key = canonical_event_channel_dedupe_key(&event.event_id, ch.id);
            let payload_redacted = json!({
                "event_id": redacted_msg.event_id,
                "category": redacted_msg.category,
                "severity": redacted_msg.severity,
                "title": redacted_msg.title,
                "summary": redacted_msg.summary,
                "beneficiary_user_id": redacted_msg.beneficiary_user_id.map(|u| u.0.to_string()),
                "resource": redacted_msg.resource,
                "details": redacted_msg.details,
                "action_url": redacted_msg.action_url,
                "timestamp": now,
            });

            if ch.daily_digest_enabled && !urgent {
                let outcome = self
                    .backend
                    .buffer_digest_event(&EnqueueOutboxRequest {
                        tenant_user_id: ch.tenant_user_id,
                        channel_id: ch.id,
                        event_id: event.event_id.clone(),
                        event_type: event.category.clone(),
                        severity: event.severity,
                        dedupe_key: format!("digest_buf:{dedupe_key}"),
                        payload_redacted,
                        max_attempts: event.max_attempts.max(1),
                        next_attempt_at: now,
                    })
                    .await?;
                if outcome.deduplicated {
                    report.deduplicated += 1;
                } else {
                    report.buffered_digest += 1;
                }
                continue;
            }

            let decision =
                evaluate_quiet_hours(&ch.quiet_hours, &event.category, event.severity, now)?;
            let next_attempt_at = match decision {
                QuietHoursDecision::Immediate => now,
                QuietHoursDecision::DeferredUntil(resume_at) => resume_at,
            };

            let outcome = self
                .backend
                .enqueue_outbox(&EnqueueOutboxRequest {
                    tenant_user_id: ch.tenant_user_id,
                    channel_id: ch.id,
                    event_id: event.event_id.clone(),
                    event_type: event.category.clone(),
                    severity: event.severity,
                    dedupe_key,
                    payload_redacted,
                    max_attempts: event.max_attempts.max(1),
                    next_attempt_at,
                })
                .await?;

            if outcome.deduplicated {
                report.deduplicated += 1;
            } else if matches!(decision, QuietHoursDecision::DeferredUntil(_)) {
                report.deferred_quiet_hours += 1;
            } else {
                report.enqueued_immediate += 1;
            }
        }

        Ok(report)
    }

    /// Claim and dispatch due outbox items, re-checking recipient authorization before sending.
    pub async fn dispatch_due(
        &self,
        now: DateTime<Utc>,
        limit: i64,
    ) -> CoreResult<DispatchBatchReport> {
        let items = self
            .backend
            .claim_pending_batch(limit, now, self.claim_lease_secs)
            .await?;

        let mut report = DispatchBatchReport {
            claimed: items.len(),
            ..DispatchBatchReport::default()
        };

        for item in items {
            let authorized = self.backend.check_recipient_authorized(&item).await?;
            if !authorized {
                self.backend
                    .mark_suppressed(
                        item.id,
                        "recipient authorization revoked, unsubscribed, or channel disabled",
                    )
                    .await?;
                report.suppressed += 1;
                continue;
            }

            let adapter = match self
                .registry
                .resolve_channel(
                    item.channel_id,
                    item.channel_type,
                    &item.config_json,
                    &item.secrets_json,
                )
                .await
            {
                Ok(ch) => ch,
                Err(err) => {
                    let sanitized = redact_notification_text(&err.message);
                    let status = self
                        .backend
                        .mark_retry_or_failed(
                            item.id,
                            &sanitized,
                            err.retryable,
                            now,
                            self.base_backoff_secs,
                        )
                        .await?;
                    if status == NotificationOutboxStatus::Failed {
                        report.failed += 1;
                    } else {
                        report.retried += 1;
                    }
                    continue;
                }
            };

            let msg = build_message_from_outbox(&item, now);
            match adapter.send(&msg).await {
                Ok(receipt) if receipt.accepted => {
                    let rid = Some(receipt.receipt_id.as_str());
                    self.backend
                        .mark_accepted(item.id, rid, receipt.received_at)
                        .await?;
                    report.accepted += 1;
                    if receipt
                        .message
                        .as_deref()
                        .is_some_and(|m| m.eq_ignore_ascii_case("delivered"))
                    {
                        self.backend
                            .mark_delivered(item.id, rid, receipt.received_at)
                            .await?;
                        report.delivered += 1;
                    }
                }
                Ok(receipt) => {
                    let reason = redact_notification_text(
                        receipt
                            .message
                            .as_deref()
                            .unwrap_or("provider rejected notification"),
                    );
                    let status = self
                        .backend
                        .mark_retry_or_failed(item.id, &reason, false, now, self.base_backoff_secs)
                        .await?;
                    if status == NotificationOutboxStatus::Failed {
                        report.failed += 1;
                    } else {
                        report.retried += 1;
                    }
                }
                Err(err) => {
                    let retryable = err.retryable
                        || matches!(
                            err.code,
                            ErrorCode::RateLimited
                                | ErrorCode::ProviderThrottled
                                | ErrorCode::ProviderTimeout
                        );
                    let sanitized = redact_notification_text(&err.message);
                    let status = self
                        .backend
                        .mark_retry_or_failed(
                            item.id,
                            &sanitized,
                            retryable,
                            now,
                            self.base_backoff_secs,
                        )
                        .await?;
                    if status == NotificationOutboxStatus::Failed {
                        report.failed += 1;
                    } else {
                        report.retried += 1;
                    }
                }
            }
        }

        Ok(report)
    }

    /// Flush due daily digests into `notification_outbox`.
    pub async fn flush_due_digests(
        &self,
        now: DateTime<Utc>,
        force_all: bool,
    ) -> CoreResult<Vec<NotificationOutboxId>> {
        self.backend.flush_due_digests(now, force_all).await
    }

    /// Send a synchronous test notification through the channel's adapter.
    pub async fn send_test(
        &self,
        channel_id: NotificationChannelId,
        kind: NotificationChannelKind,
        config_json: &Value,
        secrets_json: &Value,
        owner_user_id: Option<UserId>,
        now: DateTime<Utc>,
    ) -> CoreResult<NotificationReceipt> {
        let adapter = self
            .registry
            .resolve_channel(channel_id, kind, config_json, secrets_json)
            .await?;
        let test_id = NotificationOutboxId::new_v4();
        let msg = redact_notification_message(&NotificationMessage {
            event_id: test_id.0.to_string(),
            delivery_id: test_id.0.to_string(),
            dedup_key: format!("test:{}:{}", channel_id.0, test_id.0),
            timestamp: now,
            category: "notification.test".to_string(),
            severity: NotificationSeverity::Info,
            title: "CloudPilot Notification Channel Test".to_string(),
            summary: format!("Test notification for channel {}", channel_id.0),
            beneficiary_user_id: owner_user_id,
            resource: None,
            details: json!({ "test": true, "channel_id": channel_id.0.to_string() }),
            action_url: None,
        });
        adapter.send(&msg).await
    }
}

fn build_message_from_outbox(item: &OutboxDispatchItem, now: DateTime<Utc>) -> NotificationMessage {
    let payload = redact_notification_value(&item.payload_redacted);
    let title = payload
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or(&item.event_type)
        .to_string();
    let summary = payload
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or(&item.event_type)
        .to_string();
    let resource = payload.get("resource").filter(|v| !v.is_null()).cloned();
    let details = payload
        .get("details")
        .cloned()
        .unwrap_or_else(|| payload.clone());
    let action_url = payload
        .get("action_url")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let timestamp = payload
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(now);

    redact_notification_message(&NotificationMessage {
        event_id: item.event_id.clone(),
        delivery_id: item.id.0.to_string(),
        dedup_key: item.dedupe_key.clone(),
        timestamp,
        category: item.event_type.clone(),
        severity: item.severity,
        title,
        summary,
        beneficiary_user_id: item.tenant_user_id,
        resource,
        details,
        action_url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_and_inline_tokens() {
        let ak = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let val = json!({
            "bot_token": "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
            "smtp_password": "super-secret-password",
            "aws_access_key_id": ak,
            "nested": {
                "signing_secret": "hmac-secret-12345",
                "summary": "Failed https://user:pw@example.com/hook and bot987654:ABCDEF_1234567890"
            },
            "idempotency_key": "idem-123"
        });
        let redacted = redact_notification_value(&val);
        assert_eq!(redacted["bot_token"], REDACTED_PLACEHOLDER);
        assert_eq!(redacted["smtp_password"], REDACTED_PLACEHOLDER);
        assert_eq!(redacted["aws_access_key_id"], "AKIA************MPLE");
        assert_eq!(redacted["nested"]["signing_secret"], REDACTED_PLACEHOLDER);
        assert_eq!(redacted["idempotency_key"], "idem-123");
        let summary = redacted["nested"]["summary"].as_str().unwrap();
        assert!(!summary.contains("pw"));
        assert!(!summary.contains("ABCDEF_1234567890"));
    }

    #[test]
    fn quiet_hours_overnight_defers_normal_and_overrides_critical() {
        let policy = QuietHoursPolicy {
            start: NaiveTime::from_hms_opt(23, 0, 0),
            end: NaiveTime::from_hms_opt(7, 0, 0),
            timezone: "Asia/Shanghai".to_string(),
            allow_urgent_override: true,
        };
        let now = DateTime::parse_from_rfc3339("2026-01-15T18:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let normal =
            evaluate_quiet_hours(&policy, "instance.created", NotificationSeverity::Info, now)
                .unwrap();
        let expected_end = DateTime::parse_from_rfc3339("2026-01-15T23:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(normal, QuietHoursDecision::DeferredUntil(expected_end));

        let critical = evaluate_quiet_hours(
            &policy,
            "traffic.breaker_auto_destroy",
            NotificationSeverity::Critical,
            now,
        )
        .unwrap();
        assert_eq!(critical, QuietHoursDecision::Immediate);
    }

    #[test]
    fn unsubscribe_token_roundtrip_and_tamper_rejection() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let now = Utc::now();
        let claims = UnsubscribeClaims {
            user_id: UserId::new_v4(),
            channel_id: NotificationChannelId::new_v4(),
            event_type: "cost.alert".to_string(),
            expires_at: (now + ChronoDuration::hours(24)).timestamp(),
        };
        let token = sign_unsubscribe_token(secret, &claims).unwrap();
        let decoded = verify_unsubscribe_token(secret, &token, now).unwrap();
        assert_eq!(decoded, claims);

        let tampered = format!("{token}x");
        assert!(verify_unsubscribe_token(secret, &tampered, now).is_err());
    }
}
