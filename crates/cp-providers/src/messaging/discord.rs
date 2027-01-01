//! Task D20: Discord Webhook notification adapter (`MSG-01`).
//!
//! Validates webhook URLs through the `C08` SSRF egress guard (pinned-IP DNS resolution,
//! private/loopback/metadata blocking, and strict HTTP redirect blocking), formats
//! severity-colored embeds within Discord length limits (`content <= 2000` chars,
//! `embed.description <= 4096` chars, `embed.title <= 256` chars, total embed chars `<= 6000`),
//! suppresses unintended `@everyone`/`@here`/user/role mentions via `allowed_mentions: { parse: [] }`,
//! classifies Discord `429` (`retry_after` / `X-RateLimit-Reset-After`) as retryable
//! `ProviderThrottled`, and prevents webhook URL token leakage in `Debug` output and errors.

use crate::egress::validator::{
    PinnedClientConfig, PolicyEgressValidator, RedirectPolicy, ValidatedRequestOptions,
};
use async_trait::async_trait;
use chrono::Utc;
use cp_core::{
    CoreError, CoreResult, EgressPurpose, EgressValidator, ErrorCode, NotificationChannel,
    NotificationChannelKind, NotificationMessage, NotificationReceipt, NotificationSeverity,
    ValidatedEgressTarget,
};
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

pub const DISCORD_MAX_CONTENT_CHARS: usize = 2000;
pub const DISCORD_MAX_EMBED_TITLE_CHARS: usize = 256;
pub const DISCORD_MAX_EMBED_DESCRIPTION_CHARS: usize = 4096;
pub const DISCORD_MAX_EMBED_FIELD_NAME_CHARS: usize = 256;
pub const DISCORD_MAX_EMBED_FIELD_VALUE_CHARS: usize = 1024;
pub const DISCORD_MAX_EMBED_FOOTER_CHARS: usize = 2048;
pub const DISCORD_MAX_EMBED_TOTAL_CHARS: usize = 6000;
pub const DISCORD_MAX_EMBED_FIELDS: usize = 25;
pub const DISCORD_MAX_USERNAME_CHARS: usize = 80;
pub const DISCORD_MAX_RESPONSE_BYTES: usize = 64 * 1024;

pub const DISCORD_COLOR_INFO: u32 = 0x3B82F6;
pub const DISCORD_COLOR_WARNING: u32 = 0xF59E0B;
pub const DISCORD_COLOR_HIGH: u32 = 0xF97316;
pub const DISCORD_COLOR_CRITICAL: u32 = 0xEF4444;

const REDACTED_TOKEN: &str = "***";
const REDACTED_VALUE: &str = "[REDACTED]";

#[derive(Clone, Debug)]
pub struct DiscordMessagingModuleMarker;

impl DiscordMessagingModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D20"
    }
}

pub fn _check_core_dep(_kind: NotificationChannelKind) {}

/// Configuration for a Discord Webhook [`NotificationChannel`].
#[derive(Clone)]
pub struct DiscordChannelConfig {
    pub webhook_url: Zeroizing<String>,
    pub username: Option<String>,
    pub avatar_url: Option<String>,
    pub thread_id: Option<String>,
    pub wait: bool,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl DiscordChannelConfig {
    #[must_use]
    pub fn new(webhook_url: impl Into<String>) -> Self {
        let client_defaults = PinnedClientConfig::default();
        Self {
            webhook_url: Zeroizing::new(webhook_url.into()),
            username: None,
            avatar_url: None,
            thread_id: None,
            wait: true,
            connect_timeout: client_defaults.connect_timeout,
            request_timeout: client_defaults.request_timeout,
        }
    }

    #[must_use]
    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    #[must_use]
    pub fn with_avatar_url(mut self, avatar_url: impl Into<String>) -> Self {
        self.avatar_url = Some(avatar_url.into());
        self
    }

    #[must_use]
    pub fn with_thread_id(mut self, thread_id: impl Into<String>) -> Self {
        self.thread_id = Some(thread_id.into());
        self
    }

    #[must_use]
    pub const fn with_wait(mut self, wait: bool) -> Self {
        self.wait = wait;
        self
    }

    #[must_use]
    pub const fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    #[must_use]
    pub fn masked_target(&self) -> String {
        mask_discord_webhook_url(self.webhook_url.as_str())
    }
}

impl fmt::Debug for DiscordChannelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscordChannelConfig")
            .field("webhook_url", &self.masked_target())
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
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

/// Discord `allowed_mentions` anti-ping configuration (`{"parse": []}`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordAllowedMentions {
    pub parse: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordEmbedField {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub inline: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordEmbedFooter {
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordEmbed {
    pub title: String,
    pub description: String,
    pub color: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<DiscordEmbedField>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footer: Option<DiscordEmbedFooter>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordWebhookPayload {
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    pub embeds: Vec<DiscordEmbed>,
    pub allowed_mentions: DiscordAllowedMentions,
}

#[derive(Debug, Deserialize)]
struct DiscordMessageResponse {
    id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DiscordErrorBody {
    message: Option<String>,
    code: Option<i64>,
    retry_after: Option<f64>,
}

/// Discord Webhook implementation of [`NotificationChannel`].
#[derive(Clone)]
pub struct DiscordWebhookChannel {
    config: DiscordChannelConfig,
    masked_target: String,
    extracted_token: Option<String>,
    validator: Arc<PolicyEgressValidator>,
}

impl fmt::Debug for DiscordWebhookChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscordWebhookChannel")
            .field("kind", &NotificationChannelKind::Discord)
            .field("target", &self.masked_target)
            .field("config", &self.config)
            .finish()
    }
}

impl DiscordWebhookChannel {
    /// Construct a Discord Webhook channel using the strict zero-allowlist [`PolicyEgressValidator`].
    pub fn new(config: DiscordChannelConfig) -> CoreResult<Self> {
        Self::with_validator(config, Arc::new(PolicyEgressValidator::default()))
    }

    /// Construct a Discord Webhook channel with an explicit [`PolicyEgressValidator`].
    pub fn with_validator(
        config: DiscordChannelConfig,
        validator: Arc<PolicyEgressValidator>,
    ) -> CoreResult<Self> {
        let parsed = parse_webhook_url_basic(config.webhook_url.as_str())?;
        if let Some(ref avatar) = config.avatar_url {
            validate_optional_avatar_url(avatar)?;
        }
        if let Some(ref thread_id) = config.thread_id {
            let trimmed = thread_id.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "discord thread_id must be a non-empty numeric snowflake",
                )
                .with_detail("thread_id", "must contain ASCII digits only"));
            }
        }
        let masked_target = mask_discord_webhook_url(parsed.as_str());
        let extracted_token = extract_discord_webhook_token(&parsed);
        Ok(Self {
            config,
            masked_target,
            extracted_token,
            validator,
        })
    }

    #[must_use]
    pub fn config(&self) -> &DiscordChannelConfig {
        &self.config
    }

    #[must_use]
    pub fn masked_target(&self) -> &str {
        &self.masked_target
    }

    /// Validate the configured webhook URL via `C08` SSRF egress validator.
    pub async fn validate_egress(&self) -> CoreResult<ValidatedEgressTarget> {
        self.validator
            .validate_url(
                self.config.webhook_url.as_str(),
                EgressPurpose::NotificationWebhook,
            )
            .await
            .map_err(|e| self.sanitize_error(e))
    }

    fn build_request_url(&self) -> CoreResult<String> {
        let mut url = parse_webhook_url_basic(self.config.webhook_url.as_str())?;
        {
            let mut pairs = url.query_pairs_mut();
            if self.config.wait {
                pairs.append_pair("wait", "true");
            }
            if let Some(ref tid) = self.config.thread_id {
                pairs.append_pair("thread_id", tid.trim());
            }
        }
        Ok(url.to_string())
    }

    fn sanitize_error(&self, mut err: CoreError) -> CoreError {
        let token = self.extracted_token.as_deref();
        err.message = redact_url_credentials_and_tokens(
            &err.message
                .replace(self.config.webhook_url.as_str(), &self.masked_target),
            token,
        );
        for detail in &mut err.details {
            detail.reason = redact_url_credentials_and_tokens(
                &detail
                    .reason
                    .replace(self.config.webhook_url.as_str(), &self.masked_target),
                token,
            );
        }
        err
    }

    async fn send_payload(
        &self,
        payload: &DiscordWebhookPayload,
        fallback_receipt_id: &str,
    ) -> CoreResult<NotificationReceipt> {
        let request_url = self.build_request_url()?;
        let body_bytes = serde_json::to_vec(payload).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize discord webhook payload: {e}"),
            )
        })?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let options = ValidatedRequestOptions {
            client: PinnedClientConfig {
                connect_timeout: self.config.connect_timeout,
                request_timeout: self.config.request_timeout,
                ..PinnedClientConfig::default()
            },
            redirect_policy: RedirectPolicy::BlockAll,
        };

        let resp = self
            .validator
            .send_validated_request(
                Method::POST,
                &request_url,
                EgressPurpose::NotificationWebhook,
                headers,
                Some(body_bytes),
                &options,
            )
            .await
            .map_err(|e| self.sanitize_error(e))?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let bytes = resp.bytes().await.map_err(|e| {
            let raw_err = if e.is_timeout() {
                CoreError::new(
                    ErrorCode::ProviderTimeout,
                    format!("timed out reading discord webhook response: {e}"),
                )
            } else {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!("failed reading discord webhook response: {e}"),
                )
            };
            self.sanitize_error(raw_err)
        })?;

        let bounded = if bytes.len() > DISCORD_MAX_RESPONSE_BYTES {
            &bytes[..DISCORD_MAX_RESPONSE_BYTES]
        } else {
            &bytes[..]
        };

        if status.as_u16() == 429 {
            return Err(self.classify_rate_limit(&resp_headers, bounded));
        }

        if status.is_server_error() {
            let mut err = CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("discord webhook returned HTTP {}", status.as_u16()),
            );
            err.retryable = true;
            return Err(err);
        }

        if !status.is_success() {
            return Err(self.classify_non_retryable_status(status.as_u16(), bounded));
        }

        let receipt_id = if status.as_u16() == 204 || bounded.is_empty() {
            fallback_receipt_id.to_string()
        } else {
            serde_json::from_slice::<DiscordMessageResponse>(bounded)
                .ok()
                .and_then(|r| r.id)
                .filter(|id| !id.trim().is_empty())
                .unwrap_or_else(|| fallback_receipt_id.to_string())
        };

        Ok(NotificationReceipt {
            accepted: true,
            receipt_id,
            received_at: Utc::now(),
            message: Some(format!(
                "discord webhook accepted (HTTP {})",
                status.as_u16()
            )),
        })
    }

    fn classify_rate_limit(&self, headers: &HeaderMap, body: &[u8]) -> CoreError {
        let body_retry_after = serde_json::from_slice::<DiscordErrorBody>(body)
            .ok()
            .and_then(|b| b.retry_after);
        let reset_after_header = parse_retry_seconds_header(headers, "x-ratelimit-reset-after");
        let retry_after_header = parse_retry_seconds_header(headers, "retry-after");

        let chosen_secs_f64 = body_retry_after
            .or(reset_after_header)
            .or(retry_after_header)
            .filter(|v| v.is_finite() && *v > 0.0);

        let mut err = CoreError::new(
            ErrorCode::ProviderThrottled,
            "discord webhook rate limited (HTTP 429)",
        );
        if let Some(secs_f64) = chosen_secs_f64 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let ceil_secs = (secs_f64.ceil() as u64).max(1);
            err = err.with_detail("retry_after_secs", ceil_secs.to_string());
        }
        err
    }

    fn classify_non_retryable_status(&self, status: u16, body: &[u8]) -> CoreError {
        let parsed = serde_json::from_slice::<DiscordErrorBody>(body).ok();
        let discord_msg = parsed.as_ref().and_then(|b| b.message.as_deref()).map(|m| {
            truncate_chars(
                &redact_url_credentials_and_tokens(
                    &m.replace(self.config.webhook_url.as_str(), &self.masked_target),
                    self.extracted_token.as_deref(),
                ),
                240,
            )
        });

        let (code, base_msg) = match status {
            401 | 403 => (
                ErrorCode::ProviderAccessDenied,
                format!("discord webhook authentication/authorization failed (HTTP {status})"),
            ),
            404 => (
                ErrorCode::NotFound,
                "discord webhook endpoint not found (HTTP 404)".to_string(),
            ),
            _ => (
                ErrorCode::ValidationError,
                format!("discord webhook rejected payload (HTTP {status})"),
            ),
        };

        let mut err = CoreError::new(code, base_msg);
        err.retryable = false;
        if let Some(msg) = discord_msg {
            if !msg.is_empty() {
                err = err.with_detail("discord_message", msg);
            }
        }
        if let Some(discord_code) = parsed.and_then(|b| b.code) {
            err = err.with_detail("discord_code", discord_code.to_string());
        }
        err
    }
}

#[async_trait]
impl NotificationChannel for DiscordWebhookChannel {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Discord
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        let payload = build_discord_payload(&self.config, message);
        let fallback_receipt = format!("discord-accepted-{}", message.delivery_id);
        self.send_payload(&payload, &fallback_receipt).await
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        let test_message = NotificationMessage {
            event_id: "evt_discord_test".to_string(),
            delivery_id: "del_discord_test".to_string(),
            dedup_key: format!("test:discord:{}", Utc::now().timestamp()),
            timestamp: Utc::now(),
            category: "system.test".to_string(),
            severity: NotificationSeverity::Info,
            title: "CloudPilot Discord Webhook 连通性测试".to_string(),
            summary:
                "这是一条来自 CloudPilot 的测试通知，用于验证 Discord Webhook 配置与安全出站策略。"
                    .to_string(),
            beneficiary_user_id: None,
            resource: None,
            details: serde_json::json!({"test": true}),
            action_url: None,
        };
        self.send(&test_message).await
    }
}

/// Map [`NotificationSeverity`] to a distinct Discord embed RGB decimal color.
#[must_use]
pub const fn severity_embed_color(severity: NotificationSeverity) -> u32 {
    match severity {
        NotificationSeverity::Info => DISCORD_COLOR_INFO,
        NotificationSeverity::Warning => DISCORD_COLOR_WARNING,
        NotificationSeverity::High => DISCORD_COLOR_HIGH,
        NotificationSeverity::Critical => DISCORD_COLOR_CRITICAL,
    }
}

/// Format a [`NotificationMessage`] into a length-bounded, anti-ping Discord Webhook payload.
#[must_use]
pub fn build_discord_payload(
    config: &DiscordChannelConfig,
    message: &NotificationMessage,
) -> DiscordWebhookPayload {
    let sev_label = severity_label(message.severity);
    let raw_content = format!("[{sev_label}] {}", message.title.trim());
    let content = truncate_chars(&raw_content, DISCORD_MAX_CONTENT_CHARS);

    let title = truncate_chars(message.title.trim(), DISCORD_MAX_EMBED_TITLE_CHARS);
    let description = truncate_chars(message.summary.trim(), DISCORD_MAX_EMBED_DESCRIPTION_CHARS);

    let footer_text = truncate_chars(
        &format!("CloudPilot • {}", message.dedup_key),
        DISCORD_MAX_EMBED_FOOTER_CHARS,
    );

    let mut fields: Vec<DiscordEmbedField> = Vec::new();
    let mut used_chars =
        title.chars().count() + description.chars().count() + footer_text.chars().count();

    let mut candidate_fields = vec![
        ("Severity", sev_label.to_string(), true),
        ("Category", message.category.clone(), true),
        ("Event ID", message.event_id.clone(), true),
        ("Delivery ID", message.delivery_id.clone(), true),
    ];

    if let Some(ref resource) = message.resource {
        if !resource.is_null() {
            candidate_fields.push(("Resource", format_json_compact(resource), false));
        }
    }
    if !message.details.is_null() {
        let formatted_details = format_json_compact(&message.details);
        if formatted_details != "{}" {
            candidate_fields.push(("Details", formatted_details, false));
        }
    }

    for (raw_name, raw_value, inline) in candidate_fields {
        if fields.len() >= DISCORD_MAX_EMBED_FIELDS {
            break;
        }
        let name = truncate_chars(raw_name, DISCORD_MAX_EMBED_FIELD_NAME_CHARS);
        let value = truncate_chars(&raw_value, DISCORD_MAX_EMBED_FIELD_VALUE_CHARS);
        let field_cost = name.chars().count() + value.chars().count();
        if used_chars + field_cost > DISCORD_MAX_EMBED_TOTAL_CHARS {
            let remaining = DISCORD_MAX_EMBED_TOTAL_CHARS.saturating_sub(used_chars);
            let name_len = name.chars().count();
            if remaining > name_len + 4 {
                let truncated_val = truncate_chars(&value, remaining - name_len);
                fields.push(DiscordEmbedField {
                    name,
                    value: truncated_val,
                    inline,
                });
            }
            break;
        }
        used_chars += field_cost;
        fields.push(DiscordEmbedField {
            name,
            value,
            inline,
        });
    }

    let safe_url = message.action_url.as_deref().and_then(|u| {
        let parsed = Url::parse(u.trim()).ok()?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if (scheme == "https" || scheme == "http")
            && parsed.username().is_empty()
            && parsed.password().is_none()
        {
            Some(parsed.to_string())
        } else {
            None
        }
    });

    let username = config
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, DISCORD_MAX_USERNAME_CHARS));

    let avatar_url = config
        .avatar_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    DiscordWebhookPayload {
        content,
        username,
        avatar_url,
        embeds: vec![DiscordEmbed {
            title,
            description,
            color: severity_embed_color(message.severity),
            url: safe_url,
            timestamp: Some(message.timestamp.to_rfc3339()),
            fields,
            footer: Some(DiscordEmbedFooter { text: footer_text }),
        }],
        allowed_mentions: DiscordAllowedMentions { parse: Vec::new() },
    }
}

/// Truncate `input` to at most `max_chars` Unicode scalar values, preserving valid UTF-8.
#[must_use]
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = input.chars().count();
    if count <= max_chars {
        return input.to_string();
    }
    if max_chars <= 3 {
        return input.chars().take(max_chars).collect();
    }
    let mut out: String = input.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Mask a Discord webhook URL so its webhook token is never exposed.
#[must_use]
pub fn mask_discord_webhook_url(raw_url: &str) -> String {
    let Ok(url) = Url::parse(raw_url.trim()) else {
        return REDACTED_VALUE.to_string();
    };
    let Some(host) = url.host_str() else {
        return REDACTED_VALUE.to_string();
    };
    let scheme = url.scheme().to_ascii_lowercase();
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let segments: Vec<&str> = url
        .path_segments()
        .map(Iterator::collect)
        .unwrap_or_default();

    if let Some(pos) = segments.iter().position(|seg| *seg == "webhooks") {
        if let Some(id) = segments.get(pos + 1).filter(|s| !s.is_empty()) {
            return format!("{scheme}://{authority}/api/webhooks/{id}/{REDACTED_TOKEN}");
        }
    }
    format!("{scheme}://{authority}/{REDACTED_TOKEN}")
}

/// Validate strict Discord Webhook URL path shape (`/api/webhooks/{id}/{token}` or `/api/vN/webhooks/{id}/{token}`).
pub fn validate_discord_webhook_url_shape(raw_url: &str) -> CoreResult<()> {
    let url = parse_webhook_url_basic(raw_url)?;
    let segments: Vec<&str> = url
        .path_segments()
        .map(Iterator::collect)
        .unwrap_or_default();

    let Some(webhooks_pos) = segments.iter().position(|s| *s == "webhooks") else {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "discord webhook URL path must contain /api/webhooks/{id}/{token}",
        )
        .with_detail("webhook_url", "missing /webhooks/{id}/{token} path"));
    };

    let has_api_prefix = webhooks_pos >= 1 && segments[0] == "api";
    let id = segments.get(webhooks_pos + 1).copied().unwrap_or("");
    let token = segments.get(webhooks_pos + 2).copied().unwrap_or("");

    if !has_api_prefix || id.is_empty() || token.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "discord webhook URL must follow /api/webhooks/{id}/{token}",
        )
        .with_detail("webhook_url", "invalid Discord webhook path segments"));
    }

    Ok(())
}

fn parse_webhook_url_basic(raw_url: &str) -> CoreResult<Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "discord webhook_url must not be empty",
        )
        .with_detail("webhook_url", "must not be empty"));
    }
    let parsed = Url::parse(trimmed).map_err(|_| {
        CoreError::new(
            ErrorCode::EgressBlocked,
            "invalid discord webhook URL syntax",
        )
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::new(
            ErrorCode::EgressBlocked,
            "discord webhook URL must not contain embedded credentials",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(CoreError::new(
            ErrorCode::EgressBlocked,
            "discord webhook URL missing host",
        ));
    }
    Ok(parsed)
}

fn validate_optional_avatar_url(raw_avatar_url: &str) -> CoreResult<()> {
    let trimmed = raw_avatar_url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed = Url::parse(trimmed).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "discord avatar_url must be a valid https:// URL",
        )
        .with_detail("avatar_url", "invalid URL")
    })?;
    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "discord avatar_url must use https://",
        )
        .with_detail("avatar_url", "https required"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "discord avatar_url must not contain embedded credentials",
        )
        .with_detail("avatar_url", "embedded credentials forbidden"));
    }
    Ok(())
}

fn extract_discord_webhook_token(url: &Url) -> Option<String> {
    let segments: Vec<&str> = url
        .path_segments()
        .map(Iterator::collect)
        .unwrap_or_default();
    let pos = segments.iter().position(|s| *s == "webhooks")?;
    let token = segments.get(pos + 2).copied().unwrap_or("").trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

/// Redact any Discord webhook URLs, tokens, or URL userinfo embedded in an error string.
#[must_use]
pub fn redact_url_credentials_and_tokens(input: &str, known_token: Option<&str>) -> String {
    let mut s = input.to_string();

    if let Some(tok) = known_token {
        if !tok.is_empty() {
            s = s.replace(tok, REDACTED_TOKEN);
        }
    }

    // Redact any URL userinfo (scheme://user:pass@host)
    let mut userinfo_out = String::with_capacity(s.len());
    let mut rest = s.as_str();
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = &rest[scheme_pos + 3..];
        let auth_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            userinfo_out.push_str(&rest[..scheme_pos + 3]);
            userinfo_out.push_str(REDACTED_VALUE);
            userinfo_out.push('@');
            userinfo_out.push_str(&authority[at_pos + 1..]);
            rest = &after_scheme[auth_end..];
        } else {
            userinfo_out.push_str(&rest[..scheme_pos + 3]);
            rest = after_scheme;
        }
    }
    userinfo_out.push_str(rest);
    s = userinfo_out;

    // Redact `/webhooks/<id>/<token>` in any URL substring
    let mut webhook_out = String::with_capacity(s.len());
    let mut cur = s.as_str();
    while let Some(pos) = cur.find("/webhooks/") {
        webhook_out.push_str(&cur[..pos + "/webhooks/".len()]);
        let after = &cur[pos + "/webhooks/".len()..];
        if let Some(slash) = after.find('/') {
            webhook_out.push_str(&after[..=slash]);
            let after_id = &after[slash + 1..];
            let tok_end = after_id
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | ']' | '}' | ',')
                })
                .unwrap_or(after_id.len());
            if tok_end > 0 {
                webhook_out.push_str(REDACTED_TOKEN);
            }
            cur = &after_id[tok_end..];
        } else {
            cur = after;
        }
    }
    webhook_out.push_str(cur);
    webhook_out
}

fn parse_retry_seconds_header(headers: &HeaderMap, name: &str) -> Option<f64> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
}

const fn severity_label(severity: NotificationSeverity) -> &'static str {
    match severity {
        NotificationSeverity::Info => "INFO",
        NotificationSeverity::Warning => "WARNING",
        NotificationSeverity::High => "HIGH",
        NotificationSeverity::Critical => "CRITICAL",
    }
}

fn format_json_compact(value: &serde_json::Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_message(severity: NotificationSeverity) -> NotificationMessage {
        NotificationMessage {
            event_id: "evt_01".to_string(),
            delivery_id: "del_01".to_string(),
            dedup_key: "dedup_01".to_string(),
            timestamp: Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap(),
            category: "traffic.breaker".to_string(),
            severity,
            title: "Breaker tripped for @everyone @here".to_string(),
            summary: "Traffic threshold exceeded; instance stopped.".to_string(),
            beneficiary_user_id: None,
            resource: Some(serde_json::json!({"instance_id": "inst-1"})),
            details: serde_json::json!({"percent": 98}),
            action_url: Some("https://cp.example.com/instances/inst-1".to_string()),
        }
    }

    #[test]
    fn debug_and_masking_never_leak_webhook_token() {
        let secret = "secret_webhook_token_998877";
        let url = format!("https://discord.com/api/webhooks/123456789/{secret}");
        let cfg = DiscordChannelConfig::new(&url);
        let ch = DiscordWebhookChannel::new(cfg.clone()).expect("valid config");

        let cfg_dbg = format!("{cfg:?}");
        let ch_dbg = format!("{ch:?}");
        assert!(!cfg_dbg.contains(secret));
        assert!(!ch_dbg.contains(secret));
        assert!(ch_dbg.contains("123456789/***"));

        let redacted = redact_url_credentials_and_tokens(
            &format!(
                "error sending request for url (https://discord.com/api/webhooks/123456789/{secret}?wait=true)"
            ),
            Some(secret),
        );
        assert!(!redacted.contains(secret));
        assert!(redacted.contains("/webhooks/123456789/***"));
    }

    #[test]
    fn payload_enforces_limits_colors_and_anti_ping() {
        let cfg = DiscordChannelConfig::new("https://discord.com/api/webhooks/111/tok");
        let mut msg = sample_message(NotificationSeverity::Critical);
        msg.title = "好".repeat(2500);
        msg.summary = "警".repeat(5000);

        let payload = build_discord_payload(&cfg, &msg);
        assert!(payload.content.chars().count() <= DISCORD_MAX_CONTENT_CHARS);
        assert_eq!(payload.embeds.len(), 1);
        let embed = &payload.embeds[0];
        assert_eq!(embed.color, DISCORD_COLOR_CRITICAL);
        assert!(embed.title.chars().count() <= DISCORD_MAX_EMBED_TITLE_CHARS);
        assert!(embed.description.chars().count() <= DISCORD_MAX_EMBED_DESCRIPTION_CHARS);
        assert_eq!(payload.allowed_mentions.parse, Vec::<String>::new());

        let total_embed_chars = embed.title.chars().count()
            + embed.description.chars().count()
            + embed.footer.as_ref().map_or(0, |f| f.text.chars().count())
            + embed
                .fields
                .iter()
                .map(|f| f.name.chars().count() + f.value.chars().count())
                .sum::<usize>();
        assert!(total_embed_chars <= DISCORD_MAX_EMBED_TOTAL_CHARS);

        assert_ne!(
            severity_embed_color(NotificationSeverity::Info),
            severity_embed_color(NotificationSeverity::Warning)
        );
        assert_ne!(
            severity_embed_color(NotificationSeverity::High),
            severity_embed_color(NotificationSeverity::Critical)
        );
    }

    #[test]
    fn webhook_shape_validation_accepts_standard_and_rejects_invalid() {
        assert!(validate_discord_webhook_url_shape(
            "https://discord.com/api/webhooks/12345/abcdef"
        )
        .is_ok());
        assert!(validate_discord_webhook_url_shape(
            "https://discord.com/api/v10/webhooks/12345/abcdef"
        )
        .is_ok());
        assert!(validate_discord_webhook_url_shape("https://example.com/hook").is_err());
    }
}
