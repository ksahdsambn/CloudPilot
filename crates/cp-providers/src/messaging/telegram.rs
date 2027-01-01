//! Task D17: Telegram Bot API notification adapter (`MSG-01`).
//!
//! Implements [`cp_core::NotificationChannel`] for Telegram Bot API `sendMessage` and `getMe`
//! with:
//! - Strict SSRF / egress validation via `C08` [`PolicyEgressValidator`]
//! - Safe `MarkdownV2` and `HTML` escaping so special characters never trigger HTTP 400 parse errors
//! - UTF-16 / character-aware 4096-char message chunking and truncation with redaction preserved
//! - HTTP `429` (`retry_after`) and `5xx` retryable error classification
//! - Zero bot-token leakage in `Debug`, `Display`, URLs, receipts, or error messages

use crate::egress::{
    PinnedClientConfig, PolicyEgressValidator, RedirectPolicy, ValidatedRequestOptions,
};
use crate::secrets::RedactedString;
use async_trait::async_trait;
use chrono::Utc;
use cp_core::{
    CoreError, CoreResult, EgressPurpose, EgressValidator, ErrorCode, ErrorDetail,
    NotificationChannel, NotificationChannelKind, NotificationMessage, NotificationReceipt,
    NotificationSeverity, ValidatedEgressTarget,
};
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE, RETRY_AFTER};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;
use tracing::{debug, warn};
use url::Url;

/// Default Telegram Bot API origin.
pub const DEFAULT_TELEGRAM_API_BASE_URL: &str = "https://api.telegram.org";

/// Telegram `sendMessage` maximum text length (in Unicode characters / UTF-16 code units).
pub const TELEGRAM_MAX_MESSAGE_CHARS: usize = 4096;

/// Default maximum sequential chunks sent for a single oversized notification.
pub const TELEGRAM_DEFAULT_MAX_CHUNKS: usize = 5;

/// Maximum response body bytes read from Telegram Bot API responses.
pub const DEFAULT_MAX_TELEGRAM_RESPONSE_BYTES: usize = 64 * 1024;

const TRUNCATION_SUFFIX_MD_V2: &str = "\n\\.\\.\\. \\[truncated\\]";
const TRUNCATION_SUFFIX_PLAIN: &str = "\n... [truncated]";
const REDACTED_VALUE: &str = "[REDACTED]";

/// Backwards-compatible Stage GA module marker.
#[derive(Clone, Debug)]
pub struct TelegramMessagingModuleMarker;

impl TelegramMessagingModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D17"
    }
}

pub fn _check_core_dep(_kind: NotificationChannelKind) {}

/// Telegram `sendMessage` `parse_mode`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelegramParseMode {
    #[default]
    MarkdownV2,
    Html,
    PlainText,
}

impl TelegramParseMode {
    #[must_use]
    pub const fn as_api_str(self) -> Option<&'static str> {
        match self {
            Self::MarkdownV2 => Some("MarkdownV2"),
            Self::Html => Some("HTML"),
            Self::PlainText => None,
        }
    }
}

/// Strategy when a formatted notification exceeds [`TELEGRAM_MAX_MESSAGE_CHARS`] (4096).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelegramOverflowMode {
    /// Split across sequential `sendMessage` calls (up to `max_chunks`), cleanly truncating only
    /// if the chunk limit itself is exceeded.
    #[default]
    Chunk,
    /// Truncate cleanly at a safe escape/entity/redaction boundary to a single `<= 4096` message.
    Truncate,
}

/// Configuration for [`TelegramAdapter`].
#[derive(Clone)]
pub struct TelegramConfig {
    pub bot_token: RedactedString,
    pub chat_id: String,
    pub message_thread_id: Option<i64>,
    pub base_url: Option<String>,
    pub parse_mode: TelegramParseMode,
    pub overflow_mode: TelegramOverflowMode,
    pub max_chunks: usize,
    pub disable_web_page_preview: bool,
    pub disable_notification: bool,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
}

impl fmt::Debug for TelegramConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_base = self
            .base_url
            .as_deref()
            .map(|u| redact_bot_token(u, Some(self.bot_token.expose())));
        f.debug_struct("TelegramConfig")
            .field("bot_token", &REDACTED_VALUE)
            .field("chat_id", &mask_chat_id(&self.chat_id))
            .field("message_thread_id", &self.message_thread_id)
            .field("base_url", &masked_base)
            .field("parse_mode", &self.parse_mode)
            .field("overflow_mode", &self.overflow_mode)
            .field("max_chunks", &self.max_chunks)
            .field("disable_web_page_preview", &self.disable_web_page_preview)
            .field("disable_notification", &self.disable_notification)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl TelegramConfig {
    #[must_use]
    pub fn new(bot_token: impl Into<String>, chat_id: impl Into<String>) -> Self {
        Self {
            bot_token: RedactedString::new(bot_token),
            chat_id: chat_id.into(),
            message_thread_id: None,
            base_url: None,
            parse_mode: TelegramParseMode::MarkdownV2,
            overflow_mode: TelegramOverflowMode::Chunk,
            max_chunks: TELEGRAM_DEFAULT_MAX_CHUNKS,
            disable_web_page_preview: true,
            disable_notification: false,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
            max_response_bytes: DEFAULT_MAX_TELEGRAM_RESPONSE_BYTES,
        }
    }

    #[must_use]
    pub const fn with_message_thread_id(mut self, message_thread_id: Option<i64>) -> Self {
        self.message_thread_id = message_thread_id;
        self
    }

    #[must_use]
    pub fn with_base_url(mut self, base_url: Option<String>) -> Self {
        self.base_url = base_url;
        self
    }

    #[must_use]
    pub const fn with_parse_mode(mut self, parse_mode: TelegramParseMode) -> Self {
        self.parse_mode = parse_mode;
        self
    }

    #[must_use]
    pub const fn with_overflow_mode(mut self, overflow_mode: TelegramOverflowMode) -> Self {
        self.overflow_mode = overflow_mode;
        self
    }

    #[must_use]
    pub const fn with_max_chunks(mut self, max_chunks: usize) -> Self {
        self.max_chunks = max_chunks;
        self
    }

    #[must_use]
    pub const fn with_disable_web_page_preview(mut self, disable: bool) -> Self {
        self.disable_web_page_preview = disable;
        self
    }

    #[must_use]
    pub const fn with_disable_notification(mut self, disable: bool) -> Self {
        self.disable_notification = disable;
        self
    }

    #[must_use]
    pub const fn with_timeouts(mut self, connect: Duration, request: Duration) -> Self {
        self.connect_timeout = connect;
        self.request_timeout = request;
        self
    }

    /// Validate structural configuration invariants (never invokes network).
    pub fn validate(&self) -> CoreResult<()> {
        let token = self.bot_token.expose();
        if token.is_empty() || token != token.trim() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Telegram bot token must be non-empty and must not have surrounding whitespace",
            )
            .with_detail("bot_token", "invalid or empty bot token"));
        }
        if token.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '@')
        }) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Telegram bot token contains forbidden URL/control characters",
            )
            .with_detail("bot_token", "contains forbidden characters"));
        }

        let chat_trimmed = self.chat_id.trim();
        if chat_trimmed.is_empty()
            || chat_trimmed != self.chat_id
            || chat_trimmed
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Telegram chat_id must be non-empty without whitespace or control characters",
            )
            .with_detail("chat_id", "invalid chat_id"));
        }
        let valid_numeric = chat_trimmed.parse::<i64>().is_ok_and(|id| id != 0);
        let valid_username = chat_trimmed.starts_with('@')
            && chat_trimmed.len() >= 2
            && chat_trimmed[1..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid_numeric && !valid_username {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Telegram chat_id must be a non-zero integer or @channel_username",
            )
            .with_detail("chat_id", "must be numeric ID or @username"));
        }

        if let Some(thread_id) = self.message_thread_id {
            if thread_id <= 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "Telegram message_thread_id must be a positive integer",
                )
                .with_detail("message_thread_id", "must be > 0"));
            }
        }

        if self.max_chunks == 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Telegram max_chunks must be at least 1",
            )
            .with_detail("max_chunks", "must be >= 1"));
        }

        if let Some(ref raw_base) = self.base_url {
            let trimmed = raw_base.trim();
            if trimmed.is_empty() {
                return Err(CoreError::new(
                    ErrorCode::EgressBlocked,
                    "Telegram custom base_url must not be empty",
                )
                .with_detail("base_url", "empty custom base URL"));
            }
            let parsed = Url::parse(trimmed).map_err(|_| {
                CoreError::new(
                    ErrorCode::EgressBlocked,
                    "Telegram custom base_url is not a valid URL",
                )
                .with_detail("base_url", "invalid URL syntax")
            })?;
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(CoreError::new(
                    ErrorCode::EgressBlocked,
                    "Telegram base_url must not contain embedded credentials",
                )
                .with_detail("base_url", "embedded credentials forbidden"));
            }
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "Telegram base_url must not contain query parameters or fragments",
                )
                .with_detail("base_url", "query/fragment not allowed"));
            }
        }

        Ok(())
    }

    /// Returns the effective base URL without trailing slash and without any bot token.
    #[must_use]
    pub fn effective_base_url(&self) -> String {
        self.base_url
            .as_deref()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_TELEGRAM_API_BASE_URL.to_string())
    }

    /// Safe masked target description for UI/audit (`NotificationChannel.masked_target`).
    #[must_use]
    pub fn masked_target(&self) -> String {
        let masked_chat = mask_chat_id(&self.chat_id);
        match self.message_thread_id {
            Some(tid) => format!("tg:{masked_chat}#topic:{tid}"),
            None => format!("tg:{masked_chat}"),
        }
    }

    fn chat_id_json_value(&self) -> Value {
        if let Ok(num) = self.chat_id.parse::<i64>() {
            json!(num)
        } else {
            json!(self.chat_id)
        }
    }
}

/// Telegram Bot API `NotificationChannel` adapter (`MSG-01`).
#[derive(Clone)]
pub struct TelegramAdapter {
    config: TelegramConfig,
    egress_validator: PolicyEgressValidator,
}

impl fmt::Debug for TelegramAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramAdapter")
            .field("config", &self.config)
            .field("masked_endpoint", &self.masked_endpoint())
            .finish()
    }
}

impl TelegramAdapter {
    /// Construct a [`TelegramAdapter`] with the default strict zero-allowlist [`PolicyEgressValidator`].
    pub fn new(config: TelegramConfig) -> CoreResult<Self> {
        Self::with_egress_validator(config, PolicyEgressValidator::default())
    }

    /// Construct a [`TelegramAdapter`] with an explicit `C08` [`PolicyEgressValidator`].
    pub fn with_egress_validator(
        config: TelegramConfig,
        egress_validator: PolicyEgressValidator,
    ) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            egress_validator,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &TelegramConfig {
        &self.config
    }

    /// Safe endpoint representation for logs/diagnostics (never reveals the bot token).
    #[must_use]
    pub fn masked_endpoint(&self) -> String {
        format!("{}/bot{REDACTED_VALUE}", self.config.effective_base_url())
    }

    #[must_use]
    pub const fn egress_purpose(&self) -> EgressPurpose {
        if self.config.base_url.is_some() {
            EgressPurpose::NotificationWebhook
        } else {
            EgressPurpose::PublicProviderApi
        }
    }

    /// Validate the configured Telegram API base URL (without bot token) via the `C08` SSRF guard.
    pub async fn validate_base_url(&self) -> CoreResult<ValidatedEgressTarget> {
        let base = self.config.effective_base_url();
        self.egress_validator
            .validate_url(&base, self.egress_purpose())
            .await
            .map_err(|e| self.scrub_error(e))
    }

    fn request_options(&self) -> ValidatedRequestOptions {
        ValidatedRequestOptions {
            client: PinnedClientConfig {
                connect_timeout: self.config.connect_timeout,
                request_timeout: self.config.request_timeout,
                ..PinnedClientConfig::default()
            },
            redirect_policy: RedirectPolicy::BlockAll,
        }
    }

    fn scrub_text(&self, raw: &str) -> String {
        redact_bot_token(raw, Some(self.config.bot_token.expose()))
    }

    fn scrub_error(&self, mut err: CoreError) -> CoreError {
        err.message = self.scrub_text(&err.message);
        for detail in &mut err.details {
            detail.reason = self.scrub_text(&detail.reason);
        }
        err
    }

    async fn send_chunk(
        &self,
        normalized_base: &str,
        text: &str,
    ) -> CoreResult<TelegramSendResult> {
        let url = format!(
            "{normalized_base}/bot{}/sendMessage",
            self.config.bot_token.expose()
        );
        let payload = TelegramSendMessageRequest {
            chat_id: self.config.chat_id_json_value(),
            text,
            parse_mode: self.config.parse_mode.as_api_str(),
            message_thread_id: self.config.message_thread_id,
            disable_web_page_preview: self.config.disable_web_page_preview,
            disable_notification: self.config.disable_notification,
        };
        let body_bytes = serde_json::to_vec(&payload).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize Telegram sendMessage payload: {e}"),
            )
        })?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let resp = self
            .egress_validator
            .send_validated_request(
                Method::POST,
                &url,
                self.egress_purpose(),
                headers,
                Some(body_bytes),
                &self.request_options(),
            )
            .await
            .map_err(|e| self.scrub_error(e))?;

        let status = resp.status();
        let retry_after_header = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let bytes = resp.bytes().await.map_err(|e| {
            let mut err = if e.is_timeout() {
                CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "timed out reading Telegram sendMessage response body",
                )
            } else {
                CoreError::new(
                    ErrorCode::InternalError,
                    "failed reading Telegram sendMessage response body",
                )
            };
            err.message = self.scrub_text(&format!("{}: {e}", err.message));
            err
        })?;

        let bounded = if bytes.len() > self.config.max_response_bytes {
            &bytes[..self.config.max_response_bytes]
        } else {
            &bytes[..]
        };

        let parsed_json: Option<Value> = serde_json::from_slice(bounded).ok();
        let api_ok = parsed_json
            .as_ref()
            .and_then(|v| v.get("ok"))
            .and_then(Value::as_bool);

        if !status.is_success() || api_ok == Some(false) {
            return Err(self.classify_telegram_error(
                status.as_u16(),
                retry_after_header,
                parsed_json.as_ref(),
                bounded,
            ));
        }

        let message_id = parsed_json
            .as_ref()
            .and_then(|v| v.get("result"))
            .and_then(|r| r.get("message_id"))
            .and_then(Value::as_i64)
            .unwrap_or(0);

        Ok(TelegramSendResult { message_id })
    }

    fn classify_telegram_error(
        &self,
        http_status: u16,
        retry_after_header: Option<u64>,
        json_body: Option<&Value>,
        raw_body: &[u8],
    ) -> CoreError {
        let api_error_code = json_body
            .and_then(|v| v.get("error_code"))
            .and_then(Value::as_u64)
            .and_then(|c| u16::try_from(c).ok());
        let effective_code = api_error_code.unwrap_or(http_status);

        let retry_after_json = json_body
            .and_then(|v| {
                v.get("parameters")
                    .and_then(|p| p.get("retry_after"))
                    .or_else(|| v.get("retry_after"))
            })
            .and_then(Value::as_u64);
        let retry_after = retry_after_json.or(retry_after_header);

        let raw_description = json_body
            .and_then(|v| {
                v.get("description")
                    .or_else(|| v.get("message"))
                    .and_then(Value::as_str)
            })
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                if raw_body.is_empty() {
                    format!("HTTP {http_status}")
                } else {
                    String::from_utf8_lossy(raw_body).into_owned()
                }
            });
        let safe_description = self.scrub_text(&raw_description);

        if effective_code == 429 || http_status == 429 {
            let mut err = CoreError::new(
                ErrorCode::ProviderThrottled,
                match retry_after {
                    Some(secs) => {
                        format!("Telegram API rate limited (429), retry after {secs}s")
                    }
                    None => "Telegram API rate limited (429)".to_string(),
                },
            );
            err.retryable = true;
            if let Some(secs) = retry_after {
                err.details.push(ErrorDetail {
                    field: "retry_after".to_string(),
                    reason: secs.to_string(),
                    code: Some("RETRY_AFTER".to_string()),
                });
            }
            return err;
        }

        if effective_code == 401 || http_status == 401 {
            return CoreError::new(
                ErrorCode::Unauthorized,
                "Telegram bot authentication failed (401 Unauthorized): invalid bot token",
            );
        }

        if effective_code == 403 || http_status == 403 {
            return CoreError::new(
                ErrorCode::ProviderAccessDenied,
                format!("Telegram bot forbidden from sending to target chat: {safe_description}"),
            );
        }

        if effective_code >= 500 || http_status >= 500 {
            let mut err = CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("Telegram API upstream error (HTTP {http_status}): {safe_description}"),
            );
            err.retryable = true;
            return err;
        }

        CoreError::new(
            ErrorCode::ValidationError,
            format!("Telegram API rejected request (HTTP {http_status}): {safe_description}"),
        )
    }
}

#[async_trait]
impl NotificationChannel for TelegramAdapter {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Telegram
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        let target = self.validate_base_url().await?;
        let normalized_base = target.normalized_url.trim_end_matches('/');

        let chunks = format_telegram_chunks(
            message,
            self.config.parse_mode,
            self.config.overflow_mode,
            self.config.max_chunks,
            Some(self.config.bot_token.expose()),
        );

        let mut message_ids = Vec::with_capacity(chunks.len());
        for (idx, chunk) in chunks.iter().enumerate() {
            debug!(
                endpoint = %self.masked_endpoint(),
                chunk_index = idx + 1,
                chunk_count = chunks.len(),
                char_len = chunk.chars().count(),
                "sending Telegram notification chunk"
            );
            match self.send_chunk(normalized_base, chunk).await {
                Ok(res) => message_ids.push(res.message_id),
                Err(err) => {
                    warn!(
                        endpoint = %self.masked_endpoint(),
                        chunk_index = idx + 1,
                        error_code = ?err.code,
                        retryable = err.retryable,
                        "Telegram notification chunk delivery failed"
                    );
                    return Err(self.scrub_error(err));
                }
            }
        }

        let receipt_id = if message_ids.len() == 1 {
            format!("tg_{}", message_ids[0])
        } else {
            let joined = message_ids
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            format!("tg_{joined}")
        };

        Ok(NotificationReceipt {
            accepted: true,
            receipt_id,
            received_at: Utc::now(),
            message: Some(format!("delivered {} message chunk(s)", chunks.len())),
        })
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        let target = self.validate_base_url().await?;
        let normalized_base = target.normalized_url.trim_end_matches('/');
        let url = format!(
            "{normalized_base}/bot{}/getMe",
            self.config.bot_token.expose()
        );

        let resp = self
            .egress_validator
            .send_validated_request(
                Method::GET,
                &url,
                self.egress_purpose(),
                HeaderMap::new(),
                None,
                &self.request_options(),
            )
            .await
            .map_err(|e| self.scrub_error(e))?;

        let status = resp.status();
        let retry_after_header = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let bytes = resp.bytes().await.map_err(|e| {
            let mut err = if e.is_timeout() {
                CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "timed out reading Telegram getMe response body",
                )
            } else {
                CoreError::new(
                    ErrorCode::InternalError,
                    "failed reading Telegram getMe response body",
                )
            };
            err.message = self.scrub_text(&format!("{}: {e}", err.message));
            err
        })?;

        let bounded = if bytes.len() > self.config.max_response_bytes {
            &bytes[..self.config.max_response_bytes]
        } else {
            &bytes[..]
        };

        let parsed_json: Option<Value> = serde_json::from_slice(bounded).ok();
        let api_ok = parsed_json
            .as_ref()
            .and_then(|v| v.get("ok"))
            .and_then(Value::as_bool);

        if !status.is_success() || api_ok == Some(false) {
            return Err(self.classify_telegram_error(
                status.as_u16(),
                retry_after_header,
                parsed_json.as_ref(),
                bounded,
            ));
        }

        let bot_id = parsed_json
            .as_ref()
            .and_then(|v| v.get("result"))
            .and_then(|r| r.get("id"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let username = parsed_json
            .as_ref()
            .and_then(|v| v.get("result"))
            .and_then(|r| r.get("username"))
            .and_then(Value::as_str)
            .map(|u| format!("@{u}"));

        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: format!("tg_bot_{bot_id}"),
            received_at: Utc::now(),
            message: username,
        })
    }
}

#[derive(Serialize)]
struct TelegramSendMessageRequest<'a> {
    chat_id: Value,
    text: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    parse_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message_thread_id: Option<i64>,
    disable_web_page_preview: bool,
    disable_notification: bool,
}

#[derive(Debug)]
struct TelegramSendResult {
    message_id: i64,
}

/// Extract `retry_after` seconds from a `429` [`CoreError`] returned by [`TelegramAdapter`].
#[must_use]
pub fn telegram_retry_after_secs(err: &CoreError) -> Option<u64> {
    err.details
        .iter()
        .find(|d| d.field == "retry_after")
        .and_then(|d| d.reason.parse::<u64>().ok())
}

// ============================================================================
// Escaping Helpers (MarkdownV2 & HTML)
// ============================================================================

/// Escape all Telegram `MarkdownV2` special characters (`\`, `_`, `*`, `[`, `]`, `(`, `)`,
/// `~`, `` ` ``, `>`, `#`, `+`, `-`, `=`, `|`, `{`, `}`, `.`, `!`).
#[must_use]
pub fn escape_markdown_v2(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + input.len() / 8);
    for ch in input.chars() {
        if matches!(
            ch,
            '\\' | '_'
                | '*'
                | '['
                | ']'
                | '('
                | ')'
                | '~'
                | '`'
                | '>'
                | '#'
                | '+'
                | '-'
                | '='
                | '|'
                | '{'
                | '}'
                | '.'
                | '!'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Escape characters inside a Telegram `MarkdownV2` inline link URL (`(...)`), where only `\`
/// and `)` must be escaped.
#[must_use]
pub fn escape_markdown_v2_link_url(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        if ch == '\\' || ch == ')' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Escape Telegram `HTML` special text characters (`&`, `<`, `>`).
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + input.len() / 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape Telegram `HTML` attribute values (`&`, `<`, `>`, `"`, `'`).
#[must_use]
pub fn escape_html_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + input.len() / 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

// ============================================================================
// Formatting, Redaction & 4096-Char Safe Chunking
// ============================================================================

/// Format and safely chunk/truncate a [`NotificationMessage`] for Telegram `sendMessage`
/// with the standard [`TELEGRAM_MAX_MESSAGE_CHARS`] (4096) limit.
#[must_use]
pub fn format_telegram_chunks(
    message: &NotificationMessage,
    parse_mode: TelegramParseMode,
    overflow_mode: TelegramOverflowMode,
    max_chunks: usize,
    bot_token_hint: Option<&str>,
) -> Vec<String> {
    format_telegram_chunks_with_limit(
        message,
        parse_mode,
        overflow_mode,
        max_chunks,
        bot_token_hint,
        TELEGRAM_MAX_MESSAGE_CHARS,
    )
}

/// Format and safely chunk/truncate a [`NotificationMessage`] using a caller-specified
/// character/UTF-16 limit (clamped to `>= 64` so truncation suffixes always fit cleanly).
#[must_use]
pub fn format_telegram_chunks_with_limit(
    message: &NotificationMessage,
    parse_mode: TelegramParseMode,
    overflow_mode: TelegramOverflowMode,
    max_chunks: usize,
    bot_token_hint: Option<&str>,
    max_chars: usize,
) -> Vec<String> {
    let limit = max_chars.max(64);
    let max_chunks = max_chunks.max(1);

    let sev_label = severity_label(message.severity);
    let safe_title = redact_notification_text(&message.title, bot_token_hint);
    let safe_category = redact_notification_text(&message.category, bot_token_hint);
    let safe_summary = redact_notification_text(&message.summary, bot_token_hint);
    let safe_action_url = message
        .action_url
        .as_deref()
        .map(|u| redact_notification_text(u, bot_token_hint));
    let safe_resource = message
        .resource
        .as_ref()
        .map(|r| redact_notification_value(r, bot_token_hint));
    let safe_details = if message.details.is_null()
        || message
            .details
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
    {
        None
    } else {
        Some(redact_notification_value(&message.details, bot_token_hint))
    };

    let mut sections: Vec<String> = Vec::new();

    // Header: keep severity badge and title balanced even if title is huge.
    let title_budget = limit.saturating_sub(32);
    let escaped_title = escape_for_mode(&safe_title, parse_mode);
    if telegram_len(&escaped_title) <= title_budget {
        let header = match parse_mode {
            TelegramParseMode::MarkdownV2 => {
                format!("*\\[{sev_label}\\]* *{escaped_title}*")
            }
            TelegramParseMode::Html => {
                format!("<b>[{sev_label}]</b> <b>{escaped_title}</b>")
            }
            TelegramParseMode::PlainText => format!("[{sev_label}] {escaped_title}"),
        };
        sections.push(header);
    } else {
        let badge = match parse_mode {
            TelegramParseMode::MarkdownV2 => format!("*\\[{sev_label}\\]*"),
            TelegramParseMode::Html => format!("<b>[{sev_label}]</b>"),
            TelegramParseMode::PlainText => format!("[{sev_label}]"),
        };
        sections.push(badge);
        sections.push(escaped_title);
    }

    let ts = message.timestamp.to_rfc3339();
    let meta = match parse_mode {
        TelegramParseMode::MarkdownV2 => format!(
            "Category: {} \\| Time: {}",
            escape_markdown_v2(&safe_category),
            escape_markdown_v2(&ts)
        ),
        TelegramParseMode::Html => format!(
            "Category: {} | Time: {}",
            escape_html(&safe_category),
            escape_html(&ts)
        ),
        TelegramParseMode::PlainText => format!("Category: {safe_category} | Time: {ts}"),
    };
    sections.push(meta);

    if !safe_summary.trim().is_empty() {
        sections.push(escape_for_mode(&safe_summary, parse_mode));
    }

    if let Some(res) = safe_resource {
        let res_str = serde_json::to_string(&res).unwrap_or_default();
        sections.push(format!(
            "Resource: {}",
            escape_for_mode(&res_str, parse_mode)
        ));
    }

    if let Some(det) = safe_details {
        let det_str = serde_json::to_string(&det).unwrap_or_default();
        sections.push(format!(
            "Details: {}",
            escape_for_mode(&det_str, parse_mode)
        ));
    }

    if let Some(url) = safe_action_url {
        let trimmed_url = url.trim();
        if !trimmed_url.is_empty() {
            let formatted_action = if (trimmed_url.starts_with("https://")
                || trimmed_url.starts_with("http://"))
                && telegram_len(trimmed_url) <= limit / 4
            {
                match parse_mode {
                    TelegramParseMode::MarkdownV2 => {
                        format!(
                            "Action: [Open]({})",
                            escape_markdown_v2_link_url(trimmed_url)
                        )
                    }
                    TelegramParseMode::Html => {
                        format!(
                            "Action: <a href=\"{}\">Open</a>",
                            escape_html_attr(trimmed_url)
                        )
                    }
                    TelegramParseMode::PlainText => format!("Action: {trimmed_url}"),
                }
            } else {
                format!("Action: {}", escape_for_mode(trimmed_url, parse_mode))
            };
            sections.push(formatted_action);
        }
    }

    let mut chunks = assemble_chunks(&sections, limit, parse_mode);
    if chunks.is_empty() {
        chunks.push(match parse_mode {
            TelegramParseMode::MarkdownV2 => format!("*\\[{sev_label}\\]*"),
            TelegramParseMode::Html => format!("<b>[{sev_label}]</b>"),
            TelegramParseMode::PlainText => format!("[{sev_label}]"),
        });
    }

    match overflow_mode {
        TelegramOverflowMode::Truncate => {
            if chunks.len() > 1 {
                let first = truncate_chunk_safely(&chunks[0], limit, parse_mode);
                return vec![first];
            }
            chunks
        }
        TelegramOverflowMode::Chunk => {
            if chunks.len() > max_chunks {
                chunks.truncate(max_chunks);
                if let Some(last) = chunks.last_mut() {
                    *last = truncate_chunk_safely(last, limit, parse_mode);
                }
            }
            chunks
        }
    }
}

fn assemble_chunks(
    sections: &[String],
    limit: usize,
    parse_mode: TelegramParseMode,
) -> Vec<String> {
    let mut chunks: Vec<String> = Vec::new();
    let mut current = String::new();

    for section in sections {
        let sep_units = if current.is_empty() { 0 } else { 1 };
        let sec_units = telegram_len(section);
        let cur_units = telegram_len(&current);

        if cur_units + sep_units + sec_units <= limit {
            if !current.is_empty() {
                current.push('\n');
            }
            current.push_str(section);
            continue;
        }

        if !current.is_empty() {
            chunks.push(std::mem::take(&mut current));
        }

        if sec_units <= limit {
            current.push_str(section);
        } else {
            let mut rest = section.as_str();
            while !rest.is_empty() {
                if telegram_len(rest) <= limit {
                    current.push_str(rest);
                    break;
                }
                let cut = safe_cut_point(rest, limit, parse_mode);
                let (head, tail) = rest.split_at(cut);
                chunks.push(head.to_string());
                rest = tail.trim_start_matches('\n');
            }
        }
    }

    if !current.is_empty() {
        chunks.push(current);
    }

    chunks
}

fn truncate_chunk_safely(chunk: &str, limit: usize, parse_mode: TelegramParseMode) -> String {
    let suffix = match parse_mode {
        TelegramParseMode::MarkdownV2 => TRUNCATION_SUFFIX_MD_V2,
        TelegramParseMode::Html | TelegramParseMode::PlainText => TRUNCATION_SUFFIX_PLAIN,
    };
    let suffix_units = telegram_len(suffix);
    let budget = limit.saturating_sub(suffix_units);
    if budget == 0 {
        return suffix.trim_start_matches('\n').to_string();
    }

    let mut cut = safe_cut_point(chunk, budget, parse_mode);

    // Ensure balanced inline markup when truncating inside a bold header or link span.
    match parse_mode {
        TelegramParseMode::MarkdownV2 => {
            if let Some(open_link) = chunk[..cut].rfind("[Open](") {
                let after = &chunk[open_link + 7..cut];
                if !after.contains(')') {
                    cut = open_link;
                }
            }
            if has_odd_unescaped_asterisks(&chunk[..cut]) {
                if let Some(last_star) = find_last_unescaped_asterisk(&chunk[..cut]) {
                    cut = last_star;
                }
            }
        }
        TelegramParseMode::Html => {
            let open_a = chunk[..cut].matches("<a ").count();
            let close_a = chunk[..cut].matches("</a>").count();
            if open_a > close_a {
                if let Some(pos) = chunk[..cut].rfind("<a ") {
                    cut = pos;
                }
            }
            let open_b = chunk[..cut].matches("<b>").count();
            let close_b = chunk[..cut].matches("</b>").count();
            if open_b > close_b {
                if let Some(pos) = chunk[..cut].rfind("<b>") {
                    cut = pos;
                }
            }
        }
        TelegramParseMode::PlainText => {}
    }

    let prefix = chunk[..cut].trim_end();
    format!("{prefix}{suffix}")
}

fn has_odd_unescaped_asterisks(s: &str) -> bool {
    let mut count = 0usize;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '*' {
            count += 1;
        }
    }
    count % 2 == 1
}

fn find_last_unescaped_asterisk(s: &str) -> Option<usize> {
    let mut last = None;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '*' {
            last = Some(idx);
        }
    }
    last
}

/// Telegram counts message length by UTF-16 code units; taking `max(chars, utf16)` ensures
/// compliance under both character and UTF-16 limits.
#[must_use]
fn telegram_len(s: &str) -> usize {
    s.chars().count().max(s.encode_utf16().count())
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn safe_cut_point(s: &str, max_units: usize, parse_mode: TelegramParseMode) -> usize {
    if max_units == 0 || s.is_empty() {
        return 0;
    }

    let mut char_count = 0usize;
    let mut utf16_count = 0usize;
    let mut max_byte_end = s.len();

    for (idx, ch) in s.char_indices() {
        let next_chars = char_count + 1;
        let next_utf16 = utf16_count + ch.len_utf16();
        if next_chars > max_units || next_utf16 > max_units {
            max_byte_end = idx;
            break;
        }
        char_count = next_chars;
        utf16_count = next_utf16;
    }

    if max_byte_end == s.len() {
        return s.len();
    }

    let adjusted = adjust_cut_for_tokens(s, max_byte_end, parse_mode);

    // Prefer splitting on a newline or space in the second half of the budget.
    let min_nice = floor_char_boundary(s, adjusted / 2);
    if let Some(rel_nl) = s[min_nice..adjusted].rfind('\n') {
        let candidate = adjust_cut_for_tokens(s, min_nice + rel_nl, parse_mode);
        if candidate > 0 {
            return candidate;
        }
    }
    if let Some(rel_sp) = s[min_nice..adjusted].rfind(' ') {
        let candidate = adjust_cut_for_tokens(s, min_nice + rel_sp, parse_mode);
        if candidate > 0 {
            return candidate;
        }
    }

    if adjusted > 0 {
        adjusted
    } else {
        // Fallback guarantee of forward progress if max_units is artificially tiny.
        let mut fallback = max_byte_end;
        if matches!(parse_mode, TelegramParseMode::MarkdownV2)
            && trailing_backslashes(&s[..fallback]) % 2 == 1
            && fallback > 1
        {
            fallback -= 1;
        }
        if fallback == 0 {
            s.chars().next().map_or(0, char::len_utf8)
        } else {
            fallback
        }
    }
}

fn adjust_cut_for_tokens(s: &str, mut cut: usize, parse_mode: TelegramParseMode) -> usize {
    cut = floor_char_boundary(s, cut);
    // 1. Never split inside an active `[REDACTED]` or `\[REDACTED\]` marker.
    let markers: &[&str] = match parse_mode {
        TelegramParseMode::MarkdownV2 => &["\\[REDACTED\\]", "[REDACTED]"],
        TelegramParseMode::Html | TelegramParseMode::PlainText => &["[REDACTED]"],
    };
    for marker in markers {
        let search_start =
            floor_char_boundary(s, cut.saturating_sub(marker.len().saturating_sub(1)));
        if let Some(rel) = s[search_start..].find(marker) {
            let abs_start = search_start + rel;
            let abs_end = abs_start + marker.len();
            if abs_start < cut && cut < abs_end {
                cut = abs_start;
            }
        }
    }

    // 2. Mode-specific escape / entity / tag boundary preservation.
    match parse_mode {
        TelegramParseMode::MarkdownV2 => {
            if trailing_backslashes(&s[..cut]) % 2 == 1 && cut > 0 {
                cut -= 1;
            }
        }
        TelegramParseMode::Html => {
            // Never split inside `&...;` HTML character entity (up to 10 bytes).
            let ent_start = floor_char_boundary(s, cut.saturating_sub(10));
            if let Some(rel_amp) = s[ent_start..cut].rfind('&') {
                let amp_pos = ent_start + rel_amp;
                if !s[amp_pos..cut].contains(';') {
                    cut = amp_pos;
                }
            }
            // Never split inside `<...>` HTML tag.
            if let Some(last_lt) = s[..cut].rfind('<') {
                let has_gt_after = s[last_lt..cut].contains('>');
                if !has_gt_after {
                    cut = last_lt;
                }
            }
        }
        TelegramParseMode::PlainText => {}
    }

    cut
}

fn trailing_backslashes(prefix: &str) -> usize {
    prefix.chars().rev().take_while(|&c| c == '\\').count()
}

fn escape_for_mode(input: &str, parse_mode: TelegramParseMode) -> String {
    match parse_mode {
        TelegramParseMode::MarkdownV2 => escape_markdown_v2(input),
        TelegramParseMode::Html => escape_html(input),
        TelegramParseMode::PlainText => input.to_string(),
    }
}

const fn severity_label(severity: NotificationSeverity) -> &'static str {
    match severity {
        NotificationSeverity::Info => "INFO",
        NotificationSeverity::Warning => "WARNING",
        NotificationSeverity::High => "HIGH",
        NotificationSeverity::Critical => "CRITICAL",
    }
}

// ============================================================================
// Bot Token & Secret Redaction Helpers
// ============================================================================

/// Scrub bot tokens, `/bot<token>` URL segments, and `://user:pass@` URL credentials.
#[must_use]
pub fn redact_bot_token(input: &str, bot_token: Option<&str>) -> String {
    let mut s = redact_url_userinfo(input);
    if let Some(token) = bot_token {
        if !token.is_empty() {
            s = s.replace(token, REDACTED_VALUE);
            let encoded_colon = token.replace(':', "%3A");
            if encoded_colon != token {
                s = s.replace(&encoded_colon, REDACTED_VALUE);
            }
            let encoded_colon_lower = token.replace(':', "%3a");
            if encoded_colon_lower != token {
                s = s.replace(&encoded_colon_lower, REDACTED_VALUE);
            }
        }
    }
    redact_bot_path_segments(&s)
}

fn redact_bot_path_segments(input: &str) -> String {
    const BOT_PREFIX: &str = "/bot";
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(BOT_PREFIX) {
        let after_prefix = &rest[pos + BOT_PREFIX.len()..];
        let seg_end = after_prefix
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | ']' | '}' | ',')
            })
            .unwrap_or(after_prefix.len());
        let segment = &after_prefix[..seg_end];
        if !segment.is_empty()
            && (segment.contains(':')
                || segment == REDACTED_VALUE
                || after_prefix[seg_end..].starts_with("/sendMessage")
                || after_prefix[seg_end..].starts_with("/getMe"))
        {
            out.push_str(&rest[..pos + BOT_PREFIX.len()]);
            out.push_str(REDACTED_VALUE);
            rest = &after_prefix[seg_end..];
        } else {
            out.push_str(&rest[..pos + BOT_PREFIX.len()]);
            rest = after_prefix;
        }
    }
    out.push_str(rest);
    out
}

fn redact_url_userinfo(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = &rest[scheme_pos + 3..];
        let auth_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            result.push_str(&rest[..scheme_pos + 3]);
            result.push_str(REDACTED_VALUE);
            result.push('@');
            result.push_str(&authority[at_pos + 1..]);
            rest = &after_scheme[auth_end..];
        } else {
            result.push_str(&rest[..scheme_pos + 3]);
            rest = after_scheme;
        }
    }
    result.push_str(rest);
    result
}

/// Redact sensitive tokens, URLs, and credentials from notification text.
#[must_use]
pub fn redact_notification_text(input: &str, bot_token: Option<&str>) -> String {
    let mut s = redact_bot_token(input, bot_token);
    for prefix in [
        "https://hooks.slack.com/services/",
        "https://discord.com/api/webhooks/",
        "https://discordapp.com/api/webhooks/",
        "https://api.telegram.org/bot",
        "https://api.day.app/",
    ] {
        s = redact_prefixed_url(&s, prefix);
    }
    for prefix in [
        "Bearer ", "bearer ", "Basic ", "basic ", "cp_tok_", "cp_pat_", "cp_sess_", "cp_conf_",
        "cp_inv_", "cp_rst_", "AKIA", "ASIA",
    ] {
        s = redact_prefixed_token(&s, prefix);
    }
    s
}

fn redact_prefixed_url(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos + prefix.len()]);
        let after = &rest[pos + prefix.len()..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}'))
            .unwrap_or(after.len());
        out.push_str(REDACTED_VALUE);
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn redact_prefixed_token(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        let boundary_ok = pos == 0
            || !rest[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !boundary_ok {
            out.push_str(&rest[..pos + prefix.len()]);
            rest = &rest[pos + prefix.len()..];
            continue;
        }
        out.push_str(&rest[..pos + prefix.len()]);
        let after = &rest[pos + prefix.len()..];
        let end = after
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '>' | '&')
            })
            .unwrap_or(after.len());
        if end > 0 {
            out.push_str(REDACTED_VALUE);
            rest = &after[end..];
        } else {
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Recursively redact sensitive keys and token strings inside JSON payloads.
#[must_use]
pub fn redact_notification_value(value: &Value, bot_token: Option<&str>) -> Value {
    match value {
        Value::String(s) => Value::String(redact_notification_text(s, bot_token)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| redact_notification_value(v, bot_token))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_json_key(k) {
                    out.insert(k.clone(), Value::String(REDACTED_VALUE.to_string()));
                } else {
                    out.insert(k.clone(), redact_notification_value(v, bot_token));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn is_sensitive_json_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('-', "_");
    matches!(
        normalized.as_str(),
        "password"
            | "new_password"
            | "current_password"
            | "old_password"
            | "rdp_password"
            | "smtp_password"
            | "passphrase"
            | "secret"
            | "client_secret"
            | "secret_key"
            | "secret_access_key"
            | "aws_secret_access_key"
            | "access_key_secret"
            | "session_token"
            | "aws_session_token"
            | "api_token"
            | "access_token"
            | "refresh_token"
            | "csrf_token"
            | "confirmation_token"
            | "setup_token"
            | "bootstrap_token"
            | "invite_token"
            | "reset_token"
            | "token"
            | "bot_token"
            | "device_key"
            | "api_key"
            | "x_api_key"
            | "authorization"
            | "proxy_authorization"
            | "private_key"
            | "webhook_secret"
    )
}

fn mask_chat_id(chat_id: &str) -> String {
    let trimmed = chat_id.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 4 {
        return "***".to_string();
    }
    let prefix: String = chars.iter().take(3).collect();
    let suffix: String = chars.iter().skip(chars.len() - 2).collect();
    format!("{prefix}***{suffix}")
}
