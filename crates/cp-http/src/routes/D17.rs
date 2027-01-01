//! Task D17: Telegram Bot notification adapter route module & config helpers.
//!
//! All generic `/api/v1/notifications/channels*` endpoints in `design/http/openapi.yaml`
//! are owned by `D16`; this module preserves the pre-mounted `router()` and provides
//! Telegram channel config parsing/masking helpers backed by `cp_providers::messaging::telegram`.

use crate::common::AppState;
use axum::Router;
use cp_core::{CoreError, CoreResult, ErrorCode};
use cp_providers::egress::PolicyEgressValidator;
use cp_providers::messaging::telegram::{
    TelegramAdapter, TelegramConfig, TelegramOverflowMode, TelegramParseMode,
};
use serde::Deserialize;
use serde_json::Value;

pub fn router() -> Router<AppState> {
    Router::new()
}

/// JSON configuration shape for `NotificationChannelKind::Telegram` channels.
#[derive(Clone, Deserialize)]
pub struct TelegramChannelConfigInput {
    pub bot_token: String,
    pub chat_id: Value,
    #[serde(default)]
    pub message_thread_id: Option<i64>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub parse_mode: Option<TelegramParseMode>,
    #[serde(default)]
    pub overflow_mode: Option<TelegramOverflowMode>,
    #[serde(default)]
    pub max_chunks: Option<usize>,
    #[serde(default)]
    pub disable_web_page_preview: Option<bool>,
    #[serde(default)]
    pub disable_notification: Option<bool>,
}

impl std::fmt::Debug for TelegramChannelConfigInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramChannelConfigInput")
            .field("bot_token", &"[REDACTED]")
            .field("chat_id", &self.chat_id)
            .field("message_thread_id", &self.message_thread_id)
            .field("parse_mode", &self.parse_mode)
            .finish()
    }
}

/// Parse a raw JSON channel config into a validated [`TelegramConfig`].
pub fn parse_telegram_channel_config(raw: &Value) -> CoreResult<TelegramConfig> {
    let input: TelegramChannelConfigInput = serde_json::from_value(raw.clone()).map_err(|e| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid Telegram channel configuration: {e}"),
        )
    })?;

    let chat_id = match input.chat_id {
        Value::String(s) => s,
        Value::Number(n) => n.to_string(),
        _ => {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Telegram chat_id must be a string or integer",
            )
            .with_detail("chat_id", "must be string or integer"));
        }
    };

    let mut cfg = TelegramConfig::new(input.bot_token, chat_id)
        .with_message_thread_id(input.message_thread_id)
        .with_base_url(input.base_url);

    if let Some(mode) = input.parse_mode {
        cfg = cfg.with_parse_mode(mode);
    }
    if let Some(overflow) = input.overflow_mode {
        cfg = cfg.with_overflow_mode(overflow);
    }
    if let Some(max_chunks) = input.max_chunks {
        cfg = cfg.with_max_chunks(max_chunks);
    }
    if let Some(disable_preview) = input.disable_web_page_preview {
        cfg = cfg.with_disable_web_page_preview(disable_preview);
    }
    if let Some(disable_notif) = input.disable_notification {
        cfg = cfg.with_disable_notification(disable_notif);
    }

    cfg.validate()?;
    Ok(cfg)
}

/// Build a [`TelegramAdapter`] from a JSON channel configuration and egress validator.
pub fn build_telegram_adapter_from_config(
    raw: &Value,
    validator: PolicyEgressValidator,
) -> CoreResult<TelegramAdapter> {
    let cfg = parse_telegram_channel_config(raw)?;
    TelegramAdapter::with_egress_validator(cfg, validator)
}
