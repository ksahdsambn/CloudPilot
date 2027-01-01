//! Task D18: Bark notification adapter HTTP helpers (`MSG-01`, `openapi.yaml`).
//!
//! All `/api/v1/notifications/channels*` endpoints are routed by D16 (`NotificationChannelKind::Bark`),
//! while this module provides the clean `router()` mount point and typed OpenAPI adapter helpers
//! for parsing, validating, masking, secret-splitting, and testing Bark channel configurations.

use crate::common::AppState;
use axum::Router;
use chrono::Utc;
use cp_core::{
    CoreError, CoreResult, ErrorCode, NotificationChannel, NotificationMessage,
    NotificationReceipt, NotificationSeverity, ValidatedEgressTarget,
};
use cp_providers::egress::PolicyEgressValidator;
use cp_providers::messaging::bark::{
    serde_opt_zeroizing, serde_zeroizing, BarkChannel, BarkChannelConfig, BarkEncryptionAlgorithm,
    BarkEncryptionConfig, Zeroizing, DEFAULT_BARK_GROUP, DEFAULT_BARK_SERVER_URL,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

const REDACTED_MARKER: &str = "[REDACTED]";

/// Pre-mounted `/api/v1` router fragment for D18 (Bark channels are served under D16 `/notifications/channels`).
pub fn router() -> Router<AppState> {
    Router::new()
}

/// Optional Bark encryption section accepted in OpenAPI `CreateNotificationChannelRequest.config`.
#[derive(Clone, Deserialize)]
pub struct BarkEncryptionHttpConfig {
    pub algorithm: String,
    #[serde(with = "serde_zeroizing")]
    pub key: Zeroizing<String>,
    #[serde(default, with = "serde_opt_zeroizing")]
    pub iv: Option<Zeroizing<String>>,
}

impl fmt::Debug for BarkEncryptionHttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BarkEncryptionHttpConfig")
            .field("algorithm", &self.algorithm)
            .field("key", &REDACTED_MARKER)
            .field("has_static_iv", &self.iv.is_some())
            .finish()
    }
}

/// OpenAPI `CreateNotificationChannelRequest.config` payload for `kind = "bark"`.
#[derive(Clone, Deserialize)]
pub struct BarkChannelHttpConfig {
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(with = "serde_zeroizing")]
    pub device_key: Zeroizing<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub sound: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub is_archive: Option<bool>,
    #[serde(default)]
    pub encryption: Option<BarkEncryptionHttpConfig>,
    #[serde(default)]
    pub connect_timeout_secs: Option<u64>,
    #[serde(default)]
    pub request_timeout_secs: Option<u64>,
}

impl fmt::Debug for BarkChannelHttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BarkChannelHttpConfig")
            .field("server_url", &self.server_url)
            .field("device_key", &REDACTED_MARKER)
            .field("group", &self.group)
            .field("sound", &self.sound)
            .field("icon", &self.icon)
            .field("is_archive", &self.is_archive)
            .field("encryption", &self.encryption)
            .finish()
    }
}

/// Encrypted secret bundle stored in `notification_channels.encrypted_secrets`.
#[derive(Clone, Serialize, Deserialize)]
struct BarkStoredSecrets {
    #[serde(with = "serde_zeroizing")]
    device_key: Zeroizing<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encryption: Option<BarkEncryptionConfig>,
}

impl fmt::Debug for BarkStoredSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BarkStoredSecrets")
            .field("device_key", &REDACTED_MARKER)
            .field("has_encryption", &self.encryption.is_some())
            .finish()
    }
}

/// Parse and structurally validate OpenAPI `CreateNotificationChannelRequest.config` for Bark.
pub fn parse_bark_channel_config(config: &Value) -> CoreResult<BarkChannelConfig> {
    let parsed: BarkChannelHttpConfig = serde_json::from_value(config.clone()).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "invalid Bark channel config payload",
        )
        .with_detail("config", "expected valid Bark configuration object")
    })?;

    let server_url = parsed
        .server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BARK_SERVER_URL)
        .to_string();

    let group = parsed
        .group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| Some(DEFAULT_BARK_GROUP.to_string()));

    let encryption = match parsed.encryption {
        Some(enc) => {
            let algorithm = BarkEncryptionAlgorithm::from_str(&enc.algorithm)?;
            Some(BarkEncryptionConfig {
                algorithm,
                key: enc.key,
                iv: enc.iv,
            })
        }
        None => None,
    };

    let cfg = BarkChannelConfig {
        server_url,
        device_key: parsed.device_key,
        group,
        sound: parsed.sound,
        icon: parsed.icon,
        is_archive: parsed.is_archive,
        encryption,
        connect_timeout_secs: parsed.connect_timeout_secs,
        request_timeout_secs: parsed.request_timeout_secs,
    };
    cfg.validate()?;
    Ok(cfg)
}

/// Return non-secret public configuration metadata suitable for `notification_channels.config_json`.
#[must_use]
pub fn public_bark_config_json(config: &BarkChannelConfig) -> Value {
    json!({
        "server_url": config.server_url.trim(),
        "group": config.group,
        "sound": config.sound,
        "icon": config.icon,
        "is_archive": config.is_archive,
        "encryption_algorithm": config.encryption.as_ref().map(|e| e.algorithm.as_str()),
        "connect_timeout_secs": config.connect_timeout_secs,
        "request_timeout_secs": config.request_timeout_secs,
    })
}

/// Serialize the sensitive Bark credentials (`device_key`, optional `encryption`) for AEAD storage.
pub fn extract_bark_secret_payload(config: &BarkChannelConfig) -> CoreResult<Zeroizing<Vec<u8>>> {
    config.validate()?;
    let secrets = BarkStoredSecrets {
        device_key: config.device_key.clone(),
        encryption: config.encryption.clone(),
    };
    let bytes = serde_json::to_vec(&secrets).map_err(|e| {
        CoreError::new(
            ErrorCode::EncryptionError,
            format!("failed to serialize Bark secret bundle: {e}"),
        )
    })?;
    Ok(Zeroizing::new(bytes))
}

/// Reconstruct a validated [`BarkChannelConfig`] from persisted public `config_json` and decrypted secrets.
pub fn reconstruct_bark_channel_config(
    public_config: &Value,
    decrypted_secrets: &[u8],
) -> CoreResult<BarkChannelConfig> {
    let secrets: BarkStoredSecrets = serde_json::from_slice(decrypted_secrets).map_err(|_| {
        CoreError::new(
            ErrorCode::EncryptionError,
            "failed to decode decrypted Bark channel secrets",
        )
    })?;

    let server_url = public_config
        .get("server_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BARK_SERVER_URL)
        .to_string();

    let group = public_config
        .get("group")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let sound = public_config
        .get("sound")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let icon = public_config
        .get("icon")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let is_archive = public_config.get("is_archive").and_then(Value::as_bool);
    let connect_timeout_secs = public_config
        .get("connect_timeout_secs")
        .and_then(Value::as_u64);
    let request_timeout_secs = public_config
        .get("request_timeout_secs")
        .and_then(Value::as_u64);

    let cfg = BarkChannelConfig {
        server_url,
        device_key: secrets.device_key,
        group,
        sound,
        icon,
        is_archive,
        encryption: secrets.encryption,
        connect_timeout_secs,
        request_timeout_secs,
    };
    cfg.validate()?;
    Ok(cfg)
}

/// Return the masked target string for OpenAPI `NotificationChannel.masked_target`.
#[must_use]
pub fn mask_bark_channel_target(config: &BarkChannelConfig) -> String {
    config.masked_target()
}

/// Validate config + SSRF egress safety using `C08` [`PolicyEgressValidator`].
pub async fn validate_bark_channel_egress(
    config: &BarkChannelConfig,
    validator: &PolicyEgressValidator,
) -> CoreResult<ValidatedEgressTarget> {
    let channel = BarkChannel::new(config.clone(), Arc::new(validator.clone()))?;
    channel.validate_egress().await
}

/// Construct a [`BarkChannel`] adapter from validated config and egress validator.
pub fn build_bark_channel(
    config: BarkChannelConfig,
    validator: Arc<PolicyEgressValidator>,
) -> CoreResult<BarkChannel> {
    BarkChannel::new(config, validator)
}

/// Execute `POST /api/v1/notifications/channels/{id}/test` against a Bark channel.
///
/// When `send_test_push` is `true`, sends a real test push notification via `POST /push`;
/// otherwise probes `GET /ping` via [`NotificationChannel::test_connection`].
pub async fn test_bark_channel_delivery(
    channel: &BarkChannel,
    send_test_push: bool,
) -> CoreResult<NotificationReceipt> {
    if !send_test_push {
        return channel.test_connection().await;
    }

    let now = Utc::now();
    let msg = NotificationMessage {
        event_id: format!("test_evt_{}", now.timestamp_millis()),
        delivery_id: format!("test_del_{}", now.timestamp_millis()),
        dedup_key: format!("test_bark_{}", now.timestamp_millis()),
        timestamp: now,
        category: "system.test".to_string(),
        severity: NotificationSeverity::Info,
        title: "CloudPilot Notification Test".to_string(),
        summary: "Bark notification channel connectivity verification succeeded.".to_string(),
        beneficiary_user_id: None,
        resource: None,
        details: json!({"test": true}),
        action_url: None,
    };
    channel.send(&msg).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_split_and_reconstruct_bark_config() {
        let raw = json!({
            "server_url": "https://bark.example.com",
            "device_key": "bark_secret_device_token_9876",
            "group": "OpsAlerts",
            "sound": "bell",
            "encryption": {
                "algorithm": "AES-256-GCM",
                "key": "0123456789abcdef0123456789abcdef"
            }
        });

        let cfg = parse_bark_channel_config(&raw).expect("valid bark config");
        let public = public_bark_config_json(&cfg);
        let public_str = public.to_string();
        assert!(!public_str.contains("bark_secret_device_token_9876"));
        assert!(!public_str.contains("0123456789abcdef0123456789abcdef"));

        let secrets = extract_bark_secret_payload(&cfg).expect("extract secrets");
        let rebuilt =
            reconstruct_bark_channel_config(&public, &secrets).expect("reconstruct config");
        assert_eq!(rebuilt.server_url, "https://bark.example.com");
        assert_eq!(rebuilt.device_key.as_str(), "bark_secret_device_token_9876");
        assert_eq!(rebuilt.group.as_deref(), Some("OpsAlerts"));
        assert_eq!(
            mask_bark_channel_target(&rebuilt),
            "https://bark.example.com/ (key: ****9876)"
        );
    }

    #[test]
    fn router_builds_cleanly() {
        let _r: Router<()> = router().with_state(AppState::default());
    }
}
