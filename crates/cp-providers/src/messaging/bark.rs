//! Task D18: Bark push notification adapter (`MSG-01`, with `C08` SSRF egress guard).
//!
//! Sends Bark push notifications exclusively via `POST {server_url}/push` with a JSON body
//! containing `{device_key, title, body, group, level, sound, url}` (or `{device_key, ciphertext, iv}`
//! when optional AES-CBC/GCM payload encryption is configured). The `device_key` is NEVER placed
//! in URL paths, query strings, `Debug` output, logs, or error messages.

use crate::egress::{
    PinnedClientConfig, PolicyEgressValidator, RedirectPolicy, ValidatedRequestOptions,
};
use aes_gcm::{
    aead::{Aead, KeyInit},
    aes::{
        cipher::{consts::U16, Array, BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser},
        Aes128, Aes192, Aes256,
    },
    Aes128Gcm, Aes256Gcm, Nonce,
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use cp_core::{
    CoreError, CoreResult, EgressPurpose, EgressValidator, ErrorCode, NotificationChannel,
    NotificationChannelKind, NotificationMessage, NotificationReceipt, NotificationSeverity,
    ValidatedEgressTarget,
};
use rand::{rngs::SysRng, TryRng};
use reqwest::{
    header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE},
    Method,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::Zeroize;
pub use zeroize::Zeroizing;

/// Serde helper for `Zeroizing<String>` without requiring `zeroize/serde`.
pub mod serde_zeroizing {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(val: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(val.as_str())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

/// Serde helper for `Option<Zeroizing<String>>` without requiring `zeroize/serde`.
pub mod serde_opt_zeroizing {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(val: &Option<Zeroizing<String>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(inner) => serializer.serialize_some(inner.as_str()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Zeroizing<String>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<String>::deserialize(deserializer).map(|opt| opt.map(Zeroizing::new))
    }
}

/// Default official Bark push server base URL.
pub const DEFAULT_BARK_SERVER_URL: &str = "https://api.day.app";
/// Default Bark notification group when none is specified.
pub const DEFAULT_BARK_GROUP: &str = "CloudPilot";
/// Maximum bounded response size read from Bark endpoints (64 KiB).
pub const DEFAULT_BARK_MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Default TCP/TLS connect timeout for Bark requests.
pub const DEFAULT_BARK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default end-to-end request timeout for Bark requests.
pub const DEFAULT_BARK_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum sanitized error excerpt length returned to callers.
const MAX_SANITIZED_ERROR_LEN: usize = 512;
const REDACTED_MARKER: &str = "[REDACTED]";
const IV_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Clone, Debug)]
pub struct BarkMessagingModuleMarker;

impl BarkMessagingModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D18"
    }
}

pub fn _check_core_dep(_kind: NotificationChannelKind) {}

/// Supported Bark payload encryption algorithms (Bark v2 compatible).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize)]
pub enum BarkEncryptionAlgorithm {
    #[serde(rename = "aes-128-cbc")]
    Aes128Cbc,
    #[serde(rename = "aes-192-cbc")]
    Aes192Cbc,
    #[serde(rename = "aes-256-cbc")]
    Aes256Cbc,
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
}

impl BarkEncryptionAlgorithm {
    /// Required key length in raw UTF-8 bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Cbc | Self::Aes128Gcm => 16,
            Self::Aes192Cbc => 24,
            Self::Aes256Cbc | Self::Aes256Gcm => 32,
        }
    }

    /// Required IV/nonce length in raw UTF-8 bytes (16 for CBC, 12 for GCM).
    #[must_use]
    pub const fn iv_len(self) -> usize {
        match self {
            Self::Aes128Cbc | Self::Aes192Cbc | Self::Aes256Cbc => 16,
            Self::Aes128Gcm | Self::Aes256Gcm => 12,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Cbc => "aes-128-cbc",
            Self::Aes192Cbc => "aes-192-cbc",
            Self::Aes256Cbc => "aes-256-cbc",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }

    #[must_use]
    pub const fn is_gcm(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm)
    }
}

impl FromStr for BarkEncryptionAlgorithm {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase().replace('_', "-");
        match norm.as_str() {
            "aes-128-cbc" | "aes128-cbc" | "aes128" => Ok(Self::Aes128Cbc),
            "aes-192-cbc" | "aes192-cbc" | "aes192" => Ok(Self::Aes192Cbc),
            "aes-256-cbc" | "aes256-cbc" | "aes256" => Ok(Self::Aes256Cbc),
            "aes-128-gcm" | "aes128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" | "aes256-gcm" => Ok(Self::Aes256Gcm),
            _ => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported Bark encryption algorithm '{s}'"),
            )),
        }
    }
}

impl<'de> Deserialize<'de> for BarkEncryptionAlgorithm {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

/// Optional Bark payload encryption configuration.
#[derive(Clone, Serialize, Deserialize)]
pub struct BarkEncryptionConfig {
    pub algorithm: BarkEncryptionAlgorithm,
    #[serde(with = "serde_zeroizing")]
    pub key: Zeroizing<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_zeroizing"
    )]
    pub iv: Option<Zeroizing<String>>,
}

impl fmt::Debug for BarkEncryptionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BarkEncryptionConfig")
            .field("algorithm", &self.algorithm)
            .field("key", &REDACTED_MARKER)
            .field("key_len", &self.key.len())
            .field("has_static_iv", &self.iv.is_some())
            .finish()
    }
}

impl BarkEncryptionConfig {
    /// Validate key and optional static IV byte lengths against the selected algorithm.
    pub fn validate(&self) -> CoreResult<()> {
        let expected_key = self.algorithm.key_len();
        if self.key.len() != expected_key {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "Bark {} encryption key must be exactly {expected_key} bytes",
                    self.algorithm.as_str()
                ),
            )
            .with_detail(
                "encryption.key",
                format!("expected {expected_key} UTF-8 bytes"),
            ));
        }

        if let Some(ref iv) = self.iv {
            let expected_iv = self.algorithm.iv_len();
            if iv.len() != expected_iv {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!(
                        "Bark {} encryption IV/nonce must be exactly {expected_iv} bytes",
                        self.algorithm.as_str()
                    ),
                )
                .with_detail(
                    "encryption.iv",
                    format!("expected {expected_iv} UTF-8 bytes"),
                ));
            }
        }

        Ok(())
    }
}

fn default_bark_server_url() -> String {
    DEFAULT_BARK_SERVER_URL.to_string()
}

/// Configuration for a Bark push notification channel.
#[derive(Clone, Serialize, Deserialize)]
pub struct BarkChannelConfig {
    #[serde(default = "default_bark_server_url")]
    pub server_url: String,
    #[serde(with = "serde_zeroizing")]
    pub device_key: Zeroizing<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_archive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<BarkEncryptionConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_secs: Option<u64>,
}

impl fmt::Debug for BarkChannelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BarkChannelConfig")
            .field("server_url", &self.safe_server_url_for_display())
            .field("device_key", &REDACTED_MARKER)
            .field("device_key_masked", &self.masked_device_key())
            .field("group", &self.group)
            .field("sound", &self.sound)
            .field("icon", &self.icon)
            .field("is_archive", &self.is_archive)
            .field("encryption", &self.encryption)
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .finish()
    }
}

impl BarkChannelConfig {
    /// Construct a default `https://api.day.app` Bark channel config for the given device key.
    #[must_use]
    pub fn new(device_key: impl Into<String>) -> Self {
        Self {
            server_url: DEFAULT_BARK_SERVER_URL.to_string(),
            device_key: Zeroizing::new(device_key.into()),
            group: Some(DEFAULT_BARK_GROUP.to_string()),
            sound: None,
            icon: None,
            is_archive: None,
            encryption: None,
            connect_timeout_secs: None,
            request_timeout_secs: None,
        }
    }

    /// Construct a custom/self-hosted Bark server config.
    #[must_use]
    pub fn with_server_url(server_url: impl Into<String>, device_key: impl Into<String>) -> Self {
        let mut cfg = Self::new(device_key);
        cfg.server_url = server_url.into();
        cfg
    }

    #[must_use]
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout_secs
            .filter(|&s| s > 0)
            .map_or(DEFAULT_BARK_CONNECT_TIMEOUT, Duration::from_secs)
    }

    #[must_use]
    pub fn request_timeout(&self) -> Duration {
        self.request_timeout_secs
            .filter(|&s| s > 0)
            .map_or(DEFAULT_BARK_REQUEST_TIMEOUT, Duration::from_secs)
    }

    #[must_use]
    pub fn masked_device_key(&self) -> String {
        mask_secret_tail(self.device_key.trim())
    }

    #[must_use]
    pub fn masked_target(&self) -> String {
        let base = self.safe_server_url_for_display();
        format!("{base} (key: {})", self.masked_device_key())
    }

    fn safe_server_url_for_display(&self) -> String {
        let trimmed = self.server_url.trim();
        let Ok(mut parsed) = Url::parse(trimmed) else {
            return "<invalid-url>".to_string();
        };
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        let s = parsed.to_string();
        let dk = self.device_key.trim();
        if !dk.is_empty() && s.contains(dk) {
            return sanitize_bark_error_text(&s, dk, None);
        }
        s
    }

    /// Validate structural invariants of the Bark configuration.
    ///
    /// Note: SSRF / IP / allowlist / scheme verification is enforced by `PolicyEgressValidator`.
    pub fn validate(&self) -> CoreResult<()> {
        let dk = self.device_key.trim();
        if dk.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Bark device_key must not be empty",
            )
            .with_detail("device_key", "must not be empty"));
        }
        if dk.len() > 256 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Bark device_key exceeds maximum length (256)",
            )
            .with_detail("device_key", "exceeds 256 characters"));
        }
        if dk.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '&' | '=')
        }) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Bark device_key contains invalid characters (whitespace, control, or URL delimiters)",
            )
            .with_detail("device_key", "must be a raw key token, not a URL or query"));
        }

        let raw_url = self.server_url.trim();
        if raw_url.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Bark server_url must not be empty",
            )
            .with_detail("server_url", "must not be empty"));
        }
        let parsed = Url::parse(raw_url).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid Bark server_url: {e}"),
            )
            .with_detail("server_url", "must be a valid http(s) URL")
        })?;

        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                format!("Bark server_url scheme '{scheme}' is not allowed"),
            )
            .with_detail("server_url", "scheme must be https (or allowlisted http)"));
        }
        if parsed.host_str().is_none() {
            return Err(
                CoreError::new(ErrorCode::ValidationError, "Bark server_url missing host")
                    .with_detail("server_url", "missing host"),
            );
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "Bark server_url must not contain embedded credentials",
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Bark server_url must not contain query parameters or fragments",
            )
            .with_detail("server_url", "query and fragment are disallowed"));
        }

        // Reject accidental placement of device_key in the URL path so it never leaks into URL logs.
        let path_has_device_key = parsed
            .path_segments()
            .into_iter()
            .flatten()
            .any(|seg| seg == dk)
            || (dk.len() >= 4 && raw_url.contains(dk));
        if path_has_device_key {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Bark server_url must not embed device_key; device_key is sent only in POST JSON body",
            )
            .with_detail("server_url", "must not contain device_key"));
        }

        if let Some(ref group) = self.group {
            if group.chars().any(|c| c.is_control()) || group.len() > 128 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "Bark group is invalid or exceeds 128 characters",
                )
                .with_detail("group", "invalid group"));
            }
        }
        if let Some(ref sound) = self.sound {
            if sound.chars().any(|c| c.is_control()) || sound.len() > 64 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "Bark sound is invalid or exceeds 64 characters",
                )
                .with_detail("sound", "invalid sound"));
            }
        }
        if let Some(ref icon) = self.icon {
            let icon_url = Url::parse(icon.trim()).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "Bark icon must be a valid URL")
                    .with_detail("icon", "must be a valid http(s) URL")
            })?;
            let icon_scheme = icon_url.scheme().to_ascii_lowercase();
            if icon_scheme != "https" && icon_scheme != "http" {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "Bark icon URL must use http or https",
                )
                .with_detail("icon", "must use http or https"));
            }
        }

        if let Some(ref enc) = self.encryption {
            enc.validate()?;
        }

        Ok(())
    }

    /// Derive the `POST {server}/push` endpoint URL (never includes `device_key`).
    pub fn push_url(&self) -> CoreResult<String> {
        self.derive_endpoint_url("push")
    }

    /// Derive the `GET {server}/ping` health-check endpoint URL (never includes `device_key`).
    pub fn ping_url(&self) -> CoreResult<String> {
        self.derive_endpoint_url("ping")
    }

    fn derive_endpoint_url(&self, leaf: &str) -> CoreResult<String> {
        self.validate()?;
        let mut url = Url::parse(self.server_url.trim()).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid Bark server_url: {e}"),
            )
        })?;
        url.set_query(None);
        url.set_fragment(None);

        let trimmed_path = url.path().trim_end_matches('/');
        let base_path = trimmed_path.strip_suffix("/push").unwrap_or(trimmed_path);
        let new_path = if base_path.is_empty() {
            format!("/{leaf}")
        } else {
            format!("{base_path}/{leaf}")
        };
        url.set_path(&new_path);
        Ok(url.to_string())
    }
}

/// Map CloudPilot `NotificationSeverity` to Bark `level` (`critical`, `timeSensitive`, `active`).
#[must_use]
pub const fn map_severity_to_bark_level(severity: NotificationSeverity) -> &'static str {
    match severity {
        NotificationSeverity::Critical => "critical",
        NotificationSeverity::High => "timeSensitive",
        NotificationSeverity::Warning | NotificationSeverity::Info => "active",
    }
}

/// Canonical plaintext Bark `POST /push` JSON payload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BarkPushPayload {
    pub device_key: String,
    pub title: String,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub level: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sound: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(rename = "isArchive", skip_serializing_if = "Option::is_none")]
    pub is_archive: Option<u8>,
}

impl fmt::Debug for BarkPushPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BarkPushPayload")
            .field("device_key", &REDACTED_MARKER)
            .field("title", &self.title)
            .field("body_len", &self.body.len())
            .field("group", &self.group)
            .field("level", &self.level)
            .field("sound", &self.sound)
            .field("url", &self.url)
            .field("icon", &self.icon)
            .field("is_archive", &self.is_archive)
            .finish()
    }
}

/// Inner JSON payload encrypted into `ciphertext` when Bark encryption is enabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BarkEncryptedInnerPayload {
    pub title: String,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub level: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sound: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(rename = "isArchive", skip_serializing_if = "Option::is_none")]
    pub is_archive: Option<u8>,
}

/// Outer encrypted Bark `POST /push` JSON request (`{device_key, ciphertext, iv}`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BarkEncryptedPushRequest {
    pub device_key: String,
    pub ciphertext: String,
    pub iv: String,
}

impl fmt::Debug for BarkEncryptedPushRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BarkEncryptedPushRequest")
            .field("device_key", &REDACTED_MARKER)
            .field("ciphertext_len", &self.ciphertext.len())
            .field("iv_len", &self.iv.len())
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize)]
struct BarkApiResponse {
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    timestamp: Option<i64>,
}

/// Build the plaintext Bark payload from config and a `NotificationMessage`.
#[must_use]
pub fn build_bark_push_payload(
    config: &BarkChannelConfig,
    message: &NotificationMessage,
) -> BarkPushPayload {
    let body = if message.summary.trim().is_empty() {
        message.title.clone()
    } else {
        message.summary.clone()
    };

    let group = config
        .group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            let cat = message.category.trim();
            if cat.is_empty() {
                Some(DEFAULT_BARK_GROUP.to_string())
            } else {
                Some(cat.to_string())
            }
        });

    let sound = config
        .sound
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let url = message
        .action_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let icon = config
        .icon
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let is_archive = config.is_archive.map(u8::from);

    BarkPushPayload {
        device_key: config.device_key.trim().to_string(),
        title: message.title.clone(),
        body,
        group,
        level: map_severity_to_bark_level(message.severity).to_string(),
        sound,
        url,
        icon,
        is_archive,
    }
}

/// Encrypt a Bark plaintext JSON payload with AES-CBC (PKCS#7) or AES-GCM.
///
/// Returns `(base64_ciphertext, iv_string)`.
pub fn encrypt_bark_payload(
    enc: &BarkEncryptionConfig,
    plaintext: &[u8],
) -> CoreResult<(String, String)> {
    enc.validate()?;

    let iv_str: Zeroizing<String> = match enc.iv {
        Some(ref configured_iv) => configured_iv.clone(),
        None => generate_ascii_iv(enc.algorithm.iv_len())?,
    };

    let key_bytes = enc.key.as_bytes();
    let iv_bytes = iv_str.as_bytes();

    let raw_ciphertext: Vec<u8> = match enc.algorithm {
        BarkEncryptionAlgorithm::Aes128Cbc => {
            let key: [u8; 16] = key_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-128 key length")
            })?;
            let iv: [u8; 16] = iv_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-CBC IV length")
            })?;
            let cipher = Aes128::new(&Array::from(key));
            cbc_encrypt_pkcs7(&cipher, &iv, plaintext)
        }
        BarkEncryptionAlgorithm::Aes192Cbc => {
            let key: [u8; 24] = key_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-192 key length")
            })?;
            let iv: [u8; 16] = iv_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-CBC IV length")
            })?;
            let cipher = Aes192::new(&Array::from(key));
            cbc_encrypt_pkcs7(&cipher, &iv, plaintext)
        }
        BarkEncryptionAlgorithm::Aes256Cbc => {
            let key: [u8; 32] = key_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-256 key length")
            })?;
            let iv: [u8; 16] = iv_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-CBC IV length")
            })?;
            let cipher = Aes256::new(&Array::from(key));
            cbc_encrypt_pkcs7(&cipher, &iv, plaintext)
        }
        BarkEncryptionAlgorithm::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key_bytes).map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-128-GCM key")
            })?;
            let nonce = Nonce::try_from(iv_bytes).map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-128-GCM nonce")
            })?;
            cipher.encrypt(&nonce, plaintext).map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "AES-128-GCM encryption failed")
            })?
        }
        BarkEncryptionAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key_bytes).map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-256-GCM key")
            })?;
            let nonce = Nonce::try_from(iv_bytes).map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-256-GCM nonce")
            })?;
            cipher.encrypt(&nonce, plaintext).map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "AES-256-GCM encryption failed")
            })?
        }
    };

    Ok((BASE64_STANDARD.encode(&raw_ciphertext), iv_str.to_string()))
}

/// Decrypt a Bark `ciphertext` + `iv` payload (inverse of [`encrypt_bark_payload`]).
pub fn decrypt_bark_payload(
    enc: &BarkEncryptionConfig,
    ciphertext_b64: &str,
    iv_str: &str,
) -> CoreResult<Vec<u8>> {
    enc.validate()?;
    let expected_iv = enc.algorithm.iv_len();
    let iv_bytes = iv_str.as_bytes();
    if iv_bytes.len() != expected_iv {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            format!("invalid Bark IV/nonce length (expected {expected_iv} bytes)"),
        ));
    }

    let raw_ciphertext = BASE64_STANDARD.decode(ciphertext_b64.trim()).map_err(|_| {
        CoreError::new(ErrorCode::EncryptionError, "invalid base64 Bark ciphertext")
    })?;
    let key_bytes = enc.key.as_bytes();

    match enc.algorithm {
        BarkEncryptionAlgorithm::Aes128Cbc => {
            let key: [u8; 16] = key_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-128 key length")
            })?;
            let iv: [u8; 16] = iv_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-CBC IV length")
            })?;
            let cipher = Aes128::new(&Array::from(key));
            cbc_decrypt_pkcs7(&cipher, &iv, &raw_ciphertext)
        }
        BarkEncryptionAlgorithm::Aes192Cbc => {
            let key: [u8; 24] = key_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-192 key length")
            })?;
            let iv: [u8; 16] = iv_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-CBC IV length")
            })?;
            let cipher = Aes192::new(&Array::from(key));
            cbc_decrypt_pkcs7(&cipher, &iv, &raw_ciphertext)
        }
        BarkEncryptionAlgorithm::Aes256Cbc => {
            let key: [u8; 32] = key_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-256 key length")
            })?;
            let iv: [u8; 16] = iv_bytes.try_into().map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-CBC IV length")
            })?;
            let cipher = Aes256::new(&Array::from(key));
            cbc_decrypt_pkcs7(&cipher, &iv, &raw_ciphertext)
        }
        BarkEncryptionAlgorithm::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key_bytes).map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-128-GCM key")
            })?;
            let nonce = Nonce::try_from(iv_bytes).map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-128-GCM nonce")
            })?;
            cipher
                .decrypt(&nonce, raw_ciphertext.as_ref())
                .map_err(|_| {
                    CoreError::new(ErrorCode::EncryptionError, "AES-128-GCM decryption failed")
                })
        }
        BarkEncryptionAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key_bytes).map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-256-GCM key")
            })?;
            let nonce = Nonce::try_from(iv_bytes).map_err(|_| {
                CoreError::new(ErrorCode::EncryptionError, "invalid AES-256-GCM nonce")
            })?;
            cipher
                .decrypt(&nonce, raw_ciphertext.as_ref())
                .map_err(|_| {
                    CoreError::new(ErrorCode::EncryptionError, "AES-256-GCM decryption failed")
                })
        }
    }
}

fn cbc_encrypt_pkcs7<C>(cipher: &C, iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8>
where
    C: BlockCipherEncrypt + BlockSizeUser<BlockSize = U16>,
{
    let pad_len = 16 - (plaintext.len() % 16);
    let mut padded = Zeroizing::new(Vec::with_capacity(plaintext.len() + pad_len));
    padded.extend_from_slice(plaintext);
    padded.resize(plaintext.len() + pad_len, pad_len as u8);

    let mut out = Vec::with_capacity(padded.len());
    let mut prev = *iv;
    let (chunks, _) = padded.as_chunks::<16>();
    for chunk in chunks {
        let mut block_bytes = [0u8; 16];
        for i in 0..16 {
            block_bytes[i] = chunk[i] ^ prev[i];
        }
        let mut block = Array::<u8, U16>::from(block_bytes);
        cipher.encrypt_block(&mut block);
        let encrypted: [u8; 16] = block.into();
        out.extend_from_slice(&encrypted);
        prev = encrypted;
    }
    prev.zeroize();
    out
}

fn cbc_decrypt_pkcs7<C>(cipher: &C, iv: &[u8; 16], ciphertext: &[u8]) -> CoreResult<Vec<u8>>
where
    C: BlockCipherDecrypt + BlockSizeUser<BlockSize = U16>,
{
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "Bark AES-CBC ciphertext length must be a non-zero multiple of 16 bytes",
        ));
    }

    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;
    let (chunks, _) = ciphertext.as_chunks::<16>();
    for &ct_block in chunks {
        let mut block = Array::<u8, U16>::from(ct_block);
        cipher.decrypt_block(&mut block);
        let dec: [u8; 16] = block.into();
        for i in 0..16 {
            out.push(dec[i] ^ prev[i]);
        }
        prev = ct_block;
    }
    prev.zeroize();

    let pad_byte = *out.last().unwrap_or(&0);
    let pad_len = usize::from(pad_byte);
    if pad_len == 0 || pad_len > 16 || pad_len > out.len() {
        out.zeroize();
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "Bark AES-CBC PKCS#7 padding is invalid",
        ));
    }

    let pad_start = out.len() - pad_len;
    let mut valid_mask = 1u8;
    for &b in &out[pad_start..] {
        valid_mask &= b.ct_eq(&pad_byte).unwrap_u8();
    }
    if valid_mask != 1 {
        out.zeroize();
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "Bark AES-CBC PKCS#7 padding check failed",
        ));
    }

    out.truncate(pad_start);
    Ok(out)
}

fn generate_ascii_iv(len: usize) -> CoreResult<Zeroizing<String>> {
    let mut raw = Zeroizing::new(vec![0u8; len]);
    SysRng.try_fill_bytes(raw.as_mut()).map_err(|e| {
        CoreError::new(
            ErrorCode::EncryptionError,
            format!("OS CSPRNG failure generating Bark IV: {e}"),
        )
    })?;
    let mut iv = Zeroizing::new(String::with_capacity(len));
    for &b in raw.iter() {
        // 256 is an exact multiple of 64, so `(b & 0x3f)` is uniform without modulo bias.
        iv.push(char::from(IV_ALPHABET[(b & 0x3f) as usize]));
    }
    Ok(iv)
}

/// Mask a secret keeping at most the last 4 characters visible when sufficiently long.
#[must_use]
pub fn mask_secret_tail(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 4 {
        "****".to_string()
    } else {
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("****{tail}")
    }
}

/// Scrub `device_key` (and optional encryption key/iv) from any remote response or error text.
#[must_use]
pub fn sanitize_bark_error_text(raw: &str, device_key: &str, enc_key: Option<&str>) -> String {
    let mut out = raw.to_string();
    let dk = device_key.trim();
    if !dk.is_empty() {
        out = out.replace(dk, REDACTED_MARKER);
        let pct = percent_encode_ascii(dk);
        if pct != dk {
            out = out.replace(&pct, REDACTED_MARKER);
        }
    }
    if let Some(ek) = enc_key {
        let ek_trim = ek.trim();
        if !ek_trim.is_empty() {
            out = out.replace(ek_trim, REDACTED_MARKER);
        }
    }
    if out.chars().count() > MAX_SANITIZED_ERROR_LEN {
        let truncated: String = out.chars().take(MAX_SANITIZED_ERROR_LEN).collect();
        format!("{truncated}...")
    } else {
        out
    }
}

fn percent_encode_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

/// Bark push notification adapter implementing [`NotificationChannel`].
#[derive(Clone)]
pub struct BarkChannel {
    config: BarkChannelConfig,
    validator: Arc<PolicyEgressValidator>,
    max_response_bytes: usize,
}

impl fmt::Debug for BarkChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BarkChannel")
            .field("config", &self.config)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl BarkChannel {
    /// Construct a new [`BarkChannel`] with an explicit [`PolicyEgressValidator`].
    pub fn new(
        config: BarkChannelConfig,
        validator: Arc<PolicyEgressValidator>,
    ) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            validator,
            max_response_bytes: DEFAULT_BARK_MAX_RESPONSE_BYTES,
        })
    }

    /// Construct a [`BarkChannel`] using the strict production [`PolicyEgressValidator::default()`].
    pub fn with_default_validator(config: BarkChannelConfig) -> CoreResult<Self> {
        Self::new(config, Arc::new(PolicyEgressValidator::default()))
    }

    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = if max_bytes == 0 {
            DEFAULT_BARK_MAX_RESPONSE_BYTES
        } else {
            max_bytes
        };
        self
    }

    #[must_use]
    pub fn config(&self) -> &BarkChannelConfig {
        &self.config
    }

    #[must_use]
    pub fn validator(&self) -> &Arc<PolicyEgressValidator> {
        &self.validator
    }

    /// Validate SSRF / egress safety for this Bark endpoint without sending a request.
    pub async fn validate_egress(&self) -> CoreResult<ValidatedEgressTarget> {
        let push_url = self.config.push_url()?;
        self.validator
            .validate_url(&push_url, EgressPurpose::NotificationBark)
            .await
            .map_err(|e| self.sanitize_error(e))
    }

    fn request_options(&self) -> ValidatedRequestOptions {
        ValidatedRequestOptions {
            client: PinnedClientConfig {
                connect_timeout: self.config.connect_timeout(),
                request_timeout: self.config.request_timeout(),
                user_agent: "CloudPilot-Bark/1.0".to_string(),
            },
            redirect_policy: RedirectPolicy::BlockAll,
        }
    }

    fn serialize_push_body(&self, message: &NotificationMessage) -> CoreResult<Vec<u8>> {
        let payload = build_bark_push_payload(&self.config, message);
        if let Some(ref enc) = self.config.encryption {
            let inner = BarkEncryptedInnerPayload {
                title: payload.title,
                body: payload.body,
                group: payload.group,
                level: payload.level,
                sound: payload.sound,
                url: payload.url,
                icon: payload.icon,
                is_archive: payload.is_archive,
            };
            let plaintext = serde_json::to_vec(&inner).map_err(|e| {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!("failed to serialize Bark inner payload: {e}"),
                )
            })?;
            let (ciphertext, iv) = encrypt_bark_payload(enc, &plaintext)?;
            let outer = BarkEncryptedPushRequest {
                device_key: payload.device_key,
                ciphertext,
                iv,
            };
            serde_json::to_vec(&outer).map_err(|e| {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!("failed to serialize encrypted Bark request: {e}"),
                )
            })
        } else {
            serde_json::to_vec(&payload).map_err(|e| {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!("failed to serialize Bark push payload: {e}"),
                )
            })
        }
    }

    fn sanitize_error(&self, mut err: CoreError) -> CoreError {
        let enc_key = self.config.encryption.as_ref().map(|e| e.key.as_str());
        let dk = self.config.device_key.as_str();
        err.message = sanitize_bark_error_text(&err.message, dk, enc_key);
        for detail in &mut err.details {
            detail.reason = sanitize_bark_error_text(&detail.reason, dk, enc_key);
        }
        err
    }

    fn classify_transport_error(&self, err: CoreError) -> CoreError {
        let mut sanitized = self.sanitize_error(err);
        if sanitized.code == ErrorCode::InternalError
            && sanitized.message.contains("egress HTTP request failed")
        {
            sanitized.code = ErrorCode::ProviderTimeout;
            sanitized.retryable = true;
        }
        sanitized
    }

    fn classify_http_response(
        &self,
        status: reqwest::StatusCode,
        body_bytes: &[u8],
        default_receipt_id: String,
    ) -> CoreResult<NotificationReceipt> {
        let bounded = if body_bytes.len() > self.max_response_bytes {
            &body_bytes[..self.max_response_bytes]
        } else {
            body_bytes
        };

        let enc_key = self.config.encryption.as_ref().map(|e| e.key.as_str());
        let dk = self.config.device_key.as_str();
        let parsed = serde_json::from_slice::<BarkApiResponse>(bounded).ok();
        let raw_excerpt = if bounded.is_empty() {
            String::new()
        } else {
            sanitize_bark_error_text(&String::from_utf8_lossy(bounded), dk, enc_key)
        };

        let status_u16 = status.as_u16();
        if status_u16 == 429 {
            return Err(CoreError::new(
                ErrorCode::ProviderThrottled,
                format!("Bark endpoint rate-limited request (HTTP 429): {raw_excerpt}"),
            ));
        }
        if status_u16 == 408 || status.is_server_error() {
            let mut err = CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("Bark endpoint transient failure (HTTP {status_u16}): {raw_excerpt}"),
            );
            err.retryable = true;
            return Err(err);
        }
        if status_u16 == 401 || status_u16 == 403 {
            return Err(CoreError::new(
                ErrorCode::ProviderAccessDenied,
                format!("Bark endpoint denied request (HTTP {status_u16}): {raw_excerpt}"),
            ));
        }
        if !status.is_success() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("Bark endpoint rejected request (HTTP {status_u16}): {raw_excerpt}"),
            ));
        }

        if let Some(ref api_resp) = parsed {
            if let Some(code) = api_resp.code {
                let api_msg = api_resp
                    .message
                    .as_deref()
                    .map(|m| sanitize_bark_error_text(m, dk, enc_key));
                if code != 200 {
                    let msg_text = api_msg.unwrap_or_else(|| raw_excerpt.clone());
                    if code == 429 {
                        return Err(CoreError::new(
                            ErrorCode::ProviderThrottled,
                            format!("Bark API throttled (code {code}): {msg_text}"),
                        ));
                    }
                    if code == 401 || code == 403 {
                        return Err(CoreError::new(
                            ErrorCode::ProviderAccessDenied,
                            format!("Bark API unauthorized (code {code}): {msg_text}"),
                        ));
                    }
                    if code >= 500 {
                        let mut err = CoreError::new(
                            ErrorCode::ProviderTimeout,
                            format!("Bark API server error (code {code}): {msg_text}"),
                        );
                        err.retryable = true;
                        return Err(err);
                    }
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!("Bark API rejected push (code {code}): {msg_text}"),
                    ));
                }

                let received_at = api_resp
                    .timestamp
                    .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                    .unwrap_or_else(Utc::now);

                return Ok(NotificationReceipt {
                    accepted: true,
                    receipt_id: default_receipt_id,
                    received_at,
                    message: api_msg,
                });
            }
        }

        Ok(NotificationReceipt {
            accepted: true,
            receipt_id: default_receipt_id,
            received_at: Utc::now(),
            message: (!raw_excerpt.is_empty()).then_some(raw_excerpt),
        })
    }
}

#[async_trait]
impl NotificationChannel for BarkChannel {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Bark
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        let push_url = self.config.push_url()?;
        let body_bytes = self.serialize_push_body(message)?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

        tracing::debug!(
            target: "cp_providers::messaging::bark",
            event_id = %message.event_id,
            delivery_id = %message.delivery_id,
            level = %map_severity_to_bark_level(message.severity),
            encrypted = self.config.encryption.is_some(),
            server = %self.config.safe_server_url_for_display(),
            "sending Bark push notification"
        );

        let resp = self
            .validator
            .send_validated_request(
                Method::POST,
                &push_url,
                EgressPurpose::NotificationBark,
                headers,
                Some(body_bytes),
                &self.request_options(),
            )
            .await
            .map_err(|e| self.classify_transport_error(e))?;

        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| {
            let err = if e.is_timeout() {
                CoreError::new(
                    ErrorCode::ProviderTimeout,
                    format!("timed out reading Bark response body: {e}"),
                )
            } else {
                let mut err = CoreError::new(
                    ErrorCode::ProviderTimeout,
                    format!("failed reading Bark response body: {e}"),
                );
                err.retryable = true;
                err
            };
            self.sanitize_error(err)
        })?;

        self.classify_http_response(status, &bytes, format!("bark:{}", message.delivery_id))
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        let ping_url = self.config.ping_url()?;

        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

        tracing::debug!(
            target: "cp_providers::messaging::bark",
            server = %self.config.safe_server_url_for_display(),
            "testing Bark server connectivity"
        );

        let resp = self
            .validator
            .send_validated_request(
                Method::GET,
                &ping_url,
                EgressPurpose::NotificationBark,
                headers,
                None,
                &self.request_options(),
            )
            .await
            .map_err(|e| self.classify_transport_error(e))?;

        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| {
            let err = if e.is_timeout() {
                CoreError::new(
                    ErrorCode::ProviderTimeout,
                    format!("timed out reading Bark ping response: {e}"),
                )
            } else {
                let mut err = CoreError::new(
                    ErrorCode::ProviderTimeout,
                    format!("failed reading Bark ping response: {e}"),
                );
                err.retryable = true;
                err
            };
            self.sanitize_error(err)
        })?;

        self.classify_http_response(
            status,
            &bytes,
            format!("bark-ping:{}", Utc::now().timestamp()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cp_core::{RequestId, UserId};
    use serde_json::json;

    fn sample_msg(severity: NotificationSeverity) -> NotificationMessage {
        NotificationMessage {
            event_id: "evt_01".to_string(),
            delivery_id: "del_01".to_string(),
            dedup_key: "evt_01:bark_1".to_string(),
            timestamp: Utc::now(),
            category: "traffic".to_string(),
            severity,
            title: "Traffic threshold".to_string(),
            summary: "Instance web-1 reached 95%".to_string(),
            beneficiary_user_id: Some(UserId::new_v4()),
            resource: Some(json!({"id": "inst_1"})),
            details: json!({"percent": 95}),
            action_url: Some("https://panel.example.com/instances/inst_1".to_string()),
        }
    }

    #[test]
    fn severity_maps_to_bark_levels() {
        assert_eq!(
            map_severity_to_bark_level(NotificationSeverity::Critical),
            "critical"
        );
        assert_eq!(
            map_severity_to_bark_level(NotificationSeverity::High),
            "timeSensitive"
        );
        assert_eq!(
            map_severity_to_bark_level(NotificationSeverity::Warning),
            "active"
        );
        assert_eq!(
            map_severity_to_bark_level(NotificationSeverity::Info),
            "active"
        );
    }

    #[test]
    fn url_derivation_never_includes_device_key() {
        let mut cfg = BarkChannelConfig::with_server_url(
            "https://bark.example.com/base/",
            "secret_dk_998877",
        );
        assert_eq!(
            cfg.push_url().unwrap(),
            "https://bark.example.com/base/push"
        );
        assert_eq!(
            cfg.ping_url().unwrap(),
            "https://bark.example.com/base/ping"
        );

        cfg.server_url = "https://bark.example.com/push".to_string();
        assert_eq!(cfg.push_url().unwrap(), "https://bark.example.com/push");
        assert_eq!(cfg.ping_url().unwrap(), "https://bark.example.com/ping");

        cfg.server_url = "https://api.day.app/secret_dk_998877".to_string();
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationError);
        assert!(!format!("{err:?}").contains("secret_dk_998877"));
    }

    #[test]
    fn debug_and_error_redaction_never_leaks_keys() {
        let mut cfg = BarkChannelConfig::new("my_super_secret_device_key_42");
        cfg.encryption = Some(BarkEncryptionConfig {
            algorithm: BarkEncryptionAlgorithm::Aes256Cbc,
            key: Zeroizing::new("12345678901234567890123456789012".to_string()),
            iv: Some(Zeroizing::new("1234567890123456".to_string())),
        });
        let dbg_cfg = format!("{cfg:?}");
        assert!(!dbg_cfg.contains("my_super_secret_device_key_42"));
        assert!(!dbg_cfg.contains("12345678901234567890123456789012"));
        assert!(!dbg_cfg.contains("1234567890123456"));
        assert!(dbg_cfg.contains("****y_42"));

        let channel = BarkChannel::with_default_validator(cfg).unwrap();
        let dbg_ch = format!("{channel:?}");
        assert!(!dbg_ch.contains("my_super_secret_device_key_42"));

        let payload =
            build_bark_push_payload(channel.config(), &sample_msg(NotificationSeverity::High));
        let dbg_payload = format!("{payload:?}");
        assert!(!dbg_payload.contains("my_super_secret_device_key_42"));
        assert_eq!(payload.level, "timeSensitive");

        let _ = RequestId::new();
    }

    #[test]
    fn aes_cbc_and_gcm_round_trip() {
        let plaintext = br#"{"title":"Alert","body":"High CPU","level":"critical"}"#;

        for (alg, key, iv) in [
            (
                BarkEncryptionAlgorithm::Aes128Cbc,
                "0123456789abcdef",
                Some("fedcba9876543210"),
            ),
            (
                BarkEncryptionAlgorithm::Aes192Cbc,
                "0123456789abcdef01234567",
                None,
            ),
            (
                BarkEncryptionAlgorithm::Aes256Cbc,
                "0123456789abcdef0123456789abcdef",
                None,
            ),
            (
                BarkEncryptionAlgorithm::Aes128Gcm,
                "0123456789abcdef",
                Some("nonce12bytes"),
            ),
            (
                BarkEncryptionAlgorithm::Aes256Gcm,
                "0123456789abcdef0123456789abcdef",
                None,
            ),
        ] {
            let enc = BarkEncryptionConfig {
                algorithm: alg,
                key: Zeroizing::new(key.to_string()),
                iv: iv.map(|s| Zeroizing::new(s.to_string())),
            };
            let (ct, used_iv) = encrypt_bark_payload(&enc, plaintext).unwrap();
            assert_eq!(used_iv.len(), alg.iv_len());
            let dec = decrypt_bark_payload(&enc, &ct, &used_iv).unwrap();
            assert_eq!(dec, plaintext);
        }
    }
}
