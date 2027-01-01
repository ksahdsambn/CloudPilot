//! Task B05: Master key file loading, AES-256-GCM encryption with AAD object+version binding,
//! key rotation, zeroization, fail-closed security alerts, and secret redaction.

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use cp_core::{CoreError, CoreResult, EncryptedPayload, ErrorCode, SecretCipher};
use rand::{rngs::SysRng, TryRng};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Length of an AES-256 master key in bytes (256 bits).
pub const MASTER_KEY_LEN: usize = 32;

/// Length of an AES-GCM nonce in bytes (96 bits).
pub const AES_GCM_NONCE_LEN: usize = 12;

/// Length of an AES-GCM authentication tag in bytes (128 bits).
pub const AES_GCM_TAG_LEN: usize = 16;

/// Canonical Docker secret filename for primary master key (version 1).
pub const DEFAULT_MASTER_KEY_FILE: &str = "master_key";

/// Canonical Docker secret filenames initialized by `init_secrets_dir_idempotent`.
pub const DEFAULT_DB_PASSWORD_FILE: &str = "db_password";
pub const DEFAULT_BACKUP_KEY_FILE: &str = "backup_key";

const AAD_DOMAIN_SEPARATOR: &[u8] = b"cloudpilot.aes256gcm.v1\0";
const REDACTED_MARKER: &str = "[REDACTED]";

/// Classification of security-sensitive failures in the secrets subsystem.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SecurityAlertKind {
    KeyFileMissing,
    KeyFileUnreadable,
    KeyFileInsecurePermissions,
    KeyFileEmpty,
    KeyFileMalformed,
    InvalidKeyVersion,
    MissingKeyVersion,
    InvalidNonceLength,
    CiphertextTooShort,
    AadMismatchOrTampered,
    InvalidAadComponents,
    RngFailure,
    RotationFailed,
}

impl SecurityAlertKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyFileMissing => "key_file_missing",
            Self::KeyFileUnreadable => "key_file_unreadable",
            Self::KeyFileInsecurePermissions => "key_file_insecure_permissions",
            Self::KeyFileEmpty => "key_file_empty",
            Self::KeyFileMalformed => "key_file_malformed",
            Self::InvalidKeyVersion => "invalid_key_version",
            Self::MissingKeyVersion => "missing_key_version",
            Self::InvalidNonceLength => "invalid_nonce_length",
            Self::CiphertextTooShort => "ciphertext_too_short",
            Self::AadMismatchOrTampered => "aad_mismatch_or_tampered",
            Self::InvalidAadComponents => "invalid_aad_components",
            Self::RngFailure => "rng_failure",
            Self::RotationFailed => "rotation_failed",
        }
    }
}

/// Structured security alert emitted whenever secrets operations fail closed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SecurityAlert {
    pub kind: SecurityAlertKind,
    pub key_version: Option<i32>,
    pub message: String,
}

/// Sink notified synchronously whenever a fail-closed security alert occurs.
pub trait SecurityAlertSink: Send + Sync + fmt::Debug {
    fn record_alert(&self, alert: &SecurityAlert);
}

/// Default alert sink emitting structured `tracing::error!` security alert logs.
#[derive(Clone, Copy, Debug, Default)]
pub struct TracingSecurityAlertSink;

impl SecurityAlertSink for TracingSecurityAlertSink {
    fn record_alert(&self, alert: &SecurityAlert) {
        tracing::error!(
            target: "cloudpilot::security_alert",
            alert_kind = alert.kind.as_str(),
            key_version = ?alert.key_version,
            "SECURITY_ALERT: {}",
            alert.message
        );
    }
}

/// Thread-safe in-memory alert sink that also forwards to `TracingSecurityAlertSink`.
#[derive(Debug, Default)]
pub struct RecordingSecurityAlertSink {
    alerts: Mutex<Vec<SecurityAlert>>,
}

impl RecordingSecurityAlertSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn alerts(&self) -> Vec<SecurityAlert> {
        self.alerts
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.alerts.lock() {
            guard.clear();
        }
    }
}

impl SecurityAlertSink for RecordingSecurityAlertSink {
    fn record_alert(&self, alert: &SecurityAlert) {
        TracingSecurityAlertSink.record_alert(alert);
        if let Ok(mut guard) = self.alerts.lock() {
            guard.push(alert.clone());
        }
    }
}

/// Zeroized UTF-8 secret wrapper whose `Debug` and `Display` always emit `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedString(Zeroizing<String>);

impl RedactedString {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

impl fmt::Display for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

/// Zeroized byte secret wrapper whose `Debug` and `Display` always emit `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedBytes(Zeroizing<Vec<u8>>);

impl RedactedBytes {
    #[must_use]
    pub fn new(value: Vec<u8>) -> Self {
        Self(Zeroizing::new(value))
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for RedactedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

impl fmt::Display for RedactedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

/// Redact any secret string completely for logs, errors, and audit payloads (`LOG-01`).
#[must_use]
pub fn redact_secret(_secret: &str) -> &'static str {
    REDACTED_MARKER
}

/// Redact an optional secret string for logs and audit payloads (`LOG-01`).
#[must_use]
pub fn redact_optional_secret(secret: Option<&str>) -> &'static str {
    if secret.is_some() {
        REDACTED_MARKER
    } else {
        "[NONE]"
    }
}

/// Mask an AWS Access Key ID for UI/audit display while hiding internal entropy (`AWS-01`).
///
/// Standard 20-character keys (e.g., `AKIA` + 16 characters ending in `MPLE`) become `AKIA************MPLE`.
/// Short (`<= 8` chars) or empty values are completely redacted to `[REDACTED]`.
#[must_use]
pub fn mask_access_key_id(access_key_id: &str) -> String {
    let trimmed = access_key_id.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let len = chars.len();
    if len <= 8 {
        return REDACTED_MARKER.to_string();
    }
    if len < 12 {
        let prefix: String = chars[..2].iter().collect();
        let suffix: String = chars[len - 2..].iter().collect();
        return format!("{prefix}{}{suffix}", "*".repeat(len - 4));
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[len - 4..].iter().collect();
    format!("{prefix}{}{suffix}", "*".repeat(len - 8))
}

/// Policy controlling how Docker secret files are validated on disk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeyFilePolicy {
    /// When `true` (default), require Unix mode `0o400` or `0o600` (no group/world bits).
    pub enforce_unix_permissions: bool,
}

impl KeyFilePolicy {
    /// Strict policy requiring `0400` or `0600` Unix permissions on key files.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            enforce_unix_permissions: true,
        }
    }

    /// Relaxed policy skipping Unix file mode enforcement (for read-only host mounts that cannot chmod).
    #[must_use]
    pub const fn relaxed() -> Self {
        Self {
            enforce_unix_permissions: false,
        }
    }
}

impl Default for KeyFilePolicy {
    fn default() -> Self {
        Self::strict()
    }
}

/// A single 256-bit AES master key protected with `Zeroizing` and redacted `Debug`/`Display`.
#[derive(Clone)]
pub struct MasterKey {
    bytes: Zeroizing<[u8; MASTER_KEY_LEN]>,
}

impl MasterKey {
    /// Construct a `MasterKey` from 32 raw bytes, rejecting an all-zero key.
    pub fn from_raw_bytes(bytes: [u8; MASTER_KEY_LEN]) -> CoreResult<Self> {
        let wrapped = Zeroizing::new(bytes);
        if bool::from(wrapped.as_slice().ct_eq(&[0u8; MASTER_KEY_LEN])) {
            return Err(CoreError::new(
                ErrorCode::EncryptionError,
                "master key must not be all zeros",
            ));
        }
        Ok(Self { bytes: wrapped })
    }

    /// Generate a fresh 256-bit `MasterKey` using the OS CSPRNG (`SysRng`).
    pub fn generate() -> CoreResult<Self> {
        let mut raw = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        SysRng.try_fill_bytes(raw.as_mut()).map_err(|err| {
            CoreError::new(
                ErrorCode::EncryptionError,
                format!("OS CSPRNG failure generating master key: {err}"),
            )
        })?;
        Self::from_raw_bytes(*raw)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl fmt::Display for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

/// Versioned keyring holding 256-bit AES master keys loaded from restricted Docker secret files.
#[derive(Clone)]
pub struct MasterKeyRing {
    active_version: i32,
    keys: BTreeMap<i32, MasterKey>,
    alert_sink: Arc<dyn SecurityAlertSink>,
}

impl fmt::Debug for MasterKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let versions: Vec<i32> = self.keys.keys().copied().collect();
        f.debug_struct("MasterKeyRing")
            .field("active_version", &self.active_version)
            .field("loaded_versions", &versions)
            .finish()
    }
}

impl MasterKeyRing {
    /// Build a `MasterKeyRing` from an in-memory map/iterator of `(version, key)`.
    pub fn from_keys(
        active_version: i32,
        keys: impl IntoIterator<Item = (i32, MasterKey)>,
    ) -> CoreResult<Self> {
        let sink: Arc<dyn SecurityAlertSink> = Arc::new(TracingSecurityAlertSink);
        Self::from_keys_with_sink(active_version, keys, sink)
    }

    /// Build a `MasterKeyRing` with an explicit security alert sink.
    pub fn from_keys_with_sink(
        active_version: i32,
        keys: impl IntoIterator<Item = (i32, MasterKey)>,
        alert_sink: Arc<dyn SecurityAlertSink>,
    ) -> CoreResult<Self> {
        if active_version < 1 {
            let err = emit_alert(
                alert_sink.as_ref(),
                SecurityAlertKind::InvalidKeyVersion,
                Some(active_version),
                "active key version must be >= 1",
            );
            return Err(err);
        }

        let mut map = BTreeMap::new();
        for (version, key) in keys {
            if version < 1 {
                let err = emit_alert(
                    alert_sink.as_ref(),
                    SecurityAlertKind::InvalidKeyVersion,
                    Some(version),
                    "key version in keyring must be >= 1",
                );
                return Err(err);
            }
            if map.insert(version, key).is_some() {
                let err = emit_alert(
                    alert_sink.as_ref(),
                    SecurityAlertKind::KeyFileMalformed,
                    Some(version),
                    format!("duplicate master key version {version}"),
                );
                return Err(err);
            }
        }

        if !map.contains_key(&active_version) {
            let err = emit_alert(
                alert_sink.as_ref(),
                SecurityAlertKind::MissingKeyVersion,
                Some(active_version),
                format!("active master key version {active_version} is not present in keyring"),
            );
            return Err(err);
        }

        Ok(Self {
            active_version,
            keys: map,
            alert_sink,
        })
    }

    /// Load a single master key file as `version` (also set as `active_version`).
    pub fn from_file(
        version: i32,
        path: impl AsRef<Path>,
        policy: KeyFilePolicy,
    ) -> CoreResult<Self> {
        let sink: Arc<dyn SecurityAlertSink> = Arc::new(TracingSecurityAlertSink);
        Self::from_file_with_sink(version, path, policy, sink)
    }

    /// Load a single master key file with a custom security alert sink.
    pub fn from_file_with_sink(
        version: i32,
        path: impl AsRef<Path>,
        policy: KeyFilePolicy,
        alert_sink: Arc<dyn SecurityAlertSink>,
    ) -> CoreResult<Self> {
        let key = load_master_key_file(version, path.as_ref(), policy, alert_sink.as_ref())?;
        Self::from_keys_with_sink(version, [(version, key)], alert_sink)
    }

    /// Load multiple explicit `(version, path)` master key files and select `active_version`.
    pub fn from_versioned_files(
        active_version: i32,
        files: &[(i32, PathBuf)],
        policy: KeyFilePolicy,
    ) -> CoreResult<Self> {
        let sink: Arc<dyn SecurityAlertSink> = Arc::new(TracingSecurityAlertSink);
        Self::from_versioned_files_with_sink(active_version, files, policy, sink)
    }

    /// Load multiple explicit `(version, path)` master key files with a custom alert sink.
    pub fn from_versioned_files_with_sink(
        active_version: i32,
        files: &[(i32, PathBuf)],
        policy: KeyFilePolicy,
        alert_sink: Arc<dyn SecurityAlertSink>,
    ) -> CoreResult<Self> {
        if files.is_empty() {
            return Err(emit_alert(
                alert_sink.as_ref(),
                SecurityAlertKind::KeyFileMissing,
                Some(active_version),
                "no master key files configured",
            ));
        }
        let mut loaded = Vec::with_capacity(files.len());
        for (version, path) in files {
            let key = load_master_key_file(*version, path, policy, alert_sink.as_ref())?;
            loaded.push((*version, key));
        }
        Self::from_keys_with_sink(active_version, loaded, alert_sink)
    }

    /// Discover and load versioned master keys from a Docker secrets directory (e.g. `/run/secrets`).
    ///
    /// Recognized filenames:
    /// - `master_key` -> version 1
    /// - `master_key_v<N>`, `master_key.v<N>`, or `master_key_<N>` -> version `<N>` (`N >= 1`)
    ///
    /// Unrelated files (such as `db_password` or `backup_key`) are ignored.
    /// If `active_version` is `None`, the highest loaded version is selected as active.
    pub fn from_secrets_dir(
        dir: impl AsRef<Path>,
        active_version: Option<i32>,
        policy: KeyFilePolicy,
    ) -> CoreResult<Self> {
        let sink: Arc<dyn SecurityAlertSink> = Arc::new(TracingSecurityAlertSink);
        Self::from_secrets_dir_with_sink(dir, active_version, policy, sink)
    }

    /// Discover and load versioned master keys from a Docker secrets directory with an alert sink.
    pub fn from_secrets_dir_with_sink(
        dir: impl AsRef<Path>,
        active_version: Option<i32>,
        policy: KeyFilePolicy,
        alert_sink: Arc<dyn SecurityAlertSink>,
    ) -> CoreResult<Self> {
        let dir_path = dir.as_ref();
        let entries = fs::read_dir(dir_path).map_err(|err| {
            let kind = if err.kind() == std::io::ErrorKind::NotFound {
                SecurityAlertKind::KeyFileMissing
            } else {
                SecurityAlertKind::KeyFileUnreadable
            };
            emit_alert(
                alert_sink.as_ref(),
                kind,
                active_version,
                format!(
                    "unable to read secrets directory {}: {err}",
                    dir_path.display()
                ),
            )
        })?;

        let mut discovered: Vec<(i32, PathBuf)> = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                emit_alert(
                    alert_sink.as_ref(),
                    SecurityAlertKind::KeyFileUnreadable,
                    active_version,
                    format!(
                        "error iterating secrets directory {}: {err}",
                        dir_path.display()
                    ),
                )
            })?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if let Some(version) = parse_master_key_filename(name_str, alert_sink.as_ref())? {
                discovered.push((version, entry.path()));
            }
        }

        if discovered.is_empty() {
            return Err(emit_alert(
                alert_sink.as_ref(),
                SecurityAlertKind::KeyFileMissing,
                active_version,
                format!("no master key files found in {}", dir_path.display()),
            ));
        }

        discovered.sort_by_key(|(v, _)| *v);
        let chosen_active = match active_version {
            Some(v) => v,
            None => discovered.last().map(|(v, _)| *v).ok_or_else(|| {
                emit_alert(
                    alert_sink.as_ref(),
                    SecurityAlertKind::KeyFileMissing,
                    None,
                    "no master key versions available",
                )
            })?,
        };

        Self::from_versioned_files_with_sink(chosen_active, &discovered, policy, alert_sink)
    }

    /// Load an additional master key file into this keyring.
    pub fn load_key_file(
        &mut self,
        version: i32,
        path: impl AsRef<Path>,
        policy: KeyFilePolicy,
    ) -> CoreResult<()> {
        let key = load_master_key_file(version, path.as_ref(), policy, self.alert_sink.as_ref())?;
        if self.keys.contains_key(&version) {
            return Err(emit_alert(
                self.alert_sink.as_ref(),
                SecurityAlertKind::KeyFileMalformed,
                Some(version),
                format!("master key version {version} already loaded"),
            ));
        }
        self.keys.insert(version, key);
        Ok(())
    }

    /// Switch the active encryption key version to an already-loaded version.
    pub fn set_active_version(&mut self, version: i32) -> CoreResult<()> {
        if version < 1 {
            return Err(emit_alert(
                self.alert_sink.as_ref(),
                SecurityAlertKind::InvalidKeyVersion,
                Some(version),
                "active key version must be >= 1",
            ));
        }
        if !self.keys.contains_key(&version) {
            return Err(emit_alert(
                self.alert_sink.as_ref(),
                SecurityAlertKind::MissingKeyVersion,
                Some(version),
                format!("cannot activate missing master key version {version}"),
            ));
        }
        self.active_version = version;
        Ok(())
    }

    /// Attach a custom security alert sink.
    #[must_use]
    pub fn with_alert_sink(mut self, sink: Arc<dyn SecurityAlertSink>) -> Self {
        self.alert_sink = sink;
        self
    }

    #[must_use]
    pub fn active_version(&self) -> i32 {
        self.active_version
    }

    #[must_use]
    pub fn versions(&self) -> Vec<i32> {
        self.keys.keys().copied().collect()
    }

    #[must_use]
    pub fn contains_version(&self, version: i32) -> bool {
        self.keys.contains_key(&version)
    }

    #[must_use]
    pub fn get_key(&self, version: i32) -> Option<&MasterKey> {
        self.keys.get(&version)
    }
}

/// Summary returned by [`init_secrets_dir_idempotent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretsInitOutcome {
    pub created_files: Vec<String>,
    pub preserved_files: Vec<String>,
}

/// Idempotently initialize `master_key`, `db_password`, and `backup_key` in `dir` with mode `0600`.
///
/// Existing secret files are NEVER overwritten (`OPS-01`).
pub fn init_secrets_dir_idempotent(dir: impl AsRef<Path>) -> CoreResult<SecretsInitOutcome> {
    let dir_path = dir.as_ref();
    fs::create_dir_all(dir_path).map_err(|err| {
        CoreError::new(
            ErrorCode::EncryptionError,
            format!(
                "failed to create secrets directory {}: {err}",
                dir_path.display()
            ),
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir_path, fs::Permissions::from_mode(0o700)).map_err(|err| {
            CoreError::new(
                ErrorCode::EncryptionError,
                format!(
                    "failed to set 0700 permissions on {}: {err}",
                    dir_path.display()
                ),
            )
        })?;
    }

    let targets = [
        (DEFAULT_MASTER_KEY_FILE, true),
        (DEFAULT_DB_PASSWORD_FILE, false),
        (DEFAULT_BACKUP_KEY_FILE, true),
    ];

    let mut created_files = Vec::new();
    let mut preserved_files = Vec::new();

    for (name, is_hex_key) in targets {
        let path = dir_path.join(name);
        if path.exists() {
            preserved_files.push(name.to_string());
            continue;
        }

        let mut random_bytes = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        SysRng
            .try_fill_bytes(random_bytes.as_mut())
            .map_err(|err| {
                CoreError::new(
                    ErrorCode::EncryptionError,
                    format!("OS CSPRNG failure initializing secret {name}: {err}"),
                )
            })?;

        let content = if is_hex_key {
            Zeroizing::new(format!("{}\n", hex::encode(*random_bytes)))
        } else {
            Zeroizing::new(format!("{}\n", URL_SAFE_NO_PAD.encode(*random_bytes)))
        };

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = match opts.open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                preserved_files.push(name.to_string());
                continue;
            }
            Err(err) => {
                return Err(CoreError::new(
                    ErrorCode::EncryptionError,
                    format!("failed to create secret file {}: {err}", path.display()),
                ));
            }
        };

        file.write_all(content.as_bytes()).map_err(|err| {
            CoreError::new(
                ErrorCode::EncryptionError,
                format!("failed to write secret file {}: {err}", path.display()),
            )
        })?;
        file.sync_all().map_err(|err| {
            CoreError::new(
                ErrorCode::EncryptionError,
                format!("failed to sync secret file {}: {err}", path.display()),
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|err| {
                CoreError::new(
                    ErrorCode::EncryptionError,
                    format!(
                        "failed to enforce 0600 permissions on {}: {err}",
                        path.display()
                    ),
                )
            })?;
        }

        created_files.push(name.to_string());
    }

    Ok(SecretsInitOutcome {
        created_files,
        preserved_files,
    })
}

/// AES-256-GCM implementation of [`SecretCipher`] backed by a versioned [`MasterKeyRing`].
#[derive(Clone)]
pub struct AesGcmSecretCipher {
    key_ring: MasterKeyRing,
    alert_sink: Arc<dyn SecurityAlertSink>,
    alert_count: Arc<AtomicU64>,
}

impl fmt::Debug for AesGcmSecretCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcmSecretCipher")
            .field("active_version", &self.key_ring.active_version())
            .field("loaded_versions", &self.key_ring.versions())
            .field("alert_count", &self.alert_count())
            .finish()
    }
}

impl AesGcmSecretCipher {
    /// Construct a cipher backed by `key_ring`. Fails closed if the active key is missing.
    pub fn new(key_ring: MasterKeyRing) -> CoreResult<Self> {
        let alert_sink = Arc::clone(&key_ring.alert_sink);
        Self::with_ring_and_sink(key_ring, alert_sink)
    }

    /// Construct a cipher backed by `key_ring` and a custom [`SecurityAlertSink`].
    pub fn with_alert_sink(
        key_ring: MasterKeyRing,
        alert_sink: Arc<dyn SecurityAlertSink>,
    ) -> CoreResult<Self> {
        Self::with_ring_and_sink(key_ring, alert_sink)
    }

    fn with_ring_and_sink(
        key_ring: MasterKeyRing,
        alert_sink: Arc<dyn SecurityAlertSink>,
    ) -> CoreResult<Self> {
        let active = key_ring.active_version();
        if active < 1 || key_ring.get_key(active).is_none() {
            return Err(emit_alert(
                alert_sink.as_ref(),
                SecurityAlertKind::MissingKeyVersion,
                Some(active),
                format!(
                    "cannot initialize AesGcmSecretCipher: active key version {active} missing"
                ),
            ));
        }
        Ok(Self {
            key_ring,
            alert_sink,
            alert_count: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Return the total number of fail-closed security alerts recorded by this cipher instance.
    #[must_use]
    pub fn alert_count(&self) -> u64 {
        self.alert_count.load(Ordering::Relaxed)
    }

    /// Access the underlying versioned keyring metadata.
    #[must_use]
    pub fn key_ring(&self) -> &MasterKeyRing {
        &self.key_ring
    }

    /// Construct canonical AAD bytes of the form `object_type:object_id:key_version`.
    ///
    /// Rejects empty parts, `key_version < 1`, and `:` / `\0` delimiters to prevent AAD ambiguity.
    pub fn build_aad(object_type: &str, object_id: &str, key_version: i32) -> CoreResult<Vec<u8>> {
        if object_type.is_empty()
            || object_id.is_empty()
            || object_type.contains(':')
            || object_id.contains(':')
            || object_type.contains('\0')
            || object_id.contains('\0')
        {
            return Err(CoreError::new(
                ErrorCode::EncryptionError,
                "invalid AAD components: object_type and object_id must be non-empty and free of ':' or NUL",
            ));
        }
        if key_version < 1 {
            return Err(CoreError::new(
                ErrorCode::EncryptionError,
                "invalid AAD key_version: must be >= 1",
            ));
        }
        Ok(format!("{object_type}:{object_id}:{key_version}").into_bytes())
    }

    /// Encrypt `plaintext` bound to `object_type`, `object_id`, and `self.current_key_version()`.
    pub fn encrypt_for_object(
        &self,
        object_type: &str,
        object_id: &str,
        plaintext: &[u8],
    ) -> CoreResult<EncryptedPayload> {
        let version = self.current_key_version();
        let aad = Self::build_aad(object_type, object_id, version).map_err(|err| {
            self.record_alert(
                SecurityAlertKind::InvalidAadComponents,
                Some(version),
                err.message.clone(),
            )
        })?;
        self.encrypt(&aad, plaintext)
    }

    /// Decrypt `payload` verifying binding to `object_type`, `object_id`, and `payload.key_version`.
    pub fn decrypt_for_object(
        &self,
        object_type: &str,
        object_id: &str,
        payload: &EncryptedPayload,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        let aad = Self::build_aad(object_type, object_id, payload.key_version).map_err(|err| {
            self.record_alert(
                SecurityAlertKind::InvalidAadComponents,
                Some(payload.key_version),
                err.message.clone(),
            )
        })?;
        self.decrypt(&aad, payload)
    }

    /// Rotate an encrypted payload from its `payload.key_version` to `self.current_key_version()`.
    ///
    /// Decrypts using `object_type:object_id:{old_version}`, immediately zeroizes plaintext on drop,
    /// and re-encrypts with `active_version` and a fresh cryptographic 96-bit nonce.
    pub fn rotate_ciphertext(
        &self,
        object_type: &str,
        object_id: &str,
        payload: &EncryptedPayload,
    ) -> CoreResult<EncryptedPayload> {
        let plaintext = self.decrypt_for_object(object_type, object_id, payload)?;
        self.encrypt_for_object(object_type, object_id, plaintext.as_slice())
    }

    /// Rotate an encrypted payload created with raw `SecretCipher::encrypt(aad, plaintext)`.
    pub fn rotate_ciphertext_with_aad(
        &self,
        aad: &[u8],
        payload: &EncryptedPayload,
    ) -> CoreResult<EncryptedPayload> {
        let plaintext = self.decrypt(aad, payload)?;
        self.encrypt(aad, plaintext.as_slice())
    }

    fn record_alert(
        &self,
        kind: SecurityAlertKind,
        key_version: Option<i32>,
        message: impl Into<String>,
    ) -> CoreError {
        self.alert_count.fetch_add(1, Ordering::Relaxed);
        emit_alert(self.alert_sink.as_ref(), kind, key_version, message)
    }
}

impl SecretCipher for AesGcmSecretCipher {
    fn current_key_version(&self) -> i32 {
        self.key_ring.active_version()
    }

    fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> CoreResult<EncryptedPayload> {
        let key_version = self.key_ring.active_version();
        let Some(master_key) = self.key_ring.get_key(key_version) else {
            return Err(self.record_alert(
                SecurityAlertKind::MissingKeyVersion,
                Some(key_version),
                format!("active master key version {key_version} is missing"),
            ));
        };

        let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
        if let Err(err) = SysRng.try_fill_bytes(&mut nonce_bytes) {
            nonce_bytes.zeroize();
            return Err(self.record_alert(
                SecurityAlertKind::RngFailure,
                Some(key_version),
                format!("failed to generate 96-bit nonce from OS CSPRNG: {err}"),
            ));
        }

        let cipher = Aes256Gcm::new_from_slice(master_key.as_bytes()).map_err(|_| {
            self.record_alert(
                SecurityAlertKind::KeyFileMalformed,
                Some(key_version),
                "failed to initialize AES-256-GCM cipher from master key",
            )
        })?;

        let effective_aad = build_effective_aad(aad, key_version);
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &effective_aad,
                },
            )
            .map_err(|_| {
                self.record_alert(
                    SecurityAlertKind::AadMismatchOrTampered,
                    Some(key_version),
                    "AES-256-GCM encryption failed",
                )
            })?;

        Ok(EncryptedPayload {
            key_version,
            nonce: nonce_bytes.to_vec(),
            ciphertext,
        })
    }

    fn decrypt(&self, aad: &[u8], payload: &EncryptedPayload) -> CoreResult<Zeroizing<Vec<u8>>> {
        if payload.key_version < 1 {
            return Err(self.record_alert(
                SecurityAlertKind::InvalidKeyVersion,
                Some(payload.key_version),
                "encrypted payload key_version must be >= 1",
            ));
        }

        let Some(master_key) = self.key_ring.get_key(payload.key_version) else {
            return Err(self.record_alert(
                SecurityAlertKind::MissingKeyVersion,
                Some(payload.key_version),
                format!(
                    "master key version {} is missing from keyring; failing closed",
                    payload.key_version
                ),
            ));
        };

        if payload.nonce.len() != AES_GCM_NONCE_LEN {
            return Err(self.record_alert(
                SecurityAlertKind::InvalidNonceLength,
                Some(payload.key_version),
                format!(
                    "invalid AES-GCM nonce length: expected {AES_GCM_NONCE_LEN}, got {}",
                    payload.nonce.len()
                ),
            ));
        }

        if payload.ciphertext.len() < AES_GCM_TAG_LEN {
            return Err(self.record_alert(
                SecurityAlertKind::CiphertextTooShort,
                Some(payload.key_version),
                format!(
                    "ciphertext shorter than {AES_GCM_TAG_LEN}-byte AES-GCM authentication tag"
                ),
            ));
        }

        let cipher = Aes256Gcm::new_from_slice(master_key.as_bytes()).map_err(|_| {
            self.record_alert(
                SecurityAlertKind::KeyFileMalformed,
                Some(payload.key_version),
                "failed to initialize AES-256-GCM cipher from master key",
            )
        })?;

        let mut nonce_arr = [0u8; AES_GCM_NONCE_LEN];
        nonce_arr.copy_from_slice(&payload.nonce);
        let nonce = Nonce::from(nonce_arr);
        let effective_aad = build_effective_aad(aad, payload.key_version);

        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &payload.ciphertext,
                    aad: &effective_aad,
                },
            )
            .map_err(|_| {
                self.record_alert(
                    SecurityAlertKind::AadMismatchOrTampered,
                    Some(payload.key_version),
                    "AES-256-GCM authentication failed (AAD mismatch, key mismatch, or tampered ciphertext)",
                )
            })?;

        Ok(Zeroizing::new(plaintext))
    }
}

fn build_effective_aad(aad: &[u8], key_version: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(AAD_DOMAIN_SEPARATOR.len() + 4 + 8 + aad.len());
    out.extend_from_slice(AAD_DOMAIN_SEPARATOR);
    out.extend_from_slice(&key_version.to_be_bytes());
    out.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    out.extend_from_slice(aad);
    out
}

fn emit_alert(
    sink: &dyn SecurityAlertSink,
    kind: SecurityAlertKind,
    key_version: Option<i32>,
    message: impl Into<String>,
) -> CoreError {
    let msg = message.into();
    let alert = SecurityAlert {
        kind,
        key_version,
        message: msg.clone(),
    };
    sink.record_alert(&alert);
    CoreError::new(ErrorCode::EncryptionError, msg)
}

fn parse_master_key_filename(
    name: &str,
    alert_sink: &dyn SecurityAlertSink,
) -> CoreResult<Option<i32>> {
    if name == DEFAULT_MASTER_KEY_FILE {
        return Ok(Some(1));
    }

    let suffix = if let Some(s) = name.strip_prefix("master_key_v") {
        Some(s)
    } else if let Some(s) = name.strip_prefix("master_key.v") {
        Some(s)
    } else {
        name.strip_prefix("master_key_")
    };

    let Some(ver_str) = suffix else {
        return Ok(None);
    };

    let version: i32 = ver_str.parse().map_err(|_| {
        emit_alert(
            alert_sink,
            SecurityAlertKind::KeyFileMalformed,
            None,
            format!("invalid version suffix in master key filename: {name}"),
        )
    })?;
    if version < 1 {
        return Err(emit_alert(
            alert_sink,
            SecurityAlertKind::InvalidKeyVersion,
            Some(version),
            format!("master key filename version must be >= 1: {name}"),
        ));
    }
    Ok(Some(version))
}

fn load_master_key_file(
    version: i32,
    path: &Path,
    policy: KeyFilePolicy,
    alert_sink: &dyn SecurityAlertSink,
) -> CoreResult<MasterKey> {
    if version < 1 {
        return Err(emit_alert(
            alert_sink,
            SecurityAlertKind::InvalidKeyVersion,
            Some(version),
            "master key version must be >= 1",
        ));
    }

    let metadata = fs::metadata(path).map_err(|err| {
        let kind = if err.kind() == std::io::ErrorKind::NotFound {
            SecurityAlertKind::KeyFileMissing
        } else {
            SecurityAlertKind::KeyFileUnreadable
        };
        emit_alert(
            alert_sink,
            kind,
            Some(version),
            format!("cannot stat master key file {}: {err}", path.display()),
        )
    })?;

    if !metadata.is_file() {
        return Err(emit_alert(
            alert_sink,
            SecurityAlertKind::KeyFileMalformed,
            Some(version),
            format!("master key path {} is not a regular file", path.display()),
        ));
    }

    #[cfg(unix)]
    if policy.enforce_unix_permissions {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o400 && mode != 0o600 {
            return Err(emit_alert(
                alert_sink,
                SecurityAlertKind::KeyFileInsecurePermissions,
                Some(version),
                format!(
                    "insecure permissions {mode:#05o} on master key file {}; expected 0400 or 0600",
                    path.display()
                ),
            ));
        }
    }

    let raw_bytes = Zeroizing::new(fs::read(path).map_err(|err| {
        let kind = if err.kind() == std::io::ErrorKind::NotFound {
            SecurityAlertKind::KeyFileMissing
        } else {
            SecurityAlertKind::KeyFileUnreadable
        };
        emit_alert(
            alert_sink,
            kind,
            Some(version),
            format!("unable to read master key file {}: {err}", path.display()),
        )
    })?);

    if raw_bytes.is_empty() {
        return Err(emit_alert(
            alert_sink,
            SecurityAlertKind::KeyFileEmpty,
            Some(version),
            format!("master key file {} is empty", path.display()),
        ));
    }

    parse_master_key_material(&raw_bytes, version, path, alert_sink)
}

fn parse_master_key_material(
    raw_bytes: &[u8],
    version: i32,
    path: &Path,
    alert_sink: &dyn SecurityAlertSink,
) -> CoreResult<MasterKey> {
    if raw_bytes.len() == MASTER_KEY_LEN {
        let mut key_arr = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        key_arr.copy_from_slice(raw_bytes);
        return MasterKey::from_raw_bytes(*key_arr).map_err(|err| {
            emit_alert(
                alert_sink,
                SecurityAlertKind::KeyFileMalformed,
                Some(version),
                format!("invalid master key in {}: {}", path.display(), err.message),
            )
        });
    }

    let text = std::str::from_utf8(raw_bytes).map_err(|_| {
        emit_alert(
            alert_sink,
            SecurityAlertKind::KeyFileMalformed,
            Some(version),
            format!(
                "master key file {} has invalid length {} and is not valid UTF-8",
                path.display(),
                raw_bytes.len()
            ),
        )
    })?;

    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(emit_alert(
            alert_sink,
            SecurityAlertKind::KeyFileEmpty,
            Some(version),
            format!(
                "master key file {} contains only whitespace",
                path.display()
            ),
        ));
    }

    if trimmed.len() == MASTER_KEY_LEN * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let decoded = Zeroizing::new(hex::decode(trimmed).map_err(|_| {
            emit_alert(
                alert_sink,
                SecurityAlertKind::KeyFileMalformed,
                Some(version),
                format!("invalid hex master key in {}", path.display()),
            )
        })?);
        if decoded.len() == MASTER_KEY_LEN {
            let mut key_arr = Zeroizing::new([0u8; MASTER_KEY_LEN]);
            key_arr.copy_from_slice(&decoded);
            return MasterKey::from_raw_bytes(*key_arr).map_err(|err| {
                emit_alert(
                    alert_sink,
                    SecurityAlertKind::KeyFileMalformed,
                    Some(version),
                    format!("invalid master key in {}: {}", path.display(), err.message),
                )
            });
        }
    }

    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(decoded_raw) = engine.decode(trimmed) {
            let decoded = Zeroizing::new(decoded_raw);
            if decoded.len() == MASTER_KEY_LEN {
                let mut key_arr = Zeroizing::new([0u8; MASTER_KEY_LEN]);
                key_arr.copy_from_slice(&decoded);
                return MasterKey::from_raw_bytes(*key_arr).map_err(|err| {
                    emit_alert(
                        alert_sink,
                        SecurityAlertKind::KeyFileMalformed,
                        Some(version),
                        format!("invalid master key in {}: {}", path.display(), err.message),
                    )
                });
            }
        }
    }

    Err(emit_alert(
        alert_sink,
        SecurityAlertKind::KeyFileMalformed,
        Some(version),
        format!(
            "malformed master key in {}: expected 32 raw bytes, 64 hex chars, or base64-encoded 256-bit key",
            path.display()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cloudpilot-b05-unit-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn unit_encrypt_decrypt_roundtrip_and_unique_nonces() {
        let key = MasterKey::generate().expect("generate key");
        let ring = MasterKeyRing::from_keys(1, [(1, key)]).expect("ring");
        let cipher = AesGcmSecretCipher::new(ring).expect("cipher");

        let p1 = cipher
            .encrypt_for_object("cloud_credential", "cred_01", b"super-secret-value")
            .expect("encrypt 1");
        let p2 = cipher
            .encrypt_for_object("cloud_credential", "cred_01", b"super-secret-value")
            .expect("encrypt 2");

        assert_eq!(p1.key_version, 1);
        assert_eq!(p1.nonce.len(), AES_GCM_NONCE_LEN);
        assert_ne!(p1.nonce, p2.nonce);
        assert_ne!(p1.ciphertext, p2.ciphertext);

        let d1 = cipher
            .decrypt_for_object("cloud_credential", "cred_01", &p1)
            .expect("decrypt 1");
        assert_eq!(d1.as_slice(), b"super-secret-value");
    }

    #[test]
    fn unit_redaction_and_masking() {
        assert_eq!(
            redact_secret("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            "[REDACTED]"
        );
        assert_eq!(redact_optional_secret(Some("tok")), "[REDACTED]");
        assert_eq!(redact_optional_secret(None), "[NONE]");
        assert_eq!(
            mask_access_key_id(&["AKIA", "IOSFODNN7EXAMPLE"].concat()),
            "AKIA************MPLE"
        );
        assert_eq!(mask_access_key_id("short"), "[REDACTED]");
        assert_eq!(mask_access_key_id(""), "[REDACTED]");

        let wrapped = RedactedString::new("top-secret-password");
        assert_eq!(format!("{wrapped:?}"), "[REDACTED]");
        assert_eq!(format!("{wrapped}"), "[REDACTED]");
    }

    #[test]
    fn unit_rejects_all_zero_key() {
        assert!(MasterKey::from_raw_bytes([0u8; 32]).is_err());
    }

    #[test]
    fn unit_init_secrets_dir_is_idempotent() {
        let dir = unique_temp_dir("init-idem");
        let first = init_secrets_dir_idempotent(&dir).expect("first init");
        assert_eq!(first.created_files.len(), 3);
        assert!(first.preserved_files.is_empty());

        let original_master = fs::read(dir.join(DEFAULT_MASTER_KEY_FILE)).expect("read master_key");
        let second = init_secrets_dir_idempotent(&dir).expect("second init");
        assert!(second.created_files.is_empty());
        assert_eq!(second.preserved_files.len(), 3);
        assert_eq!(
            fs::read(dir.join(DEFAULT_MASTER_KEY_FILE)).expect("read master_key again"),
            original_master
        );

        let ring = MasterKeyRing::from_secrets_dir(&dir, None, KeyFilePolicy::strict())
            .expect("load generated master_key");
        assert_eq!(ring.active_version(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
