//! Task C01: Identity, Bootstrap token, first-admin race & last-admin protection,
//! Argon2id, mandatory admin MFA, TOTP/Passkey, recovery codes, sessions & CSRF.

pub mod crypto;
pub mod service;
pub mod types;

pub use service::{
    AuditActionParams, BootstrapCliHelper, IdentityService, SessionRevocationHub, SystemClock,
    DEFAULT_BOOTSTRAP_TTL_SECS, DEFAULT_INVITE_TTL_HOURS, DEFAULT_PASSWORD_RESET_TTL_SECS,
    REAUTH_WINDOW_SECS,
};
pub use types::*;
pub use zeroize::Zeroizing;

use cp_core::CoreResult;

pub fn identity_module_ready() -> CoreResult<()> {
    Ok(())
}

pub fn _identity_deps_marker(
    _role: cp_db::db::DbRole,
    _cipher: &cp_providers::secrets::AesGcmSecretCipher,
    _totp: Option<&totp_rs::Totp>,
    _webauthn: Option<&webauthn_rs::Webauthn>,
) {
}
