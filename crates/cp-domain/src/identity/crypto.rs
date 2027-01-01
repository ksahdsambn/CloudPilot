use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Argon2,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use cp_core::{
    CoreError, CoreResult, EncryptedPayload, ErrorCode, SecretCipher, SessionId, UserId,
};
use hmac::{Hmac, KeyInit, Mac};
use rand::{rngs::SysRng, TryRng};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, Builder as TotpBuilder, Secret as TotpSecret, Totp};
use uuid::Uuid;
use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

static DUMMY_ARGON2_HASH: OnceLock<String> = OnceLock::new();

fn dummy_argon2_hash() -> &'static str {
    DUMMY_ARGON2_HASH.get_or_init(|| {
        Argon2::default()
            .hash_password(b"cloudpilot-constant-time-dummy-password-v1")
            .expect("dummy argon2id hash")
            .to_string()
    })
}

pub fn random_bytes(len: usize) -> CoreResult<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(vec![0u8; len]);
    SysRng.try_fill_bytes(buf.as_mut()).map_err(|err| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("OS CSPRNG failure: {err}"),
        )
    })?;
    Ok(buf)
}

pub fn generate_prefixed_token(prefix: &str) -> CoreResult<Zeroizing<String>> {
    let bytes = random_bytes(32)?;
    let encoded = URL_SAFE_NO_PAD.encode(bytes.as_slice());
    Ok(Zeroizing::new(format!("{prefix}{encoded}")))
}

#[must_use]
pub fn sha256_bytes(input: &[u8]) -> Vec<u8> {
    Sha256::digest(input).to_vec()
}

#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

pub fn hash_password_argon2id(password: &str) -> CoreResult<String> {
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|err| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("password hashing failed: {err}"),
            )
        })?;
    Ok(hash.to_string())
}

#[must_use]
pub fn verify_password_argon2id(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn dummy_verify_password_argon2id(password: &str) {
    let _ = verify_password_argon2id(password, dummy_argon2_hash());
}

pub async fn hash_password_argon2id_async(password: String) -> CoreResult<String> {
    tokio::task::spawn_blocking(move || hash_password_argon2id(&password))
        .await
        .map_err(|err| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("password hash task failed: {err}"),
            )
        })?
}

pub async fn verify_password_argon2id_async(
    password: String,
    phc_hash: String,
) -> CoreResult<bool> {
    tokio::task::spawn_blocking(move || verify_password_argon2id(&password, &phc_hash))
        .await
        .map_err(|err| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("password verify task failed: {err}"),
            )
        })
}

pub async fn dummy_verify_password_argon2id_async(password: String) {
    let _ = tokio::task::spawn_blocking(move || dummy_verify_password_argon2id(&password)).await;
}

pub fn derive_csrf_token(
    hmac_key: &[u8],
    session_id: SessionId,
    session_token_hash: &[u8],
) -> CoreResult<Zeroizing<String>> {
    let mut mac = HmacSha256::new_from_slice(hmac_key).map_err(|err| {
        CoreError::new(
            ErrorCode::EncryptionError,
            format!("invalid CSRF HMAC key: {err}"),
        )
    })?;
    mac.update(b"cp_csrf_v1:");
    mac.update(session_id.0.as_bytes());
    mac.update(session_token_hash);
    let tag = mac.finalize().into_bytes();
    Ok(Zeroizing::new(hex::encode(tag)))
}

pub fn sign_totp_setup_token(
    hmac_key: &[u8],
    user_id: UserId,
    totp_row_id: Uuid,
    expires_at: DateTime<Utc>,
) -> CoreResult<String> {
    let payload = format!("{}:{}:{}", user_id.0, totp_row_id, expires_at.timestamp());
    let mut mac = HmacSha256::new_from_slice(hmac_key).map_err(|err| {
        CoreError::new(
            ErrorCode::EncryptionError,
            format!("invalid TOTP setup HMAC key: {err}"),
        )
    })?;
    mac.update(b"cp_totp_setup_v1:");
    mac.update(payload.as_bytes());
    let tag = mac.finalize().into_bytes();
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(payload.as_bytes()),
        URL_SAFE_NO_PAD.encode(tag)
    ))
}

pub fn verify_totp_setup_token(
    hmac_key: &[u8],
    token: &str,
    expected_user_id: UserId,
    expected_totp_row_id: Uuid,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    let (payload_b64, sig_b64) = token.trim().split_once('.').ok_or_else(|| {
        CoreError::new(ErrorCode::Unauthorized, "invalid TOTP setup token format")
    })?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| CoreError::new(ErrorCode::Unauthorized, "invalid TOTP setup token"))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| CoreError::new(ErrorCode::Unauthorized, "invalid TOTP setup token"))?;

    let mut mac = HmacSha256::new_from_slice(hmac_key).map_err(|err| {
        CoreError::new(
            ErrorCode::EncryptionError,
            format!("invalid TOTP setup HMAC key: {err}"),
        )
    })?;
    mac.update(b"cp_totp_setup_v1:");
    mac.update(&payload_bytes);
    let expected_sig = mac.finalize().into_bytes();
    if !constant_time_eq(&sig_bytes, &expected_sig) {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "TOTP setup token signature mismatch",
        ));
    }

    let payload_str = std::str::from_utf8(&payload_bytes)
        .map_err(|_| CoreError::new(ErrorCode::Unauthorized, "invalid TOTP setup payload"))?;
    let parts: Vec<&str> = payload_str.split(':').collect();
    if parts.len() != 3 {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "invalid TOTP setup payload",
        ));
    }
    let uid = Uuid::parse_str(parts[0])
        .map_err(|_| CoreError::new(ErrorCode::Unauthorized, "invalid TOTP setup user"))?;
    let row_id = Uuid::parse_str(parts[1])
        .map_err(|_| CoreError::new(ErrorCode::Unauthorized, "invalid TOTP setup id"))?;
    let exp_ts = parts[2]
        .parse::<i64>()
        .map_err(|_| CoreError::new(ErrorCode::Unauthorized, "invalid TOTP setup expiry"))?;

    if uid != expected_user_id.0 || row_id != expected_totp_row_id {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "TOTP setup token does not match pending enrollment",
        ));
    }
    if now.timestamp() > exp_ts {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "TOTP setup token has expired",
        ));
    }
    Ok(())
}

pub fn generate_recovery_codes(count: usize) -> CoreResult<Vec<String>> {
    let mut codes = Vec::with_capacity(count);
    for _ in 0..count {
        let raw = random_bytes(12)?;
        let mut s = String::with_capacity(14);
        for (idx, b) in raw.iter().enumerate() {
            if idx == 4 || idx == 8 {
                s.push('-');
            }
            let ch = RECOVERY_ALPHABET[(*b as usize) % RECOVERY_ALPHABET.len()] as char;
            s.push(ch);
        }
        codes.push(s);
    }
    Ok(codes)
}

#[must_use]
pub fn hash_recovery_code(user_id: UserId, raw_code: &str) -> Vec<u8> {
    let normalized: String = raw_code
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let mut hasher = Sha256::new();
    hasher.update(b"cp_recovery_v1:");
    hasher.update(user_id.0.as_bytes());
    hasher.update(normalized.as_bytes());
    hasher.finalize().to_vec()
}

#[must_use]
pub fn totp_aad(user_id: UserId) -> Vec<u8> {
    format!("user_mfa_totp:{}", user_id.0).into_bytes()
}

fn percent_encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

pub fn build_totp_from_secret(secret_bytes: &[u8]) -> CoreResult<Totp> {
    TotpBuilder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(TotpSecret::new(secret_bytes.to_vec().into_boxed_slice()))
        .build()
        .map_err(|err| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to construct TOTP verifier: {err}"),
            )
        })
}

pub fn decode_totp_base32(base32_secret: &str) -> CoreResult<Vec<u8>> {
    TotpSecret::try_from_base32(base32_secret)
        .map(|s| s.as_bytes().to_vec())
        .map_err(|err| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid base32 TOTP secret: {err:?}"),
            )
        })
}

pub fn generate_encrypted_totp_secret(
    cipher: &dyn SecretCipher,
    user_id: UserId,
    account_name: &str,
    issuer: &str,
) -> CoreResult<(EncryptedPayload, Zeroizing<String>, String)> {
    let secret_bytes = random_bytes(20)?;
    let secret = TotpSecret::new(secret_bytes.to_vec().into_boxed_slice());
    let base32_secret = Zeroizing::new(secret.to_base32());
    let aad = totp_aad(user_id);
    let encrypted = cipher.encrypt(&aad, secret_bytes.as_slice())?;

    let enc_issuer = percent_encode_uri_component(issuer);
    let enc_account = percent_encode_uri_component(account_name);
    let uri = format!(
        "otpauth://totp/{enc_issuer}:{enc_account}?secret={}&issuer={enc_issuer}&algorithm=SHA1&digits=6&period=30",
        base32_secret.as_str()
    );

    Ok((encrypted, base32_secret, uri))
}

pub fn decrypt_totp_secret(
    cipher: &dyn SecretCipher,
    user_id: UserId,
    key_version: i32,
    nonce: &[u8],
    ciphertext: &[u8],
) -> CoreResult<Zeroizing<Vec<u8>>> {
    let payload = EncryptedPayload {
        key_version,
        nonce: nonce.to_vec(),
        ciphertext: ciphertext.to_vec(),
    };
    let aad = totp_aad(user_id);
    cipher.decrypt(&aad, &payload)
}

pub fn check_totp_code(secret_bytes: &[u8], code: &str, unix_secs: u64) -> CoreResult<Option<u64>> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let totp = build_totp_from_secret(secret_bytes)?;
    Ok(totp.check(trimmed, unix_secs))
}

pub fn build_webauthn(rp_id: &str, rp_origin: &str, rp_name: &str) -> CoreResult<Webauthn> {
    let origin = Url::parse(rp_origin).map_err(|err| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid webauthn rp_origin '{rp_origin}': {err}"),
        )
    })?;
    WebauthnBuilder::new(rp_id, &origin)
        .and_then(|b| b.rp_name(rp_name).build())
        .map_err(|err| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to initialize WebAuthn RP: {err}"),
            )
        })
}
