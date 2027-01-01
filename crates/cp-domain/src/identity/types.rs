use chrono::{DateTime, Utc};
use cp_core::{
    vectors::parse_iana_timezone, CoreError, CoreResult, ErrorCode, ErrorDetail, Role, SessionId,
    UserId, UserStatus,
};
use cp_db::repos::c01::{InviteRecord, PasskeyRecord, SessionRecord, UserRecord, UserWithMfaRow};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::net::IpAddr;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum CookieSameSite {
    Lax,
    Strict,
}

impl CookieSameSite {
    #[must_use]
    pub const fn as_header_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
        }
    }
}

#[derive(Clone, Debug)]
pub struct IdentityConfig {
    pub bootstrap_token_ttl_secs: i64,
    pub invite_ttl_hours: i64,
    pub password_reset_ttl_secs: i64,
    pub session_ttl_secs: i64,
    pub mfa_challenge_ttl_secs: i64,
    pub totp_setup_ttl_secs: i64,
    pub totp_issuer: String,
    pub rate_limit_window_secs: i64,
    pub rate_limit_max_failures: i32,
    pub rate_limit_lockout_secs: i64,
    pub webauthn_rp_id: String,
    pub webauthn_rp_origin: String,
    pub webauthn_rp_name: String,
    pub cookie_secure: bool,
    pub cookie_same_site: CookieSameSite,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            bootstrap_token_ttl_secs: 15 * 60,
            invite_ttl_hours: 24,
            password_reset_ttl_secs: 15 * 60,
            session_ttl_secs: 24 * 60 * 60,
            mfa_challenge_ttl_secs: 5 * 60,
            totp_setup_ttl_secs: 10 * 60,
            totp_issuer: "CloudPilot".to_string(),
            rate_limit_window_secs: 5 * 60,
            rate_limit_max_failures: 5,
            rate_limit_lockout_secs: 60,
            webauthn_rp_id: "localhost".to_string(),
            webauthn_rp_origin: "https://localhost".to_string(),
            webauthn_rp_name: "CloudPilot".to_string(),
            cookie_secure: true,
            cookie_same_site: CookieSameSite::Lax,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapTokenCliResult {
    pub token_id: uuid::Uuid,
    pub bootstrap_token: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
    pub ttl_seconds: i64,
}

impl fmt::Debug for BootstrapTokenCliResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapTokenCliResult")
            .field("token_id", &self.token_id)
            .field("bootstrap_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("ttl_seconds", &self.ttl_seconds)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapStatusDto {
    pub bootstrapped: bool,
    pub registration_open: bool,
    pub bootstrap_expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Deserialize)]
pub struct BootstrapRequestDto {
    pub bootstrap_token: String,
    pub username: String,
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
    pub timezone: Option<String>,
}

impl fmt::Debug for BootstrapRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapRequestDto")
            .field("bootstrap_token", &"[REDACTED]")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BootstrapResponseDto {
    pub user: UserProfileDto,
    pub requires_mfa_setup: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
}

#[derive(Clone, Debug)]
pub struct BootstrapFlowOutcome {
    pub response: BootstrapResponseDto,
    pub issued_session: Option<IssuedSessionMaterial>,
}

#[derive(Clone, Deserialize)]
pub struct LoginRequestDto {
    pub identifier: String,
    pub password: String,
}

impl fmt::Debug for LoginRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequestDto")
            .field("identifier", &self.identifier)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginStatus {
    Authenticated,
    MfaRequired,
    MfaEnrollmentRequired,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaMethod {
    Totp,
    Passkey,
    RecoveryCode,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LoginResponseDto {
    pub status: LoginStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_challenge_token: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_mfa_methods: Vec<MfaMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<UserProfileDto>,
}

impl fmt::Debug for LoginResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginResponseDto")
            .field("status", &self.status)
            .field(
                "mfa_challenge_token",
                &self.mfa_challenge_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allowed_mfa_methods", &self.allowed_mfa_methods)
            .field(
                "csrf_token",
                &self.csrf_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user", &self.user)
            .finish()
    }
}

#[derive(Clone)]
pub struct IssuedSessionMaterial {
    pub session_id: SessionId,
    pub session_token: Zeroizing<String>,
    pub csrf_token: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for IssuedSessionMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSessionMaterial")
            .field("session_id", &self.session_id)
            .field("session_token", &"[REDACTED]")
            .field("csrf_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct LoginFlowOutcome {
    pub response: LoginResponseDto,
    pub issued_session: Option<IssuedSessionMaterial>,
}

#[derive(Clone, Deserialize)]
pub struct MfaVerifyRequestDto {
    pub mfa_challenge_token: String,
    pub method: MfaVerifyMethod,
    pub code: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaVerifyMethod {
    Totp,
    RecoveryCode,
}

impl fmt::Debug for MfaVerifyRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaVerifyRequestDto")
            .field("mfa_challenge_token", &"[REDACTED]")
            .field("method", &self.method)
            .field("code", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyOptionsResponseDto {
    pub challenge_id: String,
    pub public_key_options: Value,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PasskeyVerifyRequestDto {
    pub challenge_id: String,
    pub credential: Value,
    pub label: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyItemDto {
    pub id: String,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

impl From<PasskeyRecord> for PasskeyItemDto {
    fn from(r: PasskeyRecord) -> Self {
        Self {
            id: r.id.to_string(),
            label: r.label,
            created_at: r.created_at,
            last_used_at: r.last_used_at,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TotpSetupResponseDto {
    pub secret: String,
    pub otpauth_uri: String,
    pub setup_token: String,
}

impl fmt::Debug for TotpSetupResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpSetupResponseDto")
            .field("secret", &"[REDACTED]")
            .field("otpauth_uri", &"[REDACTED]")
            .field("setup_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Deserialize)]
pub struct TotpConfirmRequestDto {
    pub setup_token: String,
    pub code: String,
}

impl fmt::Debug for TotpConfirmRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfirmRequestDto")
            .field("setup_token", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveryCodesResponseDto {
    pub codes: Vec<String>,
    pub generated_at: DateTime<Utc>,
}

impl fmt::Debug for RecoveryCodesResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCodesResponseDto")
            .field("codes_count", &self.codes.len())
            .field("generated_at", &self.generated_at)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionItemDto {
    pub id: String,
    pub ip_address: String,
    pub user_agent: Option<String>,
    pub current: bool,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}

impl SessionItemDto {
    #[must_use]
    pub fn from_record(r: SessionRecord, current_session_id: Option<SessionId>) -> Self {
        Self {
            id: r.id.0.to_string(),
            ip_address: r
                .ip_address
                .map_or_else(|| "unknown".to_string(), |ip| ip.to_string()),
            user_agent: if r.user_agent.is_empty() {
                None
            } else {
                Some(r.user_agent)
            },
            current: current_session_id == Some(r.id),
            created_at: r.created_at,
            last_seen_at: Some(r.last_seen_at),
            expires_at: r.expires_at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserProfileDto {
    pub id: String,
    pub username: String,
    pub email: String,
    pub display_name: Option<String>,
    pub role: Role,
    pub disabled: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub totp_enabled: bool,
    pub passkey_count: i64,
    pub timezone: String,
    pub locale: String,
    pub reauthenticated_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
}

impl UserProfileDto {
    #[must_use]
    pub fn from_user_record(
        user: &UserRecord,
        totp_enabled: bool,
        passkey_count: i64,
        locale: String,
        reauthenticated_until: Option<DateTime<Utc>>,
    ) -> Self {
        Self {
            id: user.id.0.to_string(),
            username: user.username.clone(),
            email: user.email.clone(),
            display_name: if user.display_name.is_empty() {
                None
            } else {
                Some(user.display_name.clone())
            },
            role: user.role,
            disabled: user.status != UserStatus::Active,
            expires_at: user.expires_at,
            totp_enabled,
            passkey_count,
            timezone: user.iana_timezone.clone(),
            locale,
            reauthenticated_until,
            created_at: user.created_at,
            csrf_token: None,
        }
    }

    #[must_use]
    pub fn from_with_mfa(
        row: &UserWithMfaRow,
        locale: String,
        reauthenticated_until: Option<DateTime<Utc>>,
    ) -> Self {
        Self::from_user_record(
            &row.user,
            row.totp_enabled,
            row.passkey_count,
            locale,
            reauthenticated_until,
        )
    }
}

#[derive(Clone, Deserialize)]
pub struct CreateUserRequestDto {
    pub username: String,
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
    pub role: Role,
    pub expires_at: Option<DateTime<Utc>>,
    pub timezone: Option<String>,
}

impl fmt::Debug for CreateUserRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateUserRequestDto")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("role", &self.role)
            .finish()
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct UpdateUserRequestDto {
    pub display_name: Option<String>,
    pub role: Option<Role>,
    pub expires_at: Option<Option<DateTime<Utc>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisableUserOutcomeDto {
    pub user: UserProfileDto,
    pub revoked_sessions: i64,
    pub revoked_api_tokens: i64,
    pub cancelled_jobs: i64,
    pub active_instances_notice: i64,
    pub billing_notice: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationStatus {
    Pending,
    Accepted,
    Expired,
    Revoked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InvitationItemDto {
    pub id: String,
    pub email: String,
    pub role: Role,
    pub status: InvitationStatus,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

impl InvitationItemDto {
    #[must_use]
    pub fn from_record(r: InviteRecord, now: DateTime<Utc>) -> Self {
        let status = if r.consumed_at.is_some() {
            InvitationStatus::Accepted
        } else if r.revoked_at.is_some() {
            InvitationStatus::Revoked
        } else if r.expires_at <= now {
            InvitationStatus::Expired
        } else {
            InvitationStatus::Pending
        };
        Self {
            id: r.id.to_string(),
            email: r.email,
            role: r.role,
            status,
            expires_at: r.expires_at,
            created_at: r.created_at,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateInvitationRequestDto {
    pub email: String,
    pub role: Role,
    pub ttl_hours: Option<i64>,
    pub user_expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CreateInvitationResponseDto {
    pub invitation: InvitationItemDto,
    pub invite_token: String,
}

impl fmt::Debug for CreateInvitationResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateInvitationResponseDto")
            .field("invitation", &self.invitation)
            .field("invite_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Deserialize)]
pub struct AcceptInvitationRequestDto {
    pub invite_token: String,
    pub username: String,
    pub password: String,
    pub display_name: Option<String>,
    pub timezone: Option<String>,
}

impl fmt::Debug for AcceptInvitationRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptInvitationRequestDto")
            .field("invite_token", &"[REDACTED]")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct PasswordResetRequestDto {
    pub email: String,
}

#[derive(Clone, Deserialize)]
pub struct PasswordResetConfirmDto {
    pub token: String,
    pub new_password: String,
}

impl fmt::Debug for PasswordResetConfirmDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordResetConfirmDto")
            .field("token", &"[REDACTED]")
            .field("new_password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IssuedPasswordResetDto {
    pub reset_token: String,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for IssuedPasswordResetDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedPasswordResetDto")
            .field("reset_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
pub struct ChangePasswordRequestDto {
    pub current_password: String,
    pub new_password: String,
}

impl fmt::Debug for ChangePasswordRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangePasswordRequestDto")
            .field("current_password", &"[REDACTED]")
            .field("new_password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct UserPreferencesPatchDto {
    pub display_name: Option<String>,
    pub timezone: Option<String>,
    pub locale: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReauthMethod {
    Password,
    Totp,
    Passkey,
}

#[derive(Clone, Deserialize)]
pub struct ReauthRequestDto {
    pub method: ReauthMethod,
    pub password: Option<String>,
    pub totp_code: Option<String>,
    pub passkey_challenge_id: Option<String>,
    pub passkey_credential: Option<Value>,
}

impl fmt::Debug for ReauthRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReauthRequestDto")
            .field("method", &self.method)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("totp_code", &self.totp_code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReauthResponseDto {
    pub reauthenticated_until: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRevocationEvent {
    pub user_id: UserId,
    pub session_ids: Vec<SessionId>,
    pub revoke_all_sessions: bool,
    pub revoked_api_tokens: bool,
    pub reason: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default)]
pub struct RequestMeta {
    pub request_id: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub user_agent: String,
}

pub fn validate_username(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 3
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        let mut err = CoreError::new(
            ErrorCode::ValidationError,
            "username must be 3..=64 characters of ASCII letters, digits, '_', '-', or '.'",
        );
        err.details.push(ErrorDetail {
            field: "username".to_string(),
            reason: "must be 3..=64 characters of [a-zA-Z0-9_.-]".to_string(),
            code: Some("INVALID_USERNAME".to_string()),
        });
        return Err(err);
    }
    Ok(trimmed.to_string())
}

pub fn validate_email(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    let valid = trimmed.len() >= 5
        && trimmed.len() <= 254
        && !trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        && match trimmed.split_once('@') {
            Some((local, domain)) => {
                !local.is_empty()
                    && !domain.is_empty()
                    && !domain.contains('@')
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
            }
            None => false,
        };
    if !valid {
        let mut err = CoreError::new(ErrorCode::ValidationError, "invalid email address");
        err.details.push(ErrorDetail {
            field: "email".to_string(),
            reason: "must be a valid email address".to_string(),
            code: Some("INVALID_EMAIL".to_string()),
        });
        return Err(err);
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub fn validate_password(raw: &str, field: &str) -> CoreResult<()> {
    if raw.len() < 12 || raw.len() > 128 {
        let mut err = CoreError::new(
            ErrorCode::ValidationError,
            format!("{field} must be between 12 and 128 characters"),
        );
        err.details.push(ErrorDetail {
            field: field.to_string(),
            reason: "length must be between 12 and 128 characters".to_string(),
            code: Some("INVALID_PASSWORD_LENGTH".to_string()),
        });
        return Err(err);
    }
    Ok(())
}

pub fn validate_display_name(raw: Option<&str>) -> CoreResult<String> {
    let Some(val) = raw.map(str::trim) else {
        return Ok(String::new());
    };
    if val.len() > 128 {
        let mut err = CoreError::new(
            ErrorCode::ValidationError,
            "display_name must not exceed 128 characters",
        );
        err.details.push(ErrorDetail {
            field: "display_name".to_string(),
            reason: "length must not exceed 128 characters".to_string(),
            code: Some("MAX_LENGTH_EXCEEDED".to_string()),
        });
        return Err(err);
    }
    Ok(val.to_string())
}

pub fn validate_timezone(raw: Option<&str>) -> CoreResult<String> {
    let tz = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("UTC");
    parse_iana_timezone(tz)?;
    Ok(tz.to_string())
}

pub fn validate_locale(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    match trimmed {
        "zh-CN" | "en-US" => Ok(trimmed.to_string()),
        _ => {
            let mut err = CoreError::new(
                ErrorCode::ValidationError,
                "locale must be 'zh-CN' or 'en-US'",
            );
            err.details.push(ErrorDetail {
                field: "locale".to_string(),
                reason: "allowed values: zh-CN, en-US".to_string(),
                code: Some("INVALID_LOCALE".to_string()),
            });
            Err(err)
        }
    }
}
