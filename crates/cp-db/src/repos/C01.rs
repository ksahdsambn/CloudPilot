//! Task C01: Identity, bootstrap, MFA, sessions, invites, and password reset repository.

use crate::db::{begin_auth_context_tx, begin_rls_tx, begin_worker_tx};
use chrono::{DateTime, Duration, Utc};
use cp_core::{
    AuthIdentityType, AuthPrincipal, CoreError, CoreResult, ErrorCode, PageRequest, PaginationMeta,
    Role, SessionId, SortDir, UserEntity, UserId, UserStatus,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct C01Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl C01Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            system_pool: None,
        }
    }

    #[must_use]
    pub fn with_system_pool(mut self, system_pool: PgPool) -> Self {
        self.system_pool = Some(system_pool);
        self
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn system_pool(&self) -> Option<&PgPool> {
        self.system_pool.as_ref()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapStateRow {
    pub is_initialized: bool,
    pub initialized_at: Option<DateTime<Utc>>,
    pub initialized_user_id: Option<UserId>,
    pub public_registration: bool,
    pub bootstrap_expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
pub struct SetupTokenCreatedRow {
    pub id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct UserRecord {
    pub id: UserId,
    pub external_id: Uuid,
    pub username: String,
    pub email: String,
    pub display_name: String,
    pub role: Role,
    pub status: UserStatus,
    pub password_hash: String,
    pub mfa_required: bool,
    pub mfa_enrolled: bool,
    pub token_version: i64,
    pub iana_timezone: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub disabled_at: Option<DateTime<Utc>>,
    pub disabled_reason: Option<String>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl UserRecord {
    #[must_use]
    pub fn to_entity(&self) -> UserEntity {
        UserEntity {
            id: self.id,
            external_id: self.external_id,
            username: self.username.clone(),
            email: self.email.clone(),
            display_name: self.display_name.clone(),
            role: self.role,
            status: self.status,
            mfa_required: self.mfa_required,
            mfa_enrolled: self.mfa_enrolled,
            token_version: self.token_version,
            iana_timezone: self.iana_timezone.clone(),
            expires_at: self.expires_at,
            last_login_at: self.last_login_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    #[must_use]
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.status == UserStatus::Expired || self.expires_at.is_some_and(|exp| exp <= now)
    }

    #[must_use]
    pub fn is_login_capable_at(&self, now: DateTime<Utc>) -> bool {
        self.status == UserStatus::Active && !self.is_expired_at(now)
    }
}

#[derive(Clone, Debug)]
pub struct UserWithMfaRow {
    pub user: UserRecord,
    pub totp_enabled: bool,
    pub passkey_count: i64,
}

#[derive(Clone, Debug)]
pub struct SessionRecord {
    pub id: SessionId,
    pub user_id: UserId,
    pub session_token_hash: Vec<u8>,
    pub csrf_secret_hash: Vec<u8>,
    pub token_version: i64,
    pub device_label: String,
    pub user_agent: String,
    pub ip_address: Option<IpAddr>,
    pub last_reauth_at: Option<DateTime<Utc>>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoke_reason: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct AuthenticatedSessionRow {
    pub session: SessionRecord,
    pub user: UserRecord,
}

#[derive(Clone, Debug)]
pub struct AuthenticatedApiTokenRow {
    pub api_token_id: Uuid,
    pub scopes: Vec<String>,
    pub rate_limit_rpm: i32,
    pub user: UserRecord,
}

#[derive(Clone, Debug)]
pub enum SessionAuthLookup {
    Valid(Box<AuthenticatedSessionRow>),
    UserExpired(UserId),
    Invalid,
}

#[derive(Clone, Debug)]
pub enum ApiTokenAuthLookup {
    Valid(Box<AuthenticatedApiTokenRow>),
    UserExpired(UserId),
    Invalid,
}

#[derive(Clone, Debug)]
pub struct InviteRecord {
    pub id: Uuid,
    pub email: String,
    pub role: Role,
    pub iana_timezone: String,
    pub user_expires_at: Option<DateTime<Utc>>,
    pub created_by_user_id: UserId,
    pub claimed_by_user_id: Option<UserId>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct TotpRecord {
    pub id: Uuid,
    pub user_id: UserId,
    pub encrypted_secret: Vec<u8>,
    pub key_version: i32,
    pub nonce: Vec<u8>,
    pub verified_at: Option<DateTime<Utc>>,
    pub last_used_step: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct PasskeyRecord {
    pub id: Uuid,
    pub user_id: UserId,
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub sign_count: i64,
    pub label: String,
    pub transports: Vec<String>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct PasskeyWithUserRecord {
    pub passkey: PasskeyRecord,
    pub user: UserRecord,
}

#[derive(Clone, Debug)]
pub struct BootstrapAdminParams<'a> {
    pub token_hash: &'a [u8],
    pub username: &'a str,
    pub email: &'a str,
    pub display_name: &'a str,
    pub password_hash: &'a str,
    pub iana_timezone: &'a str,
    pub source_ip: Option<IpAddr>,
    pub user_agent: &'a str,
    pub request_id: Option<&'a str>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct CreateSessionParams<'a> {
    pub session_id: SessionId,
    pub user_id: UserId,
    pub session_token_hash: &'a [u8],
    pub csrf_secret_hash: &'a [u8],
    pub token_version: i64,
    pub device_label: &'a str,
    pub user_agent: &'a str,
    pub ip_address: Option<IpAddr>,
    pub last_reauth_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct CreateUserParams<'a> {
    pub username: &'a str,
    pub email: &'a str,
    pub display_name: &'a str,
    pub role: Role,
    pub password_hash: &'a str,
    pub iana_timezone: &'a str,
    pub expires_at: Option<DateTime<Utc>>,
    pub request_id: Option<&'a str>,
    pub source_ip: Option<IpAddr>,
    pub entry_point: &'a str,
    pub auth_identity_type: &'a str,
}

#[derive(Clone, Debug)]
pub struct UpdateUserParams {
    pub display_name: Option<String>,
    pub role: Option<Role>,
    pub expires_at: Option<Option<DateTime<Utc>>>,
}

#[derive(Clone, Debug)]
pub struct UpdateUserOutcome {
    pub user: UserWithMfaRow,
    pub revoked_sessions_count: i64,
    pub revoked_api_tokens_count: i64,
    pub cancelled_jobs_count: i64,
    pub active_instances_count: i64,
    pub triggers_revocation: bool,
    pub revocation_reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DisableUserRepoOutcome {
    pub user: UserWithMfaRow,
    pub revoked_sessions_count: i64,
    pub revoked_api_tokens_count: i64,
    pub cancelled_jobs_count: i64,
    pub active_instances_count: i64,
}

#[derive(Clone, Debug)]
pub struct ForceLogoutOutcome {
    pub revoked_sessions_count: i64,
    pub revoked_api_tokens_count: i64,
}

#[derive(Clone, Debug)]
pub struct PasswordResetConsumedOutcome {
    pub user_id: UserId,
    pub revoked_sessions_count: i64,
    pub revoked_api_tokens_count: i64,
}

#[derive(Clone, Debug)]
pub struct CreateInviteParams<'a> {
    pub token_hash: &'a [u8],
    pub email: &'a str,
    pub role: Role,
    pub iana_timezone: &'a str,
    pub user_expires_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub request_id: Option<&'a str>,
    pub source_ip: Option<IpAddr>,
}

#[derive(Clone, Debug, Default)]
pub struct ListUsersQuery {
    pub page: PageRequest,
    pub role: Option<Role>,
    pub disabled: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct LoginAuditParams<'a> {
    pub user_id: Option<UserId>,
    pub username_attempted: &'a str,
    pub source_ip: Option<IpAddr>,
    pub user_agent: &'a str,
    pub auth_method: &'a str,
    pub outcome: &'a str,
    pub failure_reason: Option<&'a str>,
    pub now: DateTime<Utc>,
}

fn parse_role_str(raw: &str) -> CoreResult<Role> {
    match raw {
        "super_admin" => Ok(Role::SuperAdmin),
        "member" => Ok(Role::Member),
        "readonly" => Ok(Role::Readonly),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected user role in database: {other}"),
        )),
    }
}

fn parse_status_str(raw: &str) -> CoreResult<UserStatus> {
    match raw {
        "active" => Ok(UserStatus::Active),
        "disabled" => Ok(UserStatus::Disabled),
        "expired" => Ok(UserStatus::Expired),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected user status in database: {other}"),
        )),
    }
}

fn map_user_row(row: &sqlx::postgres::PgRow) -> CoreResult<UserRecord> {
    let role_str: String = row.get("role");
    let status_str: String = row.get("status");
    Ok(UserRecord {
        id: UserId(row.get("id")),
        external_id: row.get("external_id"),
        username: row.get("username"),
        email: row.get("email"),
        display_name: row.get("display_name"),
        role: parse_role_str(&role_str)?,
        status: parse_status_str(&status_str)?,
        password_hash: row.get("password_hash"),
        mfa_required: row.get("mfa_required"),
        mfa_enrolled: row.get("mfa_enrolled"),
        token_version: row.get("token_version"),
        iana_timezone: row.get("iana_timezone"),
        expires_at: row.get("expires_at"),
        disabled_at: row.get("disabled_at"),
        disabled_reason: row.get("disabled_reason"),
        last_login_at: row.get("last_login_at"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

fn map_session_row(row: &sqlx::postgres::PgRow) -> SessionRecord {
    let ip: Option<IpNet> = row.get("ip_address");
    SessionRecord {
        id: SessionId(row.get("id")),
        user_id: UserId(row.get("user_id")),
        session_token_hash: row.get("session_token_hash"),
        csrf_secret_hash: row.get("csrf_secret_hash"),
        token_version: row.get("token_version"),
        device_label: row.get("device_label"),
        user_agent: row.get("user_agent"),
        ip_address: ip.map(|n| n.addr()),
        last_reauth_at: row.get("last_reauth_at"),
        last_seen_at: row.get("last_seen_at"),
        expires_at: row.get("expires_at"),
        revoked_at: row.get("revoked_at"),
        revoke_reason: row.get("revoke_reason"),
        created_at: row.get("created_at"),
    }
}

fn map_invite_row(row: &sqlx::postgres::PgRow) -> CoreResult<InviteRecord> {
    let role_str: String = row.get("role");
    Ok(InviteRecord {
        id: row.get("id"),
        email: row.get("email"),
        role: parse_role_str(&role_str)?,
        iana_timezone: row.get("iana_timezone"),
        user_expires_at: row.get("user_expires_at"),
        created_by_user_id: UserId(row.get("created_by_user_id")),
        claimed_by_user_id: row.get::<Option<Uuid>, _>("claimed_by_user_id").map(UserId),
        expires_at: row.get("expires_at"),
        consumed_at: row.get("consumed_at"),
        revoked_at: row.get("revoked_at"),
        created_at: row.get("created_at"),
    })
}

fn map_passkey_row(row: &sqlx::postgres::PgRow) -> PasskeyRecord {
    PasskeyRecord {
        id: row.get("id"),
        user_id: UserId(row.get("user_id")),
        credential_id: row.get("credential_id"),
        public_key_cose: row.get("public_key_cose"),
        sign_count: row.get("sign_count"),
        label: row.get("label"),
        transports: row.get("transports"),
        last_used_at: row.get("last_used_at"),
        created_at: row.get("created_at"),
    }
}

fn map_db_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        let code = db_err.code().unwrap_or_default();
        if code == "P0001" {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot demote, disable, expire, or remove the last active super_admin",
            );
        }
        if code == "23505" {
            let constraint = db_err.constraint().unwrap_or("");
            let msg = if constraint.contains("username") {
                "username is already taken"
            } else if constraint.contains("email") {
                "email is already registered"
            } else if constraint.contains("credential_id") {
                "passkey credential is already registered"
            } else {
                "resource already exists"
            };
            return CoreError::new(ErrorCode::ResourceConflict, msg);
        }
        if code == "23503" {
            return CoreError::new(ErrorCode::NotFound, "referenced resource not found");
        }
    }
    tracing::warn!(
        error = %err,
        "C01Repo unhandled database error"
    );
    CoreError::new(
        ErrorCode::DatabaseError,
        format!("database operation failed: {err}"),
    )
}

async fn query_mfa_summary_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
) -> CoreResult<(bool, i64)> {
    let totp_enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM user_mfa_totp WHERE user_id = $1 AND verified_at IS NOT NULL)",
    )
    .bind(user_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let passkey_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM user_passkeys WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_db_err)?;

    Ok((totp_enabled, passkey_count))
}

async fn check_last_super_admin_guard(
    tx: &mut Transaction<'_, Postgres>,
    target: &UserRecord,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    if target.role == Role::SuperAdmin && target.is_login_capable_at(now) {
        let remaining: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM users
             WHERE id <> $1
               AND role = 'super_admin'
               AND status = 'active'
               AND deleted_at IS NULL
               AND (expires_at IS NULL OR expires_at > $2)",
        )
        .bind(target.id.0)
        .bind(now)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_db_err)?;
        if remaining == 0 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot demote, disable, or expire the last active super_admin",
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn insert_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    occurred_at: DateTime<Utc>,
    actor_user_id: Option<UserId>,
    beneficiary_user_id: Option<UserId>,
    auth_identity_type: &str,
    source_ip: Option<IpAddr>,
    entry_point: &str,
    action: &str,
    before_state: Option<Value>,
    after_state: Option<Value>,
    request_id: Option<&str>,
    outcome: &str,
    error_code: Option<&str>,
) -> CoreResult<()> {
    let ip_net = source_ip.map(IpNet::from);
    sqlx::query(
        "INSERT INTO audit_logs (
            occurred_at, actor_user_id, beneficiary_user_id, auth_identity_type,
            source_ip, entry_point, action, before_state, after_state,
            request_id, outcome, error_code
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(occurred_at)
    .bind(actor_user_id.map(|u| u.0))
    .bind(beneficiary_user_id.map(|u| u.0))
    .bind(auth_identity_type)
    .bind(ip_net)
    .bind(entry_point)
    .bind(action)
    .bind(before_state)
    .bind(after_state)
    .bind(request_id)
    .bind(outcome)
    .bind(error_code)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

async fn insert_login_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    params: &LoginAuditParams<'_>,
) -> CoreResult<()> {
    let ip_net = params.source_ip.map(IpNet::from);
    sqlx::query(
        "INSERT INTO login_audit_logs (
            occurred_at, user_id, username_attempted, source_ip,
            user_agent, auth_method, outcome, failure_reason
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(params.now)
    .bind(params.user_id.map(|u| u.0))
    .bind(params.username_attempted)
    .bind(ip_net)
    .bind(params.user_agent)
    .bind(params.auth_method)
    .bind(params.outcome)
    .bind(params.failure_reason)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

async fn revoke_user_credentials_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    reason: &str,
    now: DateTime<Utc>,
    keep_session_id: Option<SessionId>,
) -> CoreResult<(i64, i64)> {
    let sessions_revoked = if let Some(keep) = keep_session_id {
        sqlx::query(
            "UPDATE user_sessions
             SET revoked_at = $2, revoke_reason = $3
             WHERE user_id = $1 AND id <> $4 AND revoked_at IS NULL",
        )
        .bind(user_id.0)
        .bind(now)
        .bind(reason)
        .bind(keep.0)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?
        .rows_affected()
    } else {
        sqlx::query(
            "UPDATE user_sessions
             SET revoked_at = $2, revoke_reason = $3
             WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id.0)
        .bind(now)
        .bind(reason)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?
        .rows_affected()
    };

    let tokens_revoked = sqlx::query(
        "UPDATE api_tokens
         SET revoked_at = $2, revoke_reason = $3
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id.0)
    .bind(now)
    .bind(reason)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?
    .rows_affected();

    let _ = sqlx::query(
        "UPDATE reauth_confirmations
         SET expires_at = $2
         WHERE user_id = $1 AND consumed_at IS NULL AND expires_at > $2",
    )
    .bind(user_id.0)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;

    Ok((sessions_revoked as i64, tokens_revoked as i64))
}

async fn cancel_pending_user_jobs_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    reason: &str,
    now: DateTime<Utc>,
) -> CoreResult<(i64, i64)> {
    let cancelled = sqlx::query(
        "UPDATE jobs
         SET status = 'cancelled',
             finished_at = $2,
             updated_at = $2,
             last_error_code = 'USER_REVOKED',
             last_error_message = $3
         WHERE (tenant_user_id = $1 OR actor_user_id = $1)
           AND status IN ('queued', 'retrying')
           AND action_intent_written = false",
    )
    .bind(user_id.0)
    .bind(now)
    .bind(reason)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?
    .rows_affected();

    let active_instances: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM instances WHERE tenant_user_id = $1 AND deleted_at IS NULL",
    )
    .bind(user_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_db_err)?;

    Ok((cancelled as i64, active_instances))
}

fn decode_cursor_pair(cursor: Option<&str>) -> CoreResult<Option<(String, Uuid)>> {
    let Some(raw) = cursor.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let (primary, id_str) = raw
        .split_once('|')
        .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor"))?;
    let id = Uuid::parse_str(id_str)
        .map_err(|_| CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor id"))?;
    Ok(Some((primary.to_string(), id)))
}

fn encode_cursor_pair(primary: &str, id: Uuid) -> String {
    format!("{primary}|{id}")
}

impl C01Repo {
    pub async fn get_bootstrap_status(&self, now: DateTime<Utc>) -> CoreResult<BootstrapStateRow> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT is_initialized, initialized_at, initialized_user_id, public_registration
             FROM system_bootstrap_state
             WHERE singleton_id = 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let (is_initialized, initialized_at, initialized_user_id, public_registration) = match row {
            Some(r) => (
                r.get::<bool, _>("is_initialized"),
                r.get::<Option<DateTime<Utc>>, _>("initialized_at"),
                r.get::<Option<Uuid>, _>("initialized_user_id").map(UserId),
                r.get::<bool, _>("public_registration"),
            ),
            None => (false, None, None, false),
        };

        let bootstrap_expires_at: Option<DateTime<Utc>> = if !is_initialized {
            sqlx::query_scalar(
                "SELECT expires_at
                 FROM setup_tokens
                 WHERE consumed_at IS NULL AND expires_at > $1
                 ORDER BY created_at DESC
                 LIMIT 1",
            )
            .bind(now)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?
        } else {
            None
        };

        tx.commit().await.map_err(map_db_err)?;
        Ok(BootstrapStateRow {
            is_initialized,
            initialized_at,
            initialized_user_id,
            public_registration,
            bootstrap_expires_at,
        })
    }

    pub async fn set_public_registration(
        &self,
        principal: &AuthPrincipal,
        enabled: bool,
        now: DateTime<Utc>,
    ) -> CoreResult<BootstrapStateRow> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        sqlx::query(
            "UPDATE system_bootstrap_state
             SET public_registration = $1, updated_at = $2
             WHERE singleton_id = 1",
        )
        .bind(enabled)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        insert_audit_in_tx(
            &mut tx,
            now,
            Some(principal.user_id),
            None,
            "session",
            None,
            "ui",
            "auth.public_registration_updated",
            None,
            Some(json!({ "public_registration": enabled })),
            None,
            "succeeded",
            None,
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;
        self.get_bootstrap_status(now).await
    }

    pub async fn create_setup_token(
        &self,
        token_hash: &[u8],
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> CoreResult<SetupTokenCreatedRow> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let initialized: bool = sqlx::query_scalar(
            "SELECT is_initialized FROM system_bootstrap_state WHERE singleton_id = 1 FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if initialized {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "system is already initialized; bootstrap token cannot be issued",
            ));
        }

        let row = sqlx::query(
            "INSERT INTO setup_tokens (token_hash, expires_at, created_at)
             VALUES ($1, $2, $3)
             RETURNING id, expires_at, created_at",
        )
        .bind(token_hash)
        .bind(expires_at)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        insert_audit_in_tx(
            &mut tx,
            now,
            None,
            None,
            "cli",
            None,
            "cli",
            "auth.bootstrap_token_issued",
            None,
            Some(json!({ "expires_at": expires_at.to_rfc3339() })),
            None,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(SetupTokenCreatedRow {
            id: row.get("id"),
            expires_at: row.get("expires_at"),
            created_at: row.get("created_at"),
        })
    }

    pub async fn bootstrap_first_admin(
        &self,
        params: BootstrapAdminParams<'_>,
    ) -> CoreResult<UserRecord> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;

        let initialized: bool = sqlx::query_scalar(
            "SELECT is_initialized FROM system_bootstrap_state WHERE singleton_id = 1 FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if initialized {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "system has already been bootstrapped",
            ));
        }

        let token_id: Option<Uuid> = sqlx::query_scalar(
            "UPDATE setup_tokens
             SET consumed_at = $2
             WHERE token_hash = $1
               AND consumed_at IS NULL
               AND expires_at > $2
             RETURNING id",
        )
        .bind(params.token_hash)
        .bind(params.now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(token_id) = token_id else {
            let existing = sqlx::query(
                "SELECT consumed_at, expires_at FROM setup_tokens WHERE token_hash = $1",
            )
            .bind(params.token_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;

            let err = match existing {
                Some(row) => {
                    let consumed_at: Option<DateTime<Utc>> = row.get("consumed_at");
                    if consumed_at.is_some() {
                        CoreError::new(
                            ErrorCode::ResourceConflict,
                            "bootstrap token has already been consumed",
                        )
                    } else {
                        CoreError::new(ErrorCode::Forbidden, "bootstrap token has expired")
                    }
                }
                None => CoreError::new(ErrorCode::Forbidden, "invalid bootstrap token"),
            };
            return Err(err);
        };

        let user_row = sqlx::query(
            "INSERT INTO users (
                username, email, display_name, role, status, password_hash,
                mfa_required, mfa_enrolled, token_version, iana_timezone,
                created_at, updated_at
             ) VALUES (
                $1, $2, $3, 'super_admin', 'active', $4,
                true, false, 1, $5, $6, $6
             )
             RETURNING *",
        )
        .bind(params.username)
        .bind(params.email)
        .bind(params.display_name)
        .bind(params.password_hash)
        .bind(params.iana_timezone)
        .bind(params.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let user = map_user_row(&user_row)?;

        sqlx::query("UPDATE setup_tokens SET consumed_by_user_id = $1 WHERE id = $2")
            .bind(user.id.0)
            .bind(token_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        let updated = sqlx::query(
            "UPDATE system_bootstrap_state
             SET is_initialized = true,
                 initialized_at = $1,
                 initialized_user_id = $2,
                 updated_at = $1
             WHERE singleton_id = 1 AND is_initialized = false",
        )
        .bind(params.now)
        .bind(user.id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?
        .rows_affected();

        if updated != 1 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "system has already been bootstrapped",
            ));
        }

        insert_login_audit_in_tx(
            &mut tx,
            &LoginAuditParams {
                user_id: Some(user.id),
                username_attempted: &user.username,
                source_ip: params.source_ip,
                user_agent: params.user_agent,
                auth_method: "bootstrap",
                outcome: "succeeded",
                failure_reason: None,
                now: params.now,
            },
        )
        .await?;

        insert_audit_in_tx(
            &mut tx,
            params.now,
            Some(user.id),
            Some(user.id),
            "cli",
            params.source_ip,
            "ui",
            "auth.bootstrap_completed",
            None,
            Some(json!({ "role": "super_admin", "username": user.username })),
            params.request_id,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(user)
    }

    pub async fn check_rate_limit(
        &self,
        bucket_keys: &[String],
        now: DateTime<Utc>,
    ) -> CoreResult<Option<i64>> {
        if bucket_keys.is_empty() {
            return Ok(None);
        }
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let rows = sqlx::query(
            "SELECT locked_until
             FROM login_rate_limits
             WHERE bucket_key = ANY($1) AND locked_until IS NOT NULL AND locked_until > $2",
        )
        .bind(bucket_keys)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let max_retry = rows
            .into_iter()
            .filter_map(|r| r.get::<Option<DateTime<Utc>>, _>("locked_until"))
            .map(|until| (until - now).num_seconds().max(1))
            .max();
        Ok(max_retry)
    }

    pub async fn record_rate_limit_failure(
        &self,
        bucket_keys: &[String],
        window_secs: i64,
        max_failures: i32,
        lockout_secs: i64,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<i64>> {
        if bucket_keys.is_empty() {
            return Ok(None);
        }
        let window_cutoff = now - Duration::seconds(window_secs.max(1));
        let lock_until = now + Duration::seconds(lockout_secs.max(1));
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let mut max_retry: Option<i64> = None;

        for key in bucket_keys {
            let row = sqlx::query(
                "INSERT INTO login_rate_limits (bucket_key, failure_count, window_started_at, locked_until, updated_at)
                 VALUES ($1, 1, $3, CASE WHEN 1 >= $4 THEN $5 ELSE NULL END, $3)
                 ON CONFLICT (bucket_key) DO UPDATE SET
                    failure_count = CASE
                        WHEN login_rate_limits.window_started_at <= $2 THEN 1
                        ELSE login_rate_limits.failure_count + 1
                    END,
                    window_started_at = CASE
                        WHEN login_rate_limits.window_started_at <= $2 THEN $3
                        ELSE login_rate_limits.window_started_at
                    END,
                    locked_until = CASE
                        WHEN (CASE
                            WHEN login_rate_limits.window_started_at <= $2 THEN 1
                            ELSE login_rate_limits.failure_count + 1
                        END) >= $4 THEN GREATEST(COALESCE(login_rate_limits.locked_until, $3), $5)
                        ELSE NULL
                    END,
                    updated_at = $3
                 RETURNING locked_until",
            )
            .bind(key)
            .bind(window_cutoff)
            .bind(now)
            .bind(max_failures.max(1))
            .bind(lock_until)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;

            if let Some(until) = row.get::<Option<DateTime<Utc>>, _>("locked_until") {
                if until > now {
                    let secs = (until - now).num_seconds().max(1);
                    max_retry = Some(max_retry.map_or(secs, |m| m.max(secs)));
                }
            }
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(max_retry)
    }

    pub async fn clear_rate_limit_buckets(&self, bucket_keys: &[String]) -> CoreResult<()> {
        if bucket_keys.is_empty() {
            return Ok(());
        }
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        sqlx::query("DELETE FROM login_rate_limits WHERE bucket_key = ANY($1)")
            .bind(bucket_keys)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn insert_login_audit(&self, params: LoginAuditParams<'_>) -> CoreResult<()> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        insert_login_audit_in_tx(&mut tx, &params).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn find_user_by_identifier(
        &self,
        identifier: &str,
    ) -> CoreResult<Option<UserRecord>> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT * FROM users
             WHERE deleted_at IS NULL
               AND (lower(username) = lower($1) OR lower(email) = lower($1))
             LIMIT 1",
        )
        .bind(identifier.trim())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        row.as_ref().map(map_user_row).transpose()
    }

    pub async fn find_user_by_email(&self, email: &str) -> CoreResult<Option<UserRecord>> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT * FROM users
             WHERE deleted_at IS NULL AND lower(email) = lower($1)
             LIMIT 1",
        )
        .bind(email.trim())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        row.as_ref().map(map_user_row).transpose()
    }

    pub async fn find_user_by_id_auth(&self, user_id: UserId) -> CoreResult<Option<UserRecord>> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query("SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL")
            .bind(user_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        row.as_ref().map(map_user_row).transpose()
    }

    pub async fn get_user_with_mfa_auth(
        &self,
        user_id: UserId,
    ) -> CoreResult<Option<UserWithMfaRow>> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query("SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL")
            .bind(user_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;
        let Some(row) = row else {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(None);
        };
        let user = map_user_row(&row)?;
        let (totp_enabled, passkey_count) = query_mfa_summary_in_tx(&mut tx, user.id).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(Some(UserWithMfaRow {
            user,
            totp_enabled,
            passkey_count,
        }))
    }

    pub async fn get_user_with_mfa_admin(
        &self,
        principal: &AuthPrincipal,
        user_id: UserId,
    ) -> CoreResult<Option<UserWithMfaRow>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query("SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL")
            .bind(user_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;
        let Some(row) = row else {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(None);
        };
        let user = map_user_row(&row)?;
        let (totp_enabled, passkey_count) = query_mfa_summary_in_tx(&mut tx, user.id).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(Some(UserWithMfaRow {
            user,
            totp_enabled,
            passkey_count,
        }))
    }

    pub async fn create_session(
        &self,
        params: CreateSessionParams<'_>,
        auth_method: &str,
    ) -> CoreResult<SessionRecord> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let ip_net = params.ip_address.map(IpNet::from);
        let row = sqlx::query(
            "INSERT INTO user_sessions (
                id, user_id, session_token_hash, csrf_secret_hash, token_version,
                device_label, user_agent, ip_address, last_reauth_at, last_seen_at,
                expires_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $10)
             RETURNING *",
        )
        .bind(params.session_id.0)
        .bind(params.user_id.0)
        .bind(params.session_token_hash)
        .bind(params.csrf_secret_hash)
        .bind(params.token_version)
        .bind(params.device_label)
        .bind(params.user_agent)
        .bind(ip_net)
        .bind(params.last_reauth_at)
        .bind(params.now)
        .bind(params.expires_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        sqlx::query("UPDATE users SET last_login_at = $2 WHERE id = $1")
            .bind(params.user_id.0)
            .bind(params.now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        let username: String = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
            .bind(params.user_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;

        insert_login_audit_in_tx(
            &mut tx,
            &LoginAuditParams {
                user_id: Some(params.user_id),
                username_attempted: &username,
                source_ip: params.ip_address,
                user_agent: params.user_agent,
                auth_method,
                outcome: "succeeded",
                failure_reason: None,
                now: params.now,
            },
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(map_session_row(&row))
    }

    pub async fn authenticate_session(
        &self,
        session_token_hash: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<SessionAuthLookup> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT s.*, u.external_id AS u_external_id, u.username AS u_username,
                    u.email AS u_email, u.display_name AS u_display_name, u.role AS u_role,
                    u.status AS u_status, u.password_hash AS u_password_hash,
                    u.mfa_required AS u_mfa_required, u.mfa_enrolled AS u_mfa_enrolled,
                    u.token_version AS u_token_version, u.iana_timezone AS u_iana_timezone,
                    u.expires_at AS u_expires_at, u.disabled_at AS u_disabled_at,
                    u.disabled_reason AS u_disabled_reason, u.last_login_at AS u_last_login_at,
                    u.created_at AS u_created_at, u.updated_at AS u_updated_at,
                    u.deleted_at AS u_deleted_at
             FROM user_sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.session_token_hash = $1",
        )
        .bind(session_token_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(r) = row else {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(SessionAuthLookup::Invalid);
        };

        let session = map_session_row(&r);
        let role_str: String = r.get("u_role");
        let status_str: String = r.get("u_status");
        let deleted_at: Option<DateTime<Utc>> = r.get("u_deleted_at");
        let user = UserRecord {
            id: session.user_id,
            external_id: r.get("u_external_id"),
            username: r.get("u_username"),
            email: r.get("u_email"),
            display_name: r.get("u_display_name"),
            role: parse_role_str(&role_str)?,
            status: parse_status_str(&status_str)?,
            password_hash: r.get("u_password_hash"),
            mfa_required: r.get("u_mfa_required"),
            mfa_enrolled: r.get("u_mfa_enrolled"),
            token_version: r.get("u_token_version"),
            iana_timezone: r.get("u_iana_timezone"),
            expires_at: r.get("u_expires_at"),
            disabled_at: r.get("u_disabled_at"),
            disabled_reason: r.get("u_disabled_reason"),
            last_login_at: r.get("u_last_login_at"),
            created_at: r.get("u_created_at"),
            updated_at: r.get("u_updated_at"),
        };

        if deleted_at.is_none()
            && session.revoked_at.is_none()
            && session.expires_at > now
            && session.token_version == user.token_version
            && user.status == UserStatus::Active
            && user.expires_at.is_some_and(|exp| exp <= now)
        {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(SessionAuthLookup::UserExpired(user.id));
        }

        if deleted_at.is_some()
            || session.revoked_at.is_some()
            || session.expires_at <= now
            || session.token_version != user.token_version
            || !user.is_login_capable_at(now)
        {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(SessionAuthLookup::Invalid);
        }

        sqlx::query("UPDATE user_sessions SET last_seen_at = $2 WHERE id = $1")
            .bind(session.id.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(SessionAuthLookup::Valid(Box::new(
            AuthenticatedSessionRow { session, user },
        )))
    }

    pub async fn authenticate_api_token(
        &self,
        token_hash: &[u8],
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<ApiTokenAuthLookup> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT t.id AS t_id, t.scopes AS t_scopes, t.rate_limit_rpm AS t_rate_limit_rpm,
                    t.user_token_version AS t_user_token_version,
                    t.expires_at AS t_expires_at, t.revoked_at AS t_revoked_at,
                    u.*
             FROM api_tokens t
             JOIN users u ON u.id = t.user_id
             WHERE t.token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(r) = row else {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(ApiTokenAuthLookup::Invalid);
        };

        let user = map_user_row(&r)?;
        let deleted_at: Option<DateTime<Utc>> = r.get("deleted_at");
        let t_revoked_at: Option<DateTime<Utc>> = r.get("t_revoked_at");
        let t_expires_at: DateTime<Utc> = r.get("t_expires_at");
        let t_token_version: i64 = r.get("t_user_token_version");

        if deleted_at.is_none()
            && t_revoked_at.is_none()
            && t_expires_at > now
            && t_token_version == user.token_version
            && user.status == UserStatus::Active
            && user.expires_at.is_some_and(|exp| exp <= now)
        {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(ApiTokenAuthLookup::UserExpired(user.id));
        }

        if deleted_at.is_some()
            || t_revoked_at.is_some()
            || t_expires_at <= now
            || t_token_version != user.token_version
            || !user.is_login_capable_at(now)
            || (user.mfa_required && !user.mfa_enrolled)
        {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(ApiTokenAuthLookup::Invalid);
        }

        let api_token_id: Uuid = r.get("t_id");
        let ip_net = source_ip.map(IpNet::from);
        sqlx::query("UPDATE api_tokens SET last_used_at = $2, last_used_ip = $3 WHERE id = $1")
            .bind(api_token_id)
            .bind(now)
            .bind(ip_net)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(ApiTokenAuthLookup::Valid(Box::new(
            AuthenticatedApiTokenRow {
                api_token_id,
                scopes: r.get("t_scopes"),
                rate_limit_rpm: r.get("t_rate_limit_rpm"),
                user,
            },
        )))
    }

    pub async fn expire_user_now(
        &self,
        user_id: UserId,
        reason: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<DisableUserRepoOutcome>> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let existing =
            sqlx::query("SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE")
                .bind(user_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;
        let Some(row) = existing else {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(None);
        };
        let target = map_user_row(&row)?;
        if !target.is_expired_at(now) {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(None);
        }

        let updated_row = sqlx::query(
            "UPDATE users
             SET status = 'expired',
                 token_version = token_version + 1,
                 updated_at = $2
             WHERE id = $1
             RETURNING *",
        )
        .bind(user_id.0)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let updated_user = map_user_row(&updated_row)?;
        let (totp_enabled, passkey_count) = query_mfa_summary_in_tx(&mut tx, user_id).await?;
        let (revoked_sessions_count, revoked_api_tokens_count) =
            revoke_user_credentials_in_tx(&mut tx, user_id, reason, now, None).await?;

        insert_audit_in_tx(
            &mut tx,
            now,
            None,
            Some(user_id),
            "system",
            None,
            "worker",
            "auth.user_expired_and_revoked",
            Some(json!({ "status": target.status })),
            Some(json!({ "status": "expired", "reason": reason })),
            None,
            "succeeded",
            None,
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;

        let mut cancelled_jobs_count = 0i64;
        let mut active_instances_count = 0i64;
        if let Some(ref sys_pool) = self.system_pool {
            let mut sys_tx = begin_worker_tx(sys_pool).await?;
            let (c, i) = cancel_pending_user_jobs_in_tx(&mut sys_tx, user_id, reason, now).await?;
            cancelled_jobs_count = c;
            active_instances_count = i;
            sys_tx.commit().await.map_err(map_db_err)?;
        }

        Ok(Some(DisableUserRepoOutcome {
            user: UserWithMfaRow {
                user: updated_user,
                totp_enabled,
                passkey_count,
            },
            revoked_sessions_count,
            revoked_api_tokens_count,
            cancelled_jobs_count,
            active_instances_count,
        }))
    }

    pub async fn touch_session_reauth(
        &self,
        user_id: UserId,
        session_id: SessionId,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let affected = sqlx::query(
            "UPDATE user_sessions
             SET last_reauth_at = $3
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > $3",
        )
        .bind(session_id.0)
        .bind(user_id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?
        .rows_affected();
        if affected == 0 {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "active session not found",
            ));
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn list_user_sessions(
        &self,
        user_id: UserId,
        now: DateTime<Utc>,
    ) -> CoreResult<Vec<SessionRecord>> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let rows = sqlx::query(
            "SELECT * FROM user_sessions
             WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
             ORDER BY last_seen_at DESC, created_at DESC",
        )
        .bind(user_id.0)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rows.iter().map(map_session_row).collect())
    }

    pub async fn revoke_session(
        &self,
        user_id: UserId,
        session_id: SessionId,
        reason: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<bool> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let affected = sqlx::query(
            "UPDATE user_sessions
             SET revoked_at = $3, revoke_reason = $4
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(session_id.0)
        .bind(user_id.0)
        .bind(now)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?
        .rows_affected();
        tx.commit().await.map_err(map_db_err)?;
        Ok(affected > 0)
    }

    pub async fn revoke_other_sessions(
        &self,
        user_id: UserId,
        keep_session_id: Option<SessionId>,
        reason: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<i64> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let affected = if let Some(keep) = keep_session_id {
            sqlx::query(
                "UPDATE user_sessions
                 SET revoked_at = $2, revoke_reason = $3
                 WHERE user_id = $1 AND id <> $4 AND revoked_at IS NULL",
            )
            .bind(user_id.0)
            .bind(now)
            .bind(reason)
            .bind(keep.0)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?
            .rows_affected()
        } else {
            sqlx::query(
                "UPDATE user_sessions
                 SET revoked_at = $2, revoke_reason = $3
                 WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(user_id.0)
            .bind(now)
            .bind(reason)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?
            .rows_affected()
        };
        tx.commit().await.map_err(map_db_err)?;
        Ok(affected as i64)
    }

    pub async fn list_users(
        &self,
        principal: &AuthPrincipal,
        query: ListUsersQuery,
    ) -> CoreResult<(Vec<UserWithMfaRow>, PaginationMeta)> {
        let limit = query.page.limit.clamp(1, 200);
        let sort_by = match query.page.sort_by.as_deref() {
            Some("username") => "username",
            Some("role") => "role",
            _ => "created_at",
        };
        let sort_dir = query.page.sort_dir.unwrap_or(SortDir::Desc);
        let cursor_pair = decode_cursor_pair(query.page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let mut qb = sqlx::QueryBuilder::<Postgres>::new(
            "SELECT u.*,
                    EXISTS(SELECT 1 FROM user_mfa_totp t WHERE t.user_id = u.id AND t.verified_at IS NOT NULL) AS totp_enabled,
                    (SELECT count(*) FROM user_passkeys p WHERE p.user_id = u.id AND p.revoked_at IS NULL) AS passkey_count
             FROM users u
             WHERE u.deleted_at IS NULL",
        );

        if let Some(role) = query.role {
            qb.push(" AND u.role = ");
            qb.push_bind(role.as_db_str());
        }
        if let Some(disabled) = query.disabled {
            if disabled {
                qb.push(" AND u.status <> 'active'");
            } else {
                qb.push(" AND u.status = 'active'");
            }
        }

        if let Some((ref primary, cid)) = cursor_pair {
            let cmp = match sort_dir {
                SortDir::Asc => ">",
                SortDir::Desc => "<",
            };
            match sort_by {
                "username" => {
                    qb.push(" AND (u.username, u.id) ");
                    qb.push(cmp);
                    qb.push(" (");
                    qb.push_bind(primary.clone());
                    qb.push(", ");
                    qb.push_bind(cid);
                    qb.push(")");
                }
                "role" => {
                    qb.push(" AND (u.role, u.id) ");
                    qb.push(cmp);
                    qb.push(" (");
                    qb.push_bind(primary.clone());
                    qb.push(", ");
                    qb.push_bind(cid);
                    qb.push(")");
                }
                _ => {
                    let ts = DateTime::parse_from_rfc3339(primary)
                        .map_err(|_| {
                            CoreError::new(
                                ErrorCode::ValidationError,
                                "invalid timestamp pagination cursor",
                            )
                        })?
                        .with_timezone(&Utc);
                    qb.push(" AND (u.created_at, u.id) ");
                    qb.push(cmp);
                    qb.push(" (");
                    qb.push_bind(ts);
                    qb.push(", ");
                    qb.push_bind(cid);
                    qb.push(")");
                }
            }
        }

        let dir_sql = match sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        qb.push(" ORDER BY u.");
        qb.push(sort_by);
        qb.push(" ");
        qb.push(dir_sql);
        qb.push(", u.id ");
        qb.push(dir_sql);
        qb.push(" LIMIT ");
        qb.push_bind(i64::from(limit) + 1);

        let rows = qb.build().fetch_all(&mut *tx).await.map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let has_more = rows.len() > limit as usize;
        let take_n = rows.len().min(limit as usize);
        let mut items = Vec::with_capacity(take_n);
        for row in rows.iter().take(take_n) {
            items.push(UserWithMfaRow {
                user: map_user_row(row)?,
                totp_enabled: row.get("totp_enabled"),
                passkey_count: row.get("passkey_count"),
            });
        }

        let next_cursor = if has_more {
            items.last().map(|last| {
                let key = match sort_by {
                    "username" => last.user.username.clone(),
                    "role" => last.user.role.as_db_str().to_string(),
                    _ => last.user.created_at.to_rfc3339(),
                };
                encode_cursor_pair(&key, last.user.id.0)
            })
        } else {
            None
        };

        Ok((
            items,
            PaginationMeta {
                limit,
                next_cursor,
                has_more,
                total_count: None,
                sort_by: sort_by.to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn create_user(
        &self,
        principal: &AuthPrincipal,
        params: CreateUserParams<'_>,
        now: DateTime<Utc>,
    ) -> CoreResult<UserRecord> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let mfa_required = params.role.is_super_admin();
        let row = sqlx::query(
            "INSERT INTO users (
                username, email, display_name, role, status, password_hash,
                mfa_required, mfa_enrolled, token_version, iana_timezone, expires_at,
                created_at, updated_at
             ) VALUES ($1, $2, $3, $4, 'active', $5, $6, false, 1, $7, $8, $9, $9)
             RETURNING *",
        )
        .bind(params.username)
        .bind(params.email)
        .bind(params.display_name)
        .bind(params.role.as_db_str())
        .bind(params.password_hash)
        .bind(mfa_required)
        .bind(params.iana_timezone)
        .bind(params.expires_at)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let created = map_user_row(&row)?;

        insert_audit_in_tx(
            &mut tx,
            now,
            Some(principal.user_id),
            Some(created.id),
            params.auth_identity_type,
            params.source_ip,
            params.entry_point,
            "user.created",
            None,
            Some(json!({
                "username": created.username,
                "role": created.role.as_db_str(),
                "expires_at": created.expires_at
            })),
            params.request_id,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(created)
    }

    pub async fn update_user(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        params: UpdateUserParams,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<UpdateUserOutcome> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let existing =
            sqlx::query("SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE")
                .bind(target_user_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "user not found"))?;
        let before = map_user_row(&existing)?;

        let new_display_name = params
            .display_name
            .unwrap_or_else(|| before.display_name.clone());
        let new_role = params.role.unwrap_or(before.role);
        let new_expires_at = params.expires_at.unwrap_or(before.expires_at);
        let role_demoted = before.role == Role::SuperAdmin && new_role != Role::SuperAdmin;
        let role_changed = new_role != before.role;
        let now_expired = new_expires_at.is_some_and(|exp| exp <= now);

        if role_demoted || now_expired {
            check_last_super_admin_guard(&mut tx, &before, now).await?;
        }

        let new_status = if now_expired {
            "expired"
        } else if before.status == UserStatus::Expired && new_expires_at.is_none_or(|e| e > now) {
            "active"
        } else {
            match before.status {
                UserStatus::Active => "active",
                UserStatus::Disabled => "disabled",
                UserStatus::Expired => "expired",
            }
        };

        let triggers_revocation = role_changed || now_expired;
        let new_mfa_required = new_role.is_super_admin();
        let token_bump = if triggers_revocation { 1i64 } else { 0i64 };

        let updated_row = sqlx::query(
            "UPDATE users
             SET display_name = $2,
                 role = $3,
                 mfa_required = $4,
                 expires_at = $5,
                 status = $6,
                 token_version = token_version + $7,
                 updated_at = $8
             WHERE id = $1
             RETURNING *",
        )
        .bind(target_user_id.0)
        .bind(&new_display_name)
        .bind(new_role.as_db_str())
        .bind(new_mfa_required)
        .bind(new_expires_at)
        .bind(new_status)
        .bind(token_bump)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let after = map_user_row(&updated_row)?;
        let (totp_enabled, passkey_count) = query_mfa_summary_in_tx(&mut tx, after.id).await?;

        let mut revoked_sessions_count = 0i64;
        let mut revoked_api_tokens_count = 0i64;
        let mut cancelled_jobs_count = 0i64;
        let mut active_instances_count = 0i64;
        let mut revocation_reason = None;

        if triggers_revocation {
            let reason = if now_expired {
                "user_expired"
            } else if role_demoted {
                "role_demoted"
            } else {
                "role_changed"
            };
            revocation_reason = Some(reason.to_string());
            let (rs, rt) =
                revoke_user_credentials_in_tx(&mut tx, after.id, reason, now, None).await?;
            revoked_sessions_count = rs;
            revoked_api_tokens_count = rt;
            let (cj, ai) = cancel_pending_user_jobs_in_tx(&mut tx, after.id, reason, now).await?;
            cancelled_jobs_count = cj;
            active_instances_count = ai;
        }

        insert_audit_in_tx(
            &mut tx,
            now,
            Some(principal.user_id),
            Some(after.id),
            "session",
            source_ip,
            "ui",
            "user.updated",
            Some(json!({
                "role": before.role.as_db_str(),
                "status": before.status,
                "expires_at": before.expires_at
            })),
            Some(json!({
                "role": after.role.as_db_str(),
                "status": after.status,
                "expires_at": after.expires_at,
                "revoked_sessions": revoked_sessions_count,
                "cancelled_jobs": cancelled_jobs_count,
                "active_instances_notice": active_instances_count
            })),
            request_id,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(UpdateUserOutcome {
            user: UserWithMfaRow {
                user: after,
                totp_enabled,
                passkey_count,
            },
            revoked_sessions_count,
            revoked_api_tokens_count,
            cancelled_jobs_count,
            active_instances_count,
            triggers_revocation,
            revocation_reason,
        })
    }

    pub async fn disable_user(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        reason: &str,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<DisableUserRepoOutcome> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let existing =
            sqlx::query("SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE")
                .bind(target_user_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "user not found"))?;
        let before = map_user_row(&existing)?;

        check_last_super_admin_guard(&mut tx, &before, now).await?;

        let updated_row = sqlx::query(
            "UPDATE users
             SET status = 'disabled',
                 disabled_at = $2,
                 disabled_reason = $3,
                 token_version = token_version + 1,
                 updated_at = $2
             WHERE id = $1
             RETURNING *",
        )
        .bind(target_user_id.0)
        .bind(now)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let after = map_user_row(&updated_row)?;
        let (totp_enabled, passkey_count) = query_mfa_summary_in_tx(&mut tx, after.id).await?;
        let (revoked_sessions_count, revoked_api_tokens_count) =
            revoke_user_credentials_in_tx(&mut tx, after.id, "user_disabled", now, None).await?;
        let (cancelled_jobs_count, active_instances_count) =
            cancel_pending_user_jobs_in_tx(&mut tx, after.id, "user_disabled", now).await?;

        insert_audit_in_tx(
            &mut tx,
            now,
            Some(principal.user_id),
            Some(after.id),
            "session",
            source_ip,
            "ui",
            "user.disabled_and_revoked",
            Some(json!({ "status": before.status })),
            Some(json!({
                "status": "disabled",
                "reason": reason,
                "revoked_sessions": revoked_sessions_count,
                "revoked_api_tokens": revoked_api_tokens_count,
                "cancelled_jobs": cancelled_jobs_count,
                "preserved_instances_for_admin_billing_notice": active_instances_count
            })),
            request_id,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(DisableUserRepoOutcome {
            user: UserWithMfaRow {
                user: after,
                totp_enabled,
                passkey_count,
            },
            revoked_sessions_count,
            revoked_api_tokens_count,
            cancelled_jobs_count,
            active_instances_count,
        })
    }

    pub async fn enable_user(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<UserWithMfaRow> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let existing =
            sqlx::query("SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE")
                .bind(target_user_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "user not found"))?;
        let before = map_user_row(&existing)?;

        let updated_row = sqlx::query(
            "UPDATE users
             SET status = 'active',
                 disabled_at = NULL,
                 disabled_reason = NULL,
                 updated_at = $2
             WHERE id = $1
             RETURNING *",
        )
        .bind(target_user_id.0)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let after = map_user_row(&updated_row)?;
        let (totp_enabled, passkey_count) = query_mfa_summary_in_tx(&mut tx, after.id).await?;

        insert_audit_in_tx(
            &mut tx,
            now,
            Some(principal.user_id),
            Some(after.id),
            "session",
            source_ip,
            "ui",
            "user.enabled",
            Some(json!({ "status": before.status })),
            Some(json!({ "status": "active" })),
            request_id,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(UserWithMfaRow {
            user: after,
            totp_enabled,
            passkey_count,
        })
    }

    pub async fn force_logout_user(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        reason: &str,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<ForceLogoutOutcome> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(target_user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        if !exists {
            return Err(CoreError::new(ErrorCode::NotFound, "user not found"));
        }

        sqlx::query(
            "UPDATE users SET token_version = token_version + 1, updated_at = $2 WHERE id = $1",
        )
        .bind(target_user_id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let (revoked_sessions_count, revoked_api_tokens_count) =
            revoke_user_credentials_in_tx(&mut tx, target_user_id, reason, now, None).await?;

        insert_audit_in_tx(
            &mut tx,
            now,
            Some(principal.user_id),
            Some(target_user_id),
            "session",
            source_ip,
            "ui",
            "user.force_logout",
            None,
            Some(json!({
                "revoked_sessions": revoked_sessions_count,
                "revoked_api_tokens": revoked_api_tokens_count
            })),
            request_id,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(ForceLogoutOutcome {
            revoked_sessions_count,
            revoked_api_tokens_count,
        })
    }

    pub async fn update_own_preferences(
        &self,
        user_id: UserId,
        display_name: Option<&str>,
        iana_timezone: Option<&str>,
        now: DateTime<Utc>,
    ) -> CoreResult<UserWithMfaRow> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let existing =
            sqlx::query("SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE")
                .bind(user_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "user not found"))?;
        let before = map_user_row(&existing)?;

        let next_display_name = display_name.unwrap_or(&before.display_name);
        let next_tz = iana_timezone.unwrap_or(&before.iana_timezone);

        let updated = sqlx::query(
            "UPDATE users
             SET display_name = $2, iana_timezone = $3, updated_at = $4
             WHERE id = $1
             RETURNING *",
        )
        .bind(user_id.0)
        .bind(next_display_name)
        .bind(next_tz)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let user = map_user_row(&updated)?;
        let (totp_enabled, passkey_count) = query_mfa_summary_in_tx(&mut tx, user.id).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(UserWithMfaRow {
            user,
            totp_enabled,
            passkey_count,
        })
    }

    pub async fn change_own_password(
        &self,
        user_id: UserId,
        new_password_hash: &str,
        keep_session_id: Option<SessionId>,
        now: DateTime<Utc>,
    ) -> CoreResult<(i64, i64)> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let new_token_version: i64 = sqlx::query_scalar(
            "UPDATE users
             SET password_hash = $2,
                 token_version = token_version + 1,
                 updated_at = $3
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING token_version",
        )
        .bind(user_id.0)
        .bind(new_password_hash)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "user not found"))?;

        if let Some(keep) = keep_session_id {
            sqlx::query(
                "UPDATE user_sessions SET token_version = $2 WHERE id = $1 AND user_id = $3",
            )
            .bind(keep.0)
            .bind(new_token_version)
            .bind(user_id.0)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        }

        let (rs, rt) = revoke_user_credentials_in_tx(
            &mut tx,
            user_id,
            "password_changed",
            now,
            keep_session_id,
        )
        .await?;

        insert_audit_in_tx(
            &mut tx,
            now,
            Some(user_id),
            Some(user_id),
            "session",
            None,
            "ui",
            "auth.password_changed",
            None,
            Some(json!({ "revoked_other_sessions": rs, "revoked_api_tokens": rt })),
            None,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok((rs, rt))
    }

    pub async fn create_invite(
        &self,
        principal: &AuthPrincipal,
        params: CreateInviteParams<'_>,
        now: DateTime<Utc>,
    ) -> CoreResult<InviteRecord> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let existing_user: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE lower(email) = lower($1) AND deleted_at IS NULL)",
        )
        .bind(params.email)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        if existing_user {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "a user with this email already exists",
            ));
        }

        let row = sqlx::query(
            "INSERT INTO user_invites (
                token_hash, email, role, iana_timezone, user_expires_at,
                created_by_user_id, expires_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING *",
        )
        .bind(params.token_hash)
        .bind(params.email)
        .bind(params.role.as_db_str())
        .bind(params.iana_timezone)
        .bind(params.user_expires_at)
        .bind(principal.user_id.0)
        .bind(params.expires_at)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let invite = map_invite_row(&row)?;
        insert_audit_in_tx(
            &mut tx,
            now,
            Some(principal.user_id),
            None,
            "session",
            params.source_ip,
            "ui",
            "user.invite_created",
            None,
            Some(json!({
                "invite_id": invite.id,
                "email": invite.email,
                "role": invite.role.as_db_str(),
                "expires_at": invite.expires_at
            })),
            params.request_id,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(invite)
    }

    pub async fn list_invites(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<InviteRecord>, PaginationMeta)> {
        let limit = page.limit.clamp(1, 200);
        let sort_by = match page.sort_by.as_deref() {
            Some("expires_at") => "expires_at",
            _ => "created_at",
        };
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let cursor_pair = decode_cursor_pair(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let mut qb = sqlx::QueryBuilder::<Postgres>::new("SELECT * FROM user_invites WHERE 1=1");

        if let Some((ref primary, cid)) = cursor_pair {
            let ts = DateTime::parse_from_rfc3339(primary)
                .map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "invalid invitation cursor")
                })?
                .with_timezone(&Utc);
            let cmp = match sort_dir {
                SortDir::Asc => ">",
                SortDir::Desc => "<",
            };
            qb.push(" AND (");
            qb.push(sort_by);
            qb.push(", id) ");
            qb.push(cmp);
            qb.push(" (");
            qb.push_bind(ts);
            qb.push(", ");
            qb.push_bind(cid);
            qb.push(")");
        }

        let dir_sql = match sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        qb.push(" ORDER BY ");
        qb.push(sort_by);
        qb.push(" ");
        qb.push(dir_sql);
        qb.push(", id ");
        qb.push(dir_sql);
        qb.push(" LIMIT ");
        qb.push_bind(i64::from(limit) + 1);

        let rows = qb.build().fetch_all(&mut *tx).await.map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let has_more = rows.len() > limit as usize;
        let take_n = rows.len().min(limit as usize);
        let mut items = Vec::with_capacity(take_n);
        for row in rows.iter().take(take_n) {
            items.push(map_invite_row(row)?);
        }

        let next_cursor = if has_more {
            items.last().map(|last| {
                let ts = if sort_by == "expires_at" {
                    last.expires_at
                } else {
                    last.created_at
                };
                encode_cursor_pair(&ts.to_rfc3339(), last.id)
            })
        } else {
            None
        };

        Ok((
            items,
            PaginationMeta {
                limit,
                next_cursor,
                has_more,
                total_count: None,
                sort_by: sort_by.to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn revoke_invite(
        &self,
        principal: &AuthPrincipal,
        invite_id: Uuid,
        now: DateTime<Utc>,
    ) -> CoreResult<InviteRecord> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let existing = sqlx::query("SELECT * FROM user_invites WHERE id = $1 FOR UPDATE")
            .bind(invite_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "invitation not found"))?;
        let inv = map_invite_row(&existing)?;
        if inv.consumed_at.is_some() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "invitation has already been accepted",
            ));
        }
        if inv.revoked_at.is_some() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "invitation is already revoked",
            ));
        }

        let updated =
            sqlx::query("UPDATE user_invites SET revoked_at = $2 WHERE id = $1 RETURNING *")
                .bind(invite_id)
                .bind(now)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;
        let out = map_invite_row(&updated)?;

        insert_audit_in_tx(
            &mut tx,
            now,
            Some(principal.user_id),
            None,
            "session",
            None,
            "ui",
            "user.invite_revoked",
            None,
            Some(json!({ "invite_id": out.id })),
            None,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn accept_invite(
        &self,
        token_hash: &[u8],
        username: &str,
        display_name: &str,
        password_hash: &str,
        iana_timezone: Option<&str>,
        source_ip: Option<IpAddr>,
        user_agent: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<UserRecord> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;

        let consumed_row = sqlx::query(
            "UPDATE user_invites
             SET consumed_at = $2
             WHERE token_hash = $1
               AND consumed_at IS NULL
               AND revoked_at IS NULL
               AND expires_at > $2
             RETURNING *",
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(inv_row) = consumed_row else {
            let existing = sqlx::query(
                "SELECT consumed_at, revoked_at, expires_at FROM user_invites WHERE token_hash = $1",
            )
            .bind(token_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;
            let err = match existing {
                Some(r) => {
                    let consumed_at: Option<DateTime<Utc>> = r.get("consumed_at");
                    let revoked_at: Option<DateTime<Utc>> = r.get("revoked_at");
                    if consumed_at.is_some() || revoked_at.is_some() {
                        CoreError::new(
                            ErrorCode::ResourceConflict,
                            "invitation token has already been used or revoked",
                        )
                    } else {
                        CoreError::new(ErrorCode::Unauthorized, "invitation token has expired")
                    }
                }
                None => CoreError::new(ErrorCode::Unauthorized, "invalid invitation token"),
            };
            return Err(err);
        };

        let invite = map_invite_row(&inv_row)?;
        let tz = iana_timezone.unwrap_or(&invite.iana_timezone);
        let mfa_required = invite.role.is_super_admin();

        let user_row = sqlx::query(
            "INSERT INTO users (
                username, email, display_name, role, status, password_hash,
                mfa_required, mfa_enrolled, token_version, iana_timezone,
                expires_at, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, 'active', $5, $6, false, 1, $7, $8, $9, $9)
             RETURNING *",
        )
        .bind(username)
        .bind(&invite.email)
        .bind(display_name)
        .bind(invite.role.as_db_str())
        .bind(password_hash)
        .bind(mfa_required)
        .bind(tz)
        .bind(invite.user_expires_at)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let user = map_user_row(&user_row)?;

        sqlx::query("UPDATE user_invites SET claimed_by_user_id = $1 WHERE id = $2")
            .bind(user.id.0)
            .bind(invite.id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        insert_login_audit_in_tx(
            &mut tx,
            &LoginAuditParams {
                user_id: Some(user.id),
                username_attempted: &user.username,
                source_ip,
                user_agent,
                auth_method: "invite",
                outcome: "succeeded",
                failure_reason: None,
                now,
            },
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(user)
    }

    pub async fn public_register(
        &self,
        username: &str,
        email: &str,
        display_name: &str,
        password_hash: &str,
        iana_timezone: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<UserRecord> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT is_initialized, public_registration FROM system_bootstrap_state WHERE singleton_id = 1",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let initialized: bool = row.get("is_initialized");
        let open: bool = row.get("public_registration");
        if !initialized || !open {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "public registration is disabled",
            ));
        }

        let user_row = sqlx::query(
            "INSERT INTO users (
                username, email, display_name, role, status, password_hash,
                mfa_required, mfa_enrolled, token_version, iana_timezone,
                created_at, updated_at
             ) VALUES ($1, $2, $3, 'member', 'active', $4, false, false, 1, $5, $6, $6)
             RETURNING *",
        )
        .bind(username)
        .bind(email)
        .bind(display_name)
        .bind(password_hash)
        .bind(iana_timezone)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let user = map_user_row(&user_row)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(user)
    }

    pub async fn create_password_reset(
        &self,
        actor: Option<&AuthPrincipal>,
        target_user_id: UserId,
        token_hash: &[u8],
        requested_ip: Option<IpAddr>,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> CoreResult<Uuid> {
        let mut tx = match actor {
            Some(p) => begin_rls_tx(&self.pool, p).await?,
            None => begin_auth_context_tx(&self.pool).await?,
        };
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL AND status = 'active')",
        )
        .bind(target_user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        if !exists {
            return Err(CoreError::new(ErrorCode::NotFound, "active user not found"));
        }

        let ip_net = requested_ip.map(IpNet::from);
        let reset_id: Uuid = sqlx::query_scalar(
            "INSERT INTO user_password_resets (user_id, token_hash, requested_ip, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id",
        )
        .bind(target_user_id.0)
        .bind(token_hash)
        .bind(ip_net)
        .bind(expires_at)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        insert_audit_in_tx(
            &mut tx,
            now,
            actor.map(|p| p.user_id),
            Some(target_user_id),
            if actor.is_some() { "session" } else { "system" },
            requested_ip,
            "ui",
            "auth.password_reset_issued",
            None,
            Some(json!({ "reset_id": reset_id, "expires_at": expires_at })),
            None,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(reset_id)
    }

    pub async fn consume_password_reset(
        &self,
        token_hash: &[u8],
        new_password_hash: &str,
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<PasswordResetConsumedOutcome> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;

        let consumed = sqlx::query(
            "UPDATE user_password_resets
             SET consumed_at = $2
             WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > $2
             RETURNING id, user_id",
        )
        .bind(token_hash)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(row) = consumed else {
            let existing = sqlx::query(
                "SELECT consumed_at, expires_at FROM user_password_resets WHERE token_hash = $1",
            )
            .bind(token_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;
            let err = match existing {
                Some(r) => {
                    let consumed_at: Option<DateTime<Utc>> = r.get("consumed_at");
                    if consumed_at.is_some() {
                        CoreError::new(
                            ErrorCode::ResourceConflict,
                            "password reset token has already been used",
                        )
                    } else {
                        CoreError::new(ErrorCode::Unauthorized, "password reset token has expired")
                    }
                }
                None => CoreError::new(ErrorCode::Unauthorized, "invalid password reset token"),
            };
            return Err(err);
        };

        let user_id = UserId(row.get("user_id"));

        sqlx::query(
            "UPDATE users
             SET password_hash = $2,
                 token_version = token_version + 1,
                 updated_at = $3
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(user_id.0)
        .bind(new_password_hash)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let (revoked_sessions_count, revoked_api_tokens_count) =
            revoke_user_credentials_in_tx(&mut tx, user_id, "password_reset", now, None).await?;

        insert_audit_in_tx(
            &mut tx,
            now,
            Some(user_id),
            Some(user_id),
            "system",
            source_ip,
            "ui",
            "auth.password_reset_confirmed",
            None,
            Some(json!({
                "revoked_sessions": revoked_sessions_count,
                "revoked_api_tokens": revoked_api_tokens_count
            })),
            None,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(PasswordResetConsumedOutcome {
            user_id,
            revoked_sessions_count,
            revoked_api_tokens_count,
        })
    }

    pub async fn upsert_pending_totp(
        &self,
        user_id: UserId,
        encrypted_secret: &[u8],
        key_version: i32,
        nonce: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<Uuid> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let already_verified: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM user_mfa_totp WHERE user_id = $1 AND verified_at IS NOT NULL)",
        )
        .bind(user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if already_verified {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "TOTP is already enrolled; disable existing TOTP before re-enrolling",
            ));
        }

        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO user_mfa_totp (user_id, encrypted_secret, key_version, nonce, verified_at, last_used_step, created_at, updated_at)
             VALUES ($1, $2, $3, $4, NULL, NULL, $5, $5)
             ON CONFLICT (user_id) DO UPDATE SET
                encrypted_secret = EXCLUDED.encrypted_secret,
                key_version = EXCLUDED.key_version,
                nonce = EXCLUDED.nonce,
                verified_at = NULL,
                last_used_step = NULL,
                updated_at = EXCLUDED.updated_at
             RETURNING id",
        )
        .bind(user_id.0)
        .bind(encrypted_secret)
        .bind(key_version)
        .bind(nonce)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(id)
    }

    pub async fn get_totp(&self, user_id: UserId) -> CoreResult<Option<TotpRecord>> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query("SELECT * FROM user_mfa_totp WHERE user_id = $1")
            .bind(user_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(row.map(|r| TotpRecord {
            id: r.get("id"),
            user_id: UserId(r.get("user_id")),
            encrypted_secret: r.get("encrypted_secret"),
            key_version: r.get("key_version"),
            nonce: r.get("nonce"),
            verified_at: r.get("verified_at"),
            last_used_step: r.get("last_used_step"),
            created_at: r.get("created_at"),
            updated_at: r.get("updated_at"),
        }))
    }

    pub async fn confirm_totp(
        &self,
        user_id: UserId,
        step: i64,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let affected = sqlx::query(
            "UPDATE user_mfa_totp
             SET verified_at = $2, last_used_step = $3, updated_at = $2
             WHERE user_id = $1 AND verified_at IS NULL",
        )
        .bind(user_id.0)
        .bind(now)
        .bind(step)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?
        .rows_affected();

        if affected == 0 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "no pending TOTP setup found or TOTP already active",
            ));
        }

        sqlx::query("UPDATE users SET mfa_enrolled = true, updated_at = $2 WHERE id = $1")
            .bind(user_id.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn verify_and_advance_totp_step(
        &self,
        user_id: UserId,
        step: i64,
        now: DateTime<Utc>,
    ) -> CoreResult<bool> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let affected = sqlx::query(
            "UPDATE user_mfa_totp
             SET last_used_step = $2, updated_at = $3
             WHERE user_id = $1
               AND verified_at IS NOT NULL
               AND (last_used_step IS NULL OR last_used_step < $2)",
        )
        .bind(user_id.0)
        .bind(step)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?
        .rows_affected();
        tx.commit().await.map_err(map_db_err)?;
        Ok(affected == 1)
    }

    pub async fn disable_totp(&self, user_id: UserId, now: DateTime<Utc>) -> CoreResult<()> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let user_row =
            sqlx::query("SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE")
                .bind(user_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "user not found"))?;
        let user = map_user_row(&user_row)?;

        let passkey_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM user_passkeys WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if user.mfa_required && passkey_count == 0 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "super_admin cannot disable TOTP without another enrolled Passkey MFA method",
            ));
        }

        let deleted = sqlx::query("DELETE FROM user_mfa_totp WHERE user_id = $1")
            .bind(user_id.0)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?
            .rows_affected();

        if deleted == 0 {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "TOTP is not configured",
            ));
        }

        sqlx::query("UPDATE users SET mfa_enrolled = $2, updated_at = $3 WHERE id = $1")
            .bind(user_id.0)
            .bind(passkey_count > 0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn replace_recovery_codes(
        &self,
        user_id: UserId,
        code_hashes: &[Vec<u8>],
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = $1")
            .bind(user_id.0)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        for h in code_hashes {
            sqlx::query(
                "INSERT INTO user_recovery_codes (user_id, code_hash, created_at)
                 VALUES ($1, $2, $3)",
            )
            .bind(user_id.0)
            .bind(h)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn consume_recovery_code(
        &self,
        user_id: UserId,
        code_hash: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<bool> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let affected = sqlx::query(
            "UPDATE user_recovery_codes
             SET used_at = $3
             WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL",
        )
        .bind(user_id.0)
        .bind(code_hash)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?
        .rows_affected();
        tx.commit().await.map_err(map_db_err)?;
        Ok(affected == 1)
    }

    pub async fn list_passkeys(&self, user_id: UserId) -> CoreResult<Vec<PasskeyRecord>> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let rows = sqlx::query(
            "SELECT * FROM user_passkeys
             WHERE user_id = $1 AND revoked_at IS NULL
             ORDER BY created_at DESC, id DESC",
        )
        .bind(user_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rows.iter().map(map_passkey_row).collect())
    }

    pub async fn list_all_active_passkeys(
        &self,
        now: DateTime<Utc>,
    ) -> CoreResult<Vec<PasskeyWithUserRecord>> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let rows = sqlx::query(
            "SELECT p.*,
                    u.external_id AS u_external_id, u.username AS u_username,
                    u.email AS u_email, u.display_name AS u_display_name, u.role AS u_role,
                    u.status AS u_status, u.password_hash AS u_password_hash,
                    u.mfa_required AS u_mfa_required, u.mfa_enrolled AS u_mfa_enrolled,
                    u.token_version AS u_token_version, u.iana_timezone AS u_iana_timezone,
                    u.expires_at AS u_expires_at, u.disabled_at AS u_disabled_at,
                    u.disabled_reason AS u_disabled_reason, u.last_login_at AS u_last_login_at,
                    u.created_at AS u_created_at, u.updated_at AS u_updated_at
             FROM user_passkeys p
             JOIN users u ON u.id = p.user_id
             WHERE p.revoked_at IS NULL
               AND u.deleted_at IS NULL
               AND u.status = 'active'
               AND (u.expires_at IS NULL OR u.expires_at > $1)",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let role_str: String = r.get("u_role");
            let status_str: String = r.get("u_status");
            let pk = map_passkey_row(r);
            let user = UserRecord {
                id: pk.user_id,
                external_id: r.get("u_external_id"),
                username: r.get("u_username"),
                email: r.get("u_email"),
                display_name: r.get("u_display_name"),
                role: parse_role_str(&role_str)?,
                status: parse_status_str(&status_str)?,
                password_hash: r.get("u_password_hash"),
                mfa_required: r.get("u_mfa_required"),
                mfa_enrolled: r.get("u_mfa_enrolled"),
                token_version: r.get("u_token_version"),
                iana_timezone: r.get("u_iana_timezone"),
                expires_at: r.get("u_expires_at"),
                disabled_at: r.get("u_disabled_at"),
                disabled_reason: r.get("u_disabled_reason"),
                last_login_at: r.get("u_last_login_at"),
                created_at: r.get("u_created_at"),
                updated_at: r.get("u_updated_at"),
            };
            out.push(PasskeyWithUserRecord { passkey: pk, user });
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_passkey(
        &self,
        user_id: UserId,
        credential_id: &[u8],
        public_key_cose: &[u8],
        sign_count: i64,
        label: &str,
        transports: &[String],
        now: DateTime<Utc>,
    ) -> CoreResult<PasskeyRecord> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query(
            "INSERT INTO user_passkeys (
                user_id, credential_id, public_key_cose, sign_count, label, transports, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING *",
        )
        .bind(user_id.0)
        .bind(credential_id)
        .bind(public_key_cose)
        .bind(sign_count)
        .bind(label)
        .bind(transports)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        sqlx::query("UPDATE users SET mfa_enrolled = true, updated_at = $2 WHERE id = $1")
            .bind(user_id.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(map_passkey_row(&row))
    }

    pub async fn update_passkey_after_auth(
        &self,
        passkey_id: Uuid,
        public_key_cose: &[u8],
        sign_count: i64,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        sqlx::query(
            "UPDATE user_passkeys
             SET public_key_cose = $2, sign_count = $3, last_used_at = $4
             WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(passkey_id)
        .bind(public_key_cose)
        .bind(sign_count)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn delete_passkey(
        &self,
        user_id: UserId,
        passkey_id: Uuid,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let user_row =
            sqlx::query("SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE")
                .bind(user_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "user not found"))?;
        let user = map_user_row(&user_row)?;

        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM user_passkeys WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL)",
        )
        .bind(passkey_id)
        .bind(user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        if !exists {
            return Err(CoreError::new(ErrorCode::NotFound, "passkey not found"));
        }

        let other_passkeys: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM user_passkeys WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL",
        )
        .bind(user_id.0)
        .bind(passkey_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let totp_enabled: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM user_mfa_totp WHERE user_id = $1 AND verified_at IS NOT NULL)",
        )
        .bind(user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if user.mfa_required && other_passkeys == 0 && !totp_enabled {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "super_admin cannot remove the last MFA factor without TOTP or another Passkey",
            ));
        }

        sqlx::query("UPDATE user_passkeys SET revoked_at = $3 WHERE id = $1 AND user_id = $2")
            .bind(passkey_id)
            .bind(user_id.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        sqlx::query("UPDATE users SET mfa_enrolled = $2, updated_at = $3 WHERE id = $1")
            .bind(user_id.0)
            .bind(totp_enabled || other_passkeys > 0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn consume_reauth_confirmation(
        &self,
        principal: &AuthPrincipal,
        token_hash: &[u8],
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, user_id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
             FROM reauth_confirmations
             WHERE token_hash = $1 FOR UPDATE",
        )
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token not found or not owned by caller",
            )
        })?;

        let owner_id: Uuid = row.get("user_id");
        if owner_id != principal.user_id.0 {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token does not belong to current principal",
            ));
        }
        if row.get::<Option<DateTime<Utc>>, _>("consumed_at").is_some() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "confirmation token has already been consumed",
            ));
        }
        if row.get::<DateTime<Utc>, _>("expires_at") <= now {
            return Err(CoreError::new(
                ErrorCode::ConfirmationExpired,
                "confirmation token has expired",
            ));
        }
        let stored_action: String = row.get("action_type");
        let stored_scope: Vec<u8> = row.get("target_scope_digest");
        let stored_params: Vec<u8> = row.get("params_digest");
        if stored_action != action_type
            || stored_scope != target_scope_digest
            || stored_params != params_digest
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token does not match action, target scope, or parameters",
            ));
        }

        let id: Uuid = row.get("id");
        sqlx::query("UPDATE reauth_confirmations SET consumed_at = $2 WHERE id = $1")
            .bind(id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_audit(
        &self,
        principal: Option<&AuthPrincipal>,
        occurred_at: DateTime<Utc>,
        actor_user_id: Option<UserId>,
        beneficiary_user_id: Option<UserId>,
        auth_identity_type: AuthIdentityType,
        source_ip: Option<IpAddr>,
        entry_point: &str,
        action: &str,
        after_state: Option<Value>,
        request_id: Option<&str>,
        outcome: &str,
    ) -> CoreResult<()> {
        let mut tx = match principal {
            Some(p) => begin_rls_tx(&self.pool, p).await?,
            None => begin_auth_context_tx(&self.pool).await?,
        };
        let id_type = match auth_identity_type {
            AuthIdentityType::Session => "session",
            AuthIdentityType::ApiToken => "api_token",
            AuthIdentityType::Cli => "cli",
            AuthIdentityType::Scheduler => "scheduler",
            AuthIdentityType::System => "system",
        };
        insert_audit_in_tx(
            &mut tx,
            occurred_at,
            actor_user_id,
            beneficiary_user_id,
            id_type,
            source_ip,
            entry_point,
            action,
            None,
            after_state,
            request_id,
            outcome,
            None,
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }
}
