//! Task C11: API tokens and 5-minute single-use confirmation token repository.

use crate::db::{begin_auth_context_tx, begin_rls_tx, begin_worker_tx, DbContext};
use chrono::{DateTime, Duration, Utc};
use cp_core::{
    AuthIdentityType, AuthPrincipal, CoreError, CoreResult, ErrorCode, Role, SortDir, UserId,
    UserStatus,
};
use ipnet::IpNet;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiTokenRow {
    pub id: Uuid,
    pub external_id: Uuid,
    pub user_id: UserId,
    pub name: String,
    pub token_prefix: String,
    pub scopes: Vec<String>,
    pub rate_limit_rpm: i32,
    pub user_token_version: i64,
    pub last_used_at: Option<DateTime<Utc>>,
    pub last_used_ip: Option<IpAddr>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoke_reason: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiTokenSortBy {
    CreatedAt,
    ExpiresAt,
    Name,
}

impl ApiTokenSortBy {
    pub fn parse(raw: Option<&str>) -> CoreResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("created_at") => Ok(Self::CreatedAt),
            Some("expires_at") => Ok(Self::ExpiresAt),
            Some("name") => Ok(Self::Name),
            Some(other) => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported sort_by field: {other}"),
            )
            .with_detail("sort_by", "must be one of: created_at, expires_at, name")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::ExpiresAt => "expires_at",
            Self::Name => "name",
        }
    }
}

#[derive(Clone, Debug)]
pub enum ApiTokenCursorKey {
    CreatedAt(DateTime<Utc>, Uuid),
    ExpiresAt(DateTime<Utc>, Uuid),
    Name(String, Uuid),
}

#[derive(Clone, Debug)]
pub struct ListApiTokensParams {
    pub limit: u32,
    pub sort_by: ApiTokenSortBy,
    pub sort_dir: SortDir,
    pub cursor: Option<ApiTokenCursorKey>,
}

#[derive(Clone, Debug)]
pub struct UserGrantSnapshot {
    pub cloud_account_id: Uuid,
    pub allowed_actions: Vec<String>,
    pub allowed_regions: Option<Vec<String>>,
    pub grant_version: i64,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
pub struct UserAuthzSnapshot {
    pub user_id: UserId,
    pub external_id: Uuid,
    pub username: String,
    pub role: Role,
    pub status: UserStatus,
    pub token_version: i64,
    pub iana_timezone: String,
    pub mfa_required: bool,
    pub mfa_enrolled: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub active_grants: Vec<UserGrantSnapshot>,
}

impl UserAuthzSnapshot {
    #[must_use]
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.deleted_at.is_none()
            && self.status == UserStatus::Active
            && self.expires_at.is_none_or(|exp| exp > now)
    }

    #[must_use]
    pub fn is_mfa_satisfied(&self) -> bool {
        !(self.mfa_required && !self.mfa_enrolled)
    }
}

#[derive(Clone, Debug)]
pub struct AuthenticatedTokenRow {
    pub api_token_id: Uuid,
    pub token_prefix: String,
    pub token_scopes: Vec<String>,
    pub rate_limit_rpm: i32,
    pub user: UserAuthzSnapshot,
}

#[derive(Clone, Debug)]
pub enum AuthenticatedTokenLookup {
    Valid(Box<AuthenticatedTokenRow>),
    UserExpired(UserId),
    Invalid,
}

#[derive(Clone, Debug)]
pub struct CreateApiTokenDbParams<'a> {
    pub name: &'a str,
    pub token_prefix: &'a str,
    pub token_hash: &'a [u8],
    pub scopes: &'a [String],
    pub rate_limit_rpm: i32,
    pub expires_at: DateTime<Utc>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct RotateApiTokenDbOutcome {
    pub old_token_id: Uuid,
    pub new_token: ApiTokenRow,
}

#[derive(Clone, Debug)]
pub struct InsertConfirmationDbParams<'a> {
    pub token_hash: &'a [u8],
    pub action_type: &'a str,
    pub target_scope_digest: &'a [u8],
    pub params_digest: &'a [u8],
    pub expires_at: DateTime<Utc>,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct ConfirmationRow {
    pub id: Uuid,
    pub user_id: UserId,
    pub action_type: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct AuditContext<'a> {
    pub auth_identity_type: AuthIdentityType,
    pub source_ip: Option<IpAddr>,
    pub request_id: Option<&'a str>,
}

#[derive(Clone, Debug)]
pub enum DbIdempotencyResolution {
    ProceedNew,
    Replay {
        http_status: u16,
        response_body: Value,
    },
    ConflictDigestMismatch,
    ConflictInProgress,
}

#[derive(Clone, Debug)]
pub struct C11Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl C11Repo {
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
    pub fn has_system_pool(&self) -> bool {
        self.system_pool.is_some()
    }

    async fn begin_token_tx<'a>(
        &'a self,
        principal: &AuthPrincipal,
    ) -> CoreResult<Transaction<'a, Postgres>> {
        // `p_api_tokens_write` permits `app_is_auth_context()` in addition to `app_is_tenant_writer`,
        // allowing `readonly` users to manage their own API tokens while keeping `user_id` bound.
        let ctx = DbContext {
            user_id: Some(principal.user_id),
            role: Some(principal.role),
            system_scope: Some("auth"),
        };
        begin_rls_tx(&self.pool, ctx).await
    }

    pub async fn fetch_user_authz_snapshot(
        &self,
        principal: &AuthPrincipal,
        now: DateTime<Utc>,
    ) -> CoreResult<UserAuthzSnapshot> {
        let mut tx = self.begin_token_tx(principal).await?;
        let snap = load_user_authz_snapshot_in_tx(&mut tx, principal.user_id, now).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(snap)
    }

    pub async fn create_api_token(
        &self,
        principal: &AuthPrincipal,
        params: CreateApiTokenDbParams<'_>,
        audit: &AuditContext<'_>,
    ) -> CoreResult<ApiTokenRow> {
        let mut tx = self.begin_token_tx(principal).await?;
        let user = load_user_authz_snapshot_in_tx(&mut tx, principal.user_id, params.now).await?;
        if !user.is_active_at(params.now) {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account is disabled or expired",
            ));
        }

        let row = sqlx::query(
            "INSERT INTO api_tokens (
                user_id, name, token_prefix, token_hash, scopes, rate_limit_rpm,
                user_token_version, expires_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                       user_token_version, last_used_at, last_used_ip, expires_at,
                       revoked_at, revoke_reason, created_at",
        )
        .bind(principal.user_id.0)
        .bind(params.name)
        .bind(params.token_prefix)
        .bind(params.token_hash)
        .bind(params.scopes)
        .bind(params.rate_limit_rpm)
        .bind(user.token_version)
        .bind(params.expires_at)
        .bind(params.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let created = map_api_token_row(&row)?;

        insert_audit_in_tx(
            &mut tx,
            params.now,
            principal.user_id,
            audit,
            "api_token.create",
            None,
            Some(serde_json::json!({
                "token_id": created.id,
                "name": created.name,
                "prefix": created.token_prefix,
                "scopes": created.scopes,
                "rate_limit_per_min": created.rate_limit_rpm,
                "expires_at": created.expires_at,
            })),
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(created)
    }

    pub async fn list_api_tokens(
        &self,
        principal: &AuthPrincipal,
        params: &ListApiTokensParams,
    ) -> CoreResult<Vec<ApiTokenRow>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let fetch_limit = i64::from(params.limit) + 1;
        let is_asc = params.sort_dir == SortDir::Asc;

        let rows = match (&params.sort_by, &params.cursor) {
            (ApiTokenSortBy::CreatedAt, None) => {
                let sql = if is_asc {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1
                     ORDER BY created_at ASC, id ASC
                     LIMIT $2"
                } else {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1
                     ORDER BY created_at DESC, id DESC
                     LIMIT $2"
                };
                sqlx::query(sql)
                    .bind(principal.user_id.0)
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_db_err)?
            }
            (ApiTokenSortBy::CreatedAt, Some(ApiTokenCursorKey::CreatedAt(ts, tie_id))) => {
                let sql = if is_asc {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1 AND (created_at, id) > ($2, $3)
                     ORDER BY created_at ASC, id ASC
                     LIMIT $4"
                } else {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1 AND (created_at, id) < ($2, $3)
                     ORDER BY created_at DESC, id DESC
                     LIMIT $4"
                };
                sqlx::query(sql)
                    .bind(principal.user_id.0)
                    .bind(ts)
                    .bind(tie_id)
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_db_err)?
            }
            (ApiTokenSortBy::ExpiresAt, None) => {
                let sql = if is_asc {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1
                     ORDER BY expires_at ASC, id ASC
                     LIMIT $2"
                } else {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1
                     ORDER BY expires_at DESC, id DESC
                     LIMIT $2"
                };
                sqlx::query(sql)
                    .bind(principal.user_id.0)
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_db_err)?
            }
            (ApiTokenSortBy::ExpiresAt, Some(ApiTokenCursorKey::ExpiresAt(ts, tie_id))) => {
                let sql = if is_asc {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1 AND (expires_at, id) > ($2, $3)
                     ORDER BY expires_at ASC, id ASC
                     LIMIT $4"
                } else {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1 AND (expires_at, id) < ($2, $3)
                     ORDER BY expires_at DESC, id DESC
                     LIMIT $4"
                };
                sqlx::query(sql)
                    .bind(principal.user_id.0)
                    .bind(ts)
                    .bind(tie_id)
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_db_err)?
            }
            (ApiTokenSortBy::Name, None) => {
                let sql = if is_asc {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1
                     ORDER BY name ASC, id ASC
                     LIMIT $2"
                } else {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1
                     ORDER BY name DESC, id DESC
                     LIMIT $2"
                };
                sqlx::query(sql)
                    .bind(principal.user_id.0)
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_db_err)?
            }
            (ApiTokenSortBy::Name, Some(ApiTokenCursorKey::Name(name, tie_id))) => {
                let sql = if is_asc {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1 AND (name, id) > ($2, $3)
                     ORDER BY name ASC, id ASC
                     LIMIT $4"
                } else {
                    "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                            user_token_version, last_used_at, last_used_ip, expires_at,
                            revoked_at, revoke_reason, created_at
                     FROM api_tokens
                     WHERE user_id = $1 AND (name, id) < ($2, $3)
                     ORDER BY name DESC, id DESC
                     LIMIT $4"
                };
                sqlx::query(sql)
                    .bind(principal.user_id.0)
                    .bind(name)
                    .bind(tie_id)
                    .bind(fetch_limit)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_db_err)?
            }
            _ => {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "cursor does not match sort_by field",
                ));
            }
        };

        tx.commit().await.map_err(map_db_err)?;
        rows.iter().map(map_api_token_row).collect()
    }

    pub async fn get_api_token(
        &self,
        principal: &AuthPrincipal,
        token_id: Uuid,
    ) -> CoreResult<Option<ApiTokenRow>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                    user_token_version, last_used_at, last_used_ip, expires_at,
                    revoked_at, revoke_reason, created_at
             FROM api_tokens
             WHERE id = $1 AND user_id = $2",
        )
        .bind(token_id)
        .bind(principal.user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        row.as_ref().map(map_api_token_row).transpose()
    }

    pub async fn revoke_api_token(
        &self,
        principal: &AuthPrincipal,
        token_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
        audit: &AuditContext<'_>,
    ) -> CoreResult<ApiTokenRow> {
        let mut tx = self.begin_token_tx(principal).await?;
        let existing = sqlx::query(
            "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                    user_token_version, last_used_at, last_used_ip, expires_at,
                    revoked_at, revoke_reason, created_at
             FROM api_tokens
             WHERE id = $1 AND user_id = $2
             FOR UPDATE",
        )
        .bind(token_id)
        .bind(principal.user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "API token not found"))?;

        let existing_row = map_api_token_row(&existing)?;
        let final_row = if existing_row.revoked_at.is_some() {
            existing_row
        } else {
            let updated = sqlx::query(
                "UPDATE api_tokens
                 SET revoked_at = $3, revoke_reason = $4
                 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
                 RETURNING id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                           user_token_version, last_used_at, last_used_ip, expires_at,
                           revoked_at, revoke_reason, created_at",
            )
            .bind(token_id)
            .bind(principal.user_id.0)
            .bind(now)
            .bind(reason)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;

            let revoked = map_api_token_row(&updated)?;
            insert_audit_in_tx(
                &mut tx,
                now,
                principal.user_id,
                audit,
                "api_token.revoke",
                Some(serde_json::json!({
                    "token_id": existing_row.id,
                    "prefix": existing_row.token_prefix,
                    "revoked": false,
                })),
                Some(serde_json::json!({
                    "token_id": revoked.id,
                    "prefix": revoked.token_prefix,
                    "revoked": true,
                    "revoke_reason": revoked.revoke_reason,
                })),
                "succeeded",
                None,
            )
            .await?;
            revoked
        };

        tx.commit().await.map_err(map_db_err)?;
        Ok(final_row)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_api_token(
        &self,
        principal: &AuthPrincipal,
        token_id: Uuid,
        new_prefix: &str,
        new_hash: &[u8],
        now: DateTime<Utc>,
        audit: &AuditContext<'_>,
    ) -> CoreResult<RotateApiTokenDbOutcome> {
        let mut tx = self.begin_token_tx(principal).await?;
        let user = load_user_authz_snapshot_in_tx(&mut tx, principal.user_id, now).await?;
        if !user.is_active_at(now) {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account is disabled or expired",
            ));
        }

        let existing = sqlx::query(
            "SELECT id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                    user_token_version, last_used_at, last_used_ip, expires_at,
                    revoked_at, revoke_reason, created_at
             FROM api_tokens
             WHERE id = $1 AND user_id = $2
             FOR UPDATE",
        )
        .bind(token_id)
        .bind(principal.user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "API token not found"))?;

        let old_row = map_api_token_row(&existing)?;
        if old_row.revoked_at.is_some() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cannot rotate an already revoked API token",
            ));
        }
        if old_row.expires_at <= now {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cannot rotate an expired API token",
            ));
        }

        let revoked_res = sqlx::query(
            "UPDATE api_tokens
             SET revoked_at = $3, revoke_reason = 'rotated'
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(old_row.id)
        .bind(principal.user_id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if revoked_res.rows_affected() != 1 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "API token was concurrently revoked or rotated",
            ));
        }

        let inserted = sqlx::query(
            "INSERT INTO api_tokens (
                user_id, name, token_prefix, token_hash, scopes, rate_limit_rpm,
                user_token_version, expires_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING id, external_id, user_id, name, token_prefix, scopes, rate_limit_rpm,
                       user_token_version, last_used_at, last_used_ip, expires_at,
                       revoked_at, revoke_reason, created_at",
        )
        .bind(principal.user_id.0)
        .bind(&old_row.name)
        .bind(new_prefix)
        .bind(new_hash)
        .bind(&old_row.scopes)
        .bind(old_row.rate_limit_rpm)
        .bind(user.token_version)
        .bind(old_row.expires_at)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let new_token = map_api_token_row(&inserted)?;

        insert_audit_in_tx(
            &mut tx,
            now,
            principal.user_id,
            audit,
            "api_token.rotate",
            Some(serde_json::json!({
                "old_token_id": old_row.id,
                "old_prefix": old_row.token_prefix,
            })),
            Some(serde_json::json!({
                "new_token_id": new_token.id,
                "new_prefix": new_token.token_prefix,
                "scopes": new_token.scopes,
                "rate_limit_per_min": new_token.rate_limit_rpm,
                "expires_at": new_token.expires_at,
            })),
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(RotateApiTokenDbOutcome {
            old_token_id: old_row.id,
            new_token,
        })
    }

    pub async fn authenticate_api_token(
        &self,
        token_hash: &[u8],
        source_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<AuthenticatedTokenLookup> {
        let mut tx = begin_auth_context_tx(&self.pool).await?;
        let row = sqlx::query(
            "SELECT t.id AS t_id, t.token_prefix AS t_prefix, t.scopes AS t_scopes,
                    t.rate_limit_rpm AS t_rate_limit_rpm,
                    t.user_token_version AS t_user_token_version,
                    t.last_used_at AS t_last_used_at, t.last_used_ip AS t_last_used_ip,
                    t.expires_at AS t_expires_at, t.revoked_at AS t_revoked_at,
                    u.id AS u_id, u.external_id AS u_external_id, u.username AS u_username,
                    u.role AS u_role, u.status AS u_status, u.token_version AS u_token_version,
                    u.iana_timezone AS u_iana_timezone, u.mfa_required AS u_mfa_required,
                    u.mfa_enrolled AS u_mfa_enrolled, u.expires_at AS u_expires_at,
                    u.deleted_at AS u_deleted_at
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
            return Ok(AuthenticatedTokenLookup::Invalid);
        };

        let u_id = UserId(r.get("u_id"));
        let u_role = parse_role(r.get("u_role"))?;
        let u_status = parse_user_status(r.get("u_status"))?;
        let u_token_version: i64 = r.get("u_token_version");
        let u_expires_at: Option<DateTime<Utc>> = r.get("u_expires_at");
        let u_deleted_at: Option<DateTime<Utc>> = r.get("u_deleted_at");
        let u_mfa_required: bool = r.get("u_mfa_required");
        let u_mfa_enrolled: bool = r.get("u_mfa_enrolled");

        let t_revoked_at: Option<DateTime<Utc>> = r.get("t_revoked_at");
        let t_expires_at: DateTime<Utc> = r.get("t_expires_at");
        let t_token_version: i64 = r.get("t_user_token_version");

        if u_deleted_at.is_none()
            && t_revoked_at.is_none()
            && t_expires_at > now
            && t_token_version == u_token_version
            && u_status == UserStatus::Active
            && u_expires_at.is_some_and(|exp| exp <= now)
        {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(AuthenticatedTokenLookup::UserExpired(u_id));
        }

        if u_deleted_at.is_some()
            || t_revoked_at.is_some()
            || t_expires_at <= now
            || t_token_version != u_token_version
            || u_status != UserStatus::Active
            || u_expires_at.is_some_and(|exp| exp <= now)
            || (u_mfa_required && !u_mfa_enrolled)
        {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(AuthenticatedTokenLookup::Invalid);
        }

        let api_token_id: Uuid = r.get("t_id");
        let token_prefix: String = r.get("t_prefix");
        let token_scopes: Vec<String> = r.get("t_scopes");
        let rate_limit_rpm: i32 = r.get("t_rate_limit_rpm");
        let u_external_id: Uuid = r.get("u_external_id");
        let u_username: String = r.get("u_username");
        let u_iana_timezone: String = r.get("u_iana_timezone");

        // Switch transaction-local RLS context to the authenticated user so `user_account_grants`
        // (`p_grants_select`) returns this user's active grants under forced RLS.
        sqlx::query(
            "SELECT set_config('app.current_user_id', $1, true), \
                    set_config('app.current_role', $2, true)",
        )
        .bind(u_id.0.to_string())
        .bind(u_role.as_db_str())
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let active_grants = load_active_grants_in_tx(&mut tx, u_id, now).await?;

        let t_last_used_at: Option<DateTime<Utc>> = r.get("t_last_used_at");
        let t_last_used_ip: Option<IpNet> = r.get("t_last_used_ip");
        let ip_net = source_ip.map(IpNet::from);
        let needs_touch = t_last_used_at.is_none_or(|lu| lu < now - chrono::Duration::seconds(60))
            || t_last_used_ip.map(|n| n.addr()) != source_ip;
        if needs_touch {
            sqlx::query(
                "UPDATE api_tokens
                 SET last_used_at = $2, last_used_ip = $3
                 WHERE id = $1
                   AND (last_used_at IS NULL
                        OR last_used_at < $2 - interval '60 seconds'
                        OR last_used_ip IS DISTINCT FROM $3)",
            )
            .bind(api_token_id)
            .bind(now)
            .bind(ip_net)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        }

        tx.commit().await.map_err(map_db_err)?;

        Ok(AuthenticatedTokenLookup::Valid(Box::new(
            AuthenticatedTokenRow {
                api_token_id,
                token_prefix,
                token_scopes,
                rate_limit_rpm,
                user: UserAuthzSnapshot {
                    user_id: u_id,
                    external_id: u_external_id,
                    username: u_username,
                    role: u_role,
                    status: u_status,
                    token_version: u_token_version,
                    iana_timezone: u_iana_timezone,
                    mfa_required: u_mfa_required,
                    mfa_enrolled: u_mfa_enrolled,
                    expires_at: u_expires_at,
                    deleted_at: u_deleted_at,
                    active_grants,
                },
            },
        )))
    }

    pub async fn get_session_last_reauth_at(
        &self,
        principal: &AuthPrincipal,
        now: DateTime<Utc>,
    ) -> CoreResult<Option<DateTime<Utc>>> {
        let Some(session_id) = principal.session_id else {
            return Ok(principal.last_reauth_at);
        };
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let last_reauth: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
            "SELECT last_reauth_at
             FROM user_sessions
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > $3",
        )
        .bind(session_id.0)
        .bind(principal.user_id.0)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(last_reauth.flatten())
    }

    pub async fn insert_reauth_confirmation(
        &self,
        principal: &AuthPrincipal,
        params: InsertConfirmationDbParams<'_>,
        audit: &AuditContext<'_>,
    ) -> CoreResult<ConfirmationRow> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            "INSERT INTO reauth_confirmations (
                user_id, token_hash, action_type, target_scope_digest,
                params_digest, expires_at, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING id, user_id, action_type, expires_at, created_at",
        )
        .bind(principal.user_id.0)
        .bind(params.token_hash)
        .bind(params.action_type)
        .bind(params.target_scope_digest)
        .bind(params.params_digest)
        .bind(params.expires_at)
        .bind(params.now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let conf = ConfirmationRow {
            id: row.get("id"),
            user_id: UserId(row.get("user_id")),
            action_type: row.get("action_type"),
            expires_at: row.get("expires_at"),
            created_at: row.get("created_at"),
        };

        insert_audit_in_tx(
            &mut tx,
            params.now,
            principal.user_id,
            audit,
            "auth.confirmation.issue",
            None,
            Some(serde_json::json!({
                "confirmation_id": conf.id,
                "bound_action": conf.action_type,
                "expires_at": conf.expires_at,
            })),
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(conf)
    }

    pub async fn verify_and_consume_confirmation(
        &self,
        principal: &AuthPrincipal,
        token_hash: &[u8],
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            "SELECT id, user_id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
             FROM reauth_confirmations
             WHERE token_hash = $1
             FOR UPDATE",
        )
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token is invalid or not owned by caller",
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
                ErrorCode::ConfirmationMismatch,
                "confirmation token has already been consumed",
            ));
        }

        let expires_at: DateTime<Utc> = row.get("expires_at");
        if expires_at <= now {
            return Err(CoreError::new(
                ErrorCode::ConfirmationExpired,
                "confirmation token has expired",
            ));
        }

        let stored_action: String = row.get("action_type");
        let stored_scope: Vec<u8> = row.get("target_scope_digest");
        let stored_params: Vec<u8> = row.get("params_digest");
        if stored_action != action_type
            || stored_scope.as_slice() != target_scope_digest
            || stored_params.as_slice() != params_digest
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token does not match action, target scope, or parameters",
            ));
        }

        let id: Uuid = row.get("id");
        let updated = sqlx::query(
            "UPDATE reauth_confirmations
             SET consumed_at = $2
             WHERE id = $1
               AND user_id = $3
               AND consumed_at IS NULL
               AND expires_at > $2",
        )
        .bind(id)
        .bind(now)
        .bind(principal.user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if updated.rows_affected() != 1 {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token could not be consumed",
            ));
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    async fn begin_idempotency_tx<'a>(
        &'a self,
        principal: &AuthPrincipal,
    ) -> CoreResult<Transaction<'a, Postgres>> {
        if principal.role == Role::Readonly {
            if let Some(ref sys_pool) = self.system_pool {
                return begin_worker_tx(sys_pool).await;
            }
        }
        begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await
    }

    pub async fn begin_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        request_digest: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<DbIdempotencyResolution> {
        let mut tx = self.begin_idempotency_tx(principal).await?;
        let initial_expiry = now + Duration::hours(24);

        let inserted = sqlx::query(
            "INSERT INTO idempotency_keys (
                actor_user_id, action_type, idempotency_key, request_digest, status, expires_at
             ) VALUES ($1, $2, $3, $4, 'in_progress', $5)
             ON CONFLICT (actor_user_id, action_type, idempotency_key) DO NOTHING",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .bind(request_digest)
        .bind(initial_expiry)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if inserted.rows_affected() == 1 {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(DbIdempotencyResolution::ProceedNew);
        }

        let existing = sqlx::query(
            "SELECT request_digest, status, http_status, response_body, expires_at
             FROM idempotency_keys
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
             FOR UPDATE",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let stored_digest: Vec<u8> = existing.get("request_digest");
        let status: String = existing.get("status");
        let expires_at: DateTime<Utc> = existing.get("expires_at");

        if expires_at <= now && status == "terminal" {
            sqlx::query(
                "UPDATE idempotency_keys
                 SET request_digest = $4,
                     status = 'in_progress',
                     http_status = NULL,
                     response_body = NULL,
                     terminal_at = NULL,
                     expires_at = $5
                 WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3",
            )
            .bind(principal.user_id.0)
            .bind(action_type)
            .bind(idempotency_key)
            .bind(request_digest)
            .bind(initial_expiry)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            tx.commit().await.map_err(map_db_err)?;
            return Ok(DbIdempotencyResolution::ProceedNew);
        }

        if stored_digest.as_slice() != request_digest {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(DbIdempotencyResolution::ConflictDigestMismatch);
        }

        if status == "terminal" {
            let http_status: i32 = existing.get::<Option<i32>, _>("http_status").unwrap_or(200);
            let response_body: Value = existing
                .get::<Option<Value>, _>("response_body")
                .unwrap_or(Value::Null);
            tx.commit().await.map_err(map_db_err)?;
            return Ok(DbIdempotencyResolution::Replay {
                http_status: http_status as u16,
                response_body,
            });
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(DbIdempotencyResolution::ConflictInProgress)
    }

    pub async fn complete_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        http_status: u16,
        response_body: &Value,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = self.begin_idempotency_tx(principal).await?;
        let expires_at = now + Duration::hours(24);
        sqlx::query(
            "UPDATE idempotency_keys
             SET status = 'terminal',
                 http_status = $4,
                 response_body = $5,
                 terminal_at = $6,
                 expires_at = $7
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .bind(i32::from(http_status))
        .bind(response_body)
        .bind(now)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn abort_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
    ) -> CoreResult<()> {
        let mut tx = self.begin_idempotency_tx(principal).await?;
        sqlx::query(
            "DELETE FROM idempotency_keys
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
               AND status = 'in_progress'",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_audit_log(
        &self,
        principal: &AuthPrincipal,
        occurred_at: DateTime<Utc>,
        audit: &AuditContext<'_>,
        action: &str,
        before_state: Option<Value>,
        after_state: Option<Value>,
        outcome: &str,
        error_code: Option<&str>,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        insert_audit_in_tx(
            &mut tx,
            occurred_at,
            principal.user_id,
            audit,
            action,
            before_state,
            after_state,
            outcome,
            error_code,
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }
}

async fn load_user_authz_snapshot_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    now: DateTime<Utc>,
) -> CoreResult<UserAuthzSnapshot> {
    let row = sqlx::query(
        "SELECT id, external_id, username, role, status, token_version,
                iana_timezone, mfa_required, mfa_enrolled, expires_at, deleted_at
         FROM users
         WHERE id = $1",
    )
    .bind(user_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "user not found"))?;

    let active_grants = load_active_grants_in_tx(tx, user_id, now).await?;

    Ok(UserAuthzSnapshot {
        user_id: UserId(row.get("id")),
        external_id: row.get("external_id"),
        username: row.get("username"),
        role: parse_role(row.get("role"))?,
        status: parse_user_status(row.get("status"))?,
        token_version: row.get("token_version"),
        iana_timezone: row.get("iana_timezone"),
        mfa_required: row.get("mfa_required"),
        mfa_enrolled: row.get("mfa_enrolled"),
        expires_at: row.get("expires_at"),
        deleted_at: row.get("deleted_at"),
        active_grants,
    })
}

async fn load_active_grants_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    now: DateTime<Utc>,
) -> CoreResult<Vec<UserGrantSnapshot>> {
    let rows = sqlx::query(
        "SELECT cloud_account_id, allowed_actions, allowed_regions, grant_version, expires_at
         FROM user_account_grants
         WHERE tenant_user_id = $1
           AND status = 'active'
           AND (expires_at IS NULL OR expires_at > $2)",
    )
    .bind(user_id.0)
    .bind(now)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    Ok(rows
        .into_iter()
        .map(|r| UserGrantSnapshot {
            cloud_account_id: r.get("cloud_account_id"),
            allowed_actions: r.get("allowed_actions"),
            allowed_regions: r.get("allowed_regions"),
            grant_version: r.get("grant_version"),
            expires_at: r.get("expires_at"),
        })
        .collect())
}

#[allow(clippy::too_many_arguments)]
async fn insert_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    occurred_at: DateTime<Utc>,
    user_id: UserId,
    audit: &AuditContext<'_>,
    action: &str,
    before_state: Option<Value>,
    after_state: Option<Value>,
    outcome: &str,
    error_code: Option<&str>,
) -> CoreResult<()> {
    let id_type = match audit.auth_identity_type {
        AuthIdentityType::Session => "session",
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "system",
    };
    let entry_point = match audit.auth_identity_type {
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "worker",
        AuthIdentityType::Session => "ui",
    };
    let ip_net = audit.source_ip.map(IpNet::from);
    sqlx::query(
        "INSERT INTO audit_logs (
            occurred_at, actor_user_id, beneficiary_user_id, auth_identity_type,
            source_ip, entry_point, action, before_state, after_state,
            request_id, outcome, error_code
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(occurred_at)
    .bind(user_id.0)
    .bind(user_id.0)
    .bind(id_type)
    .bind(ip_net)
    .bind(entry_point)
    .bind(action)
    .bind(before_state)
    .bind(after_state)
    .bind(audit.request_id)
    .bind(outcome)
    .bind(error_code)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

fn map_api_token_row(row: &sqlx::postgres::PgRow) -> CoreResult<ApiTokenRow> {
    let ip_net: Option<IpNet> = row.get("last_used_ip");
    Ok(ApiTokenRow {
        id: row.get("id"),
        external_id: row.get("external_id"),
        user_id: UserId(row.get("user_id")),
        name: row.get("name"),
        token_prefix: row.get("token_prefix"),
        scopes: row.get("scopes"),
        rate_limit_rpm: row.get("rate_limit_rpm"),
        user_token_version: row.get("user_token_version"),
        last_used_at: row.get("last_used_at"),
        last_used_ip: ip_net.map(|n| n.addr()),
        expires_at: row.get("expires_at"),
        revoked_at: row.get("revoked_at"),
        revoke_reason: row.get("revoke_reason"),
        created_at: row.get("created_at"),
    })
}

fn parse_role(raw: &str) -> CoreResult<Role> {
    match raw {
        "super_admin" => Ok(Role::SuperAdmin),
        "member" => Ok(Role::Member),
        "readonly" => Ok(Role::Readonly),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid user role in DB: {other}"),
        )),
    }
}

fn parse_user_status(raw: &str) -> CoreResult<UserStatus> {
    match raw {
        "active" => Ok(UserStatus::Active),
        "disabled" => Ok(UserStatus::Disabled),
        "expired" => Ok(UserStatus::Expired),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid user status in DB: {other}"),
        )),
    }
}

fn map_db_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        let code = db_err.code().unwrap_or_default();
        if code == "23505" {
            return CoreError::new(ErrorCode::ResourceConflict, "resource already exists");
        }
        if code == "23503" {
            return CoreError::new(ErrorCode::NotFound, "referenced resource not found");
        }
    }
    tracing::warn!(error = %err, "C11Repo database operation failed");
    CoreError::new(
        ErrorCode::DatabaseError,
        format!("database operation failed: {err}"),
    )
}
