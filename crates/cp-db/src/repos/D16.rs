//! Task D16: Notification channels, subscriptions, quiet hours, digest, and transactional outbox repository.

use crate::db::{begin_rls_tx, begin_worker_tx};
use crate::repos::c08::{
    canonical_event_channel_dedupe_key, C08Repo, EnqueueOutboxInput, IdempotencyLookup,
    NotificationOutboxRow, OutboxEnqueueOutcome, TerminalIdempotencyRecord,
};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use cp_core::vectors::parse_iana_timezone;
use cp_core::{
    AuditEntryPoint, AuthIdentityType, AuthPrincipal, CoreError, CoreResult, EncryptedPayload,
    ErrorCode, NotificationChannelEntity, NotificationChannelId, NotificationChannelKind,
    NotificationOutboxId, NotificationOutboxStatus, NotificationRepo, NotificationSeverity, Role,
    SecretCipher, SortDir, UserId, UserStatus,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationScope {
    User,
    SystemFault,
}

impl NotificationScope {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::SystemFault => "system_fault",
        }
    }

    pub fn from_db_str(raw: &str) -> CoreResult<Self> {
        match raw {
            "user" => Ok(Self::User),
            "system_fault" => Ok(Self::SystemFault),
            other => Err(CoreError::new(
                ErrorCode::DatabaseError,
                format!("invalid notification scope in db: {other}"),
            )),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChannelSortBy {
    CreatedAt,
    Name,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelKeysetCursor {
    pub sort_by: String,
    pub created_at: Option<DateTime<Utc>>,
    pub name: Option<String>,
    pub id: Uuid,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistoryKeysetCursor {
    pub created_at: DateTime<Utc>,
    pub id: Uuid,
}

#[derive(Clone, Debug)]
pub struct NotificationChannelRecord {
    pub id: NotificationChannelId,
    pub external_id: Uuid,
    pub tenant_user_id: Option<UserId>,
    pub scope: NotificationScope,
    pub channel_type: NotificationChannelKind,
    pub name: String,
    pub config_json: Value,
    pub encrypted_secrets: EncryptedPayload,
    pub is_enabled: bool,
    pub quiet_hours_start: Option<NaiveTime>,
    pub quiet_hours_end: Option<NaiveTime>,
    pub quiet_iana_timezone: String,
    pub allow_urgent_override: bool,
    pub daily_digest_enabled: bool,
    pub last_test_status: Option<String>,
    pub last_tested_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

impl NotificationChannelRecord {
    #[must_use]
    pub fn to_entity(&self) -> NotificationChannelEntity {
        NotificationChannelEntity {
            id: self.id,
            external_id: self.external_id,
            tenant_user_id: self.tenant_user_id,
            channel_type: self.channel_type,
            name: self.name.clone(),
            is_enabled: self.is_enabled,
            quiet_iana_timezone: self.quiet_iana_timezone.clone(),
            allow_urgent_override: self.allow_urgent_override,
            daily_digest_enabled: self.daily_digest_enabled,
        }
    }

    #[must_use]
    pub fn masked_target(&self) -> String {
        self.config_json
            .get("masked_target")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("{}:****", channel_kind_to_db_str(self.channel_type)))
    }

    #[must_use]
    pub fn digest_send_time_local(&self) -> NaiveTime {
        self.config_json
            .get("digest_send_time_local")
            .and_then(Value::as_str)
            .and_then(|s| NaiveTime::parse_from_str(s.trim(), "%H:%M").ok())
            .unwrap_or_else(|| NaiveTime::from_hms_opt(9, 0, 0).expect("valid time"))
    }

    #[must_use]
    pub fn digest_timezone(&self) -> &str {
        self.config_json
            .get("digest_timezone")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.quiet_iana_timezone)
    }
}

#[derive(Clone, Debug)]
pub struct CreateChannelDbInput {
    pub scope: NotificationScope,
    pub channel_type: NotificationChannelKind,
    pub name: String,
    pub safe_config_json: Value,
    pub secrets_plaintext: Vec<u8>,
    pub is_enabled: bool,
    pub quiet_hours_start: Option<NaiveTime>,
    pub quiet_hours_end: Option<NaiveTime>,
    pub quiet_iana_timezone: String,
    pub allow_urgent_override: bool,
    pub daily_digest_enabled: bool,
}

#[derive(Clone, Debug)]
pub struct UpdateChannelDbInput {
    pub name: Option<String>,
    pub safe_config_json: Option<Value>,
    pub secrets_plaintext: Option<Vec<u8>>,
    pub is_enabled: Option<bool>,
    pub scope: Option<NotificationScope>,
}

#[derive(Clone, Debug)]
pub struct NotificationSubscriptionRecord {
    pub id: Uuid,
    pub channel_id: NotificationChannelId,
    pub tenant_user_id: UserId,
    pub event_type: String,
    pub min_severity: NotificationSeverity,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationRuleRecord {
    pub id: Uuid,
    pub owner_user_id: UserId,
    pub channel_id: NotificationChannelId,
    pub categories: Vec<String>,
    pub min_severity: NotificationSeverity,
    pub quiet_hours_start: Option<NaiveTime>,
    pub quiet_hours_end: Option<NaiveTime>,
    pub timezone: String,
    pub urgent_bypass_quiet_hours: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub struct CreateOrUpdateRuleDbInput {
    pub channel_id: NotificationChannelId,
    pub categories: Vec<String>,
    pub min_severity: NotificationSeverity,
    pub quiet_hours_start: Option<NaiveTime>,
    pub quiet_hours_end: Option<NaiveTime>,
    pub timezone: Option<String>,
    pub urgent_bypass_quiet_hours: bool,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDigestConfigRecord {
    pub enabled: bool,
    pub send_time_local: String,
    pub timezone: String,
    pub channel_ids: Vec<NotificationChannelId>,
}

#[derive(Clone, Debug, Default)]
pub struct NotificationOutboxFilter {
    pub status: Option<NotificationOutboxStatus>,
}

#[derive(Clone, Debug)]
pub struct NotificationRoutingCandidate {
    pub channel: NotificationChannelRecord,
    pub subscriptions: Vec<NotificationSubscriptionRecord>,
}

#[derive(Clone, Debug)]
pub struct ClaimedDispatchRecord {
    pub outbox: NotificationOutboxRow,
    pub channel: NotificationChannelRecord,
}

#[derive(Clone, Debug)]
pub struct D16Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D16Repo {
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
    pub fn system_pool(&self) -> &PgPool {
        self.system_pool.as_ref().unwrap_or(&self.pool)
    }

    /// Create a notification channel with AES-GCM encrypted secrets (`SecretCipher`),
    /// AAD-bound to `notification_channel:{id}:{key_version}`, under forced RLS.
    pub async fn create_channel(
        &self,
        principal: &AuthPrincipal,
        input: &CreateChannelDbInput,
        cipher: &dyn SecretCipher,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<NotificationChannelRecord> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let created =
            Self::create_channel_in_tx(&mut tx, principal, input, cipher, request_id, source_ip)
                .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(created)
    }

    pub async fn create_channel_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        input: &CreateChannelDbInput,
        cipher: &dyn SecretCipher,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<NotificationChannelRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot create notification channels",
            ));
        }
        if input.scope == NotificationScope::SystemFault && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may configure system_fault notification channels",
            ));
        }
        let name = input.name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "channel name must be 1..=128 characters",
            ));
        }
        let tz = if input.quiet_iana_timezone.trim().is_empty() {
            "UTC"
        } else {
            input.quiet_iana_timezone.trim()
        };
        parse_iana_timezone(tz)?;

        let channel_id = NotificationChannelId::new_v4();
        let key_version = cipher.current_key_version();
        let aad = build_channel_aad(channel_id, key_version);
        let encrypted = cipher.encrypt(&aad, &input.secrets_plaintext)?;

        let tenant_user_id = match input.scope {
            NotificationScope::SystemFault => None,
            NotificationScope::User => Some(principal.user_id.0),
        };

        let row = sqlx::query(
            "INSERT INTO notification_channels (
                id, tenant_user_id, scope, channel_type, name, config_json,
                encrypted_secrets, key_version, nonce, is_enabled,
                quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                allow_urgent_override, daily_digest_enabled
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
             RETURNING id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                       encrypted_secrets, key_version, nonce, is_enabled,
                       quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                       allow_urgent_override, daily_digest_enabled,
                       last_test_status, last_tested_at, created_at, updated_at, deleted_at",
        )
        .bind(channel_id.0)
        .bind(tenant_user_id)
        .bind(input.scope.as_db_str())
        .bind(channel_kind_to_db_str(input.channel_type))
        .bind(name)
        .bind(&input.safe_config_json)
        .bind(&encrypted.ciphertext)
        .bind(encrypted.key_version)
        .bind(&encrypted.nonce)
        .bind(input.is_enabled)
        .bind(input.quiet_hours_start)
        .bind(input.quiet_hours_end)
        .bind(tz)
        .bind(input.allow_urgent_override)
        .bind(input.daily_digest_enabled)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_db_err)?;

        let record = row_to_channel(&row)?;
        append_d16_audit_in_tx(
            tx,
            principal,
            record.tenant_user_id,
            source_ip,
            request_id,
            "notification_channel.created",
            None,
            Some(json!({
                "channel_id": record.id.0,
                "scope": record.scope.as_db_str(),
                "channel_type": channel_kind_to_db_str(record.channel_type),
                "is_enabled": record.is_enabled,
                "masked_target": record.masked_target(),
            })),
        )
        .await?;

        Ok(record)
    }

    pub async fn get_channel(
        &self,
        principal: &AuthPrincipal,
        id: NotificationChannelId,
    ) -> CoreResult<Option<NotificationChannelRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                    encrypted_secrets, key_version, nonce, is_enabled,
                    quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                    allow_urgent_override, daily_digest_enabled,
                    last_test_status, last_tested_at, created_at, updated_at, deleted_at
             FROM notification_channels
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        row.as_ref().map(row_to_channel).transpose()
    }

    pub async fn list_channels(
        &self,
        principal: &AuthPrincipal,
        limit: u32,
        cursor: Option<&ChannelKeysetCursor>,
        sort_by: ChannelSortBy,
        sort_dir: SortDir,
    ) -> CoreResult<(Vec<NotificationChannelRecord>, bool)> {
        let bounded = i64::from(limit.clamp(1, 200));
        let fetch_limit = bounded + 1;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let rows = match (sort_by, sort_dir) {
            (ChannelSortBy::CreatedAt, SortDir::Desc) => sqlx::query(
                "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                            encrypted_secrets, key_version, nonce, is_enabled,
                            quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                            allow_urgent_override, daily_digest_enabled,
                            last_test_status, last_tested_at, created_at, updated_at, deleted_at
                     FROM notification_channels
                     WHERE deleted_at IS NULL
                       AND ($1::timestamptz IS NULL OR (created_at, id) < ($1, $2))
                     ORDER BY created_at DESC, id DESC
                     LIMIT $3",
            )
            .bind(cursor.and_then(|c| c.created_at))
            .bind(cursor.map(|c| c.id))
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_db_err)?,
            (ChannelSortBy::CreatedAt, SortDir::Asc) => sqlx::query(
                "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                            encrypted_secrets, key_version, nonce, is_enabled,
                            quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                            allow_urgent_override, daily_digest_enabled,
                            last_test_status, last_tested_at, created_at, updated_at, deleted_at
                     FROM notification_channels
                     WHERE deleted_at IS NULL
                       AND ($1::timestamptz IS NULL OR (created_at, id) > ($1, $2))
                     ORDER BY created_at ASC, id ASC
                     LIMIT $3",
            )
            .bind(cursor.and_then(|c| c.created_at))
            .bind(cursor.map(|c| c.id))
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_db_err)?,
            (ChannelSortBy::Name, SortDir::Desc) => sqlx::query(
                "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                            encrypted_secrets, key_version, nonce, is_enabled,
                            quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                            allow_urgent_override, daily_digest_enabled,
                            last_test_status, last_tested_at, created_at, updated_at, deleted_at
                     FROM notification_channels
                     WHERE deleted_at IS NULL
                       AND ($1::text IS NULL OR (name, id) < ($1, $2))
                     ORDER BY name DESC, id DESC
                     LIMIT $3",
            )
            .bind(cursor.and_then(|c| c.name.as_deref()))
            .bind(cursor.map(|c| c.id))
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_db_err)?,
            (ChannelSortBy::Name, SortDir::Asc) => sqlx::query(
                "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                            encrypted_secrets, key_version, nonce, is_enabled,
                            quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                            allow_urgent_override, daily_digest_enabled,
                            last_test_status, last_tested_at, created_at, updated_at, deleted_at
                     FROM notification_channels
                     WHERE deleted_at IS NULL
                       AND ($1::text IS NULL OR (name, id) > ($1, $2))
                     ORDER BY name ASC, id ASC
                     LIMIT $3",
            )
            .bind(cursor.and_then(|c| c.name.as_deref()))
            .bind(cursor.map(|c| c.id))
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_db_err)?,
        };

        tx.commit().await.map_err(map_db_err)?;

        let has_more = rows.len() > (bounded as usize);
        let take_n = (bounded as usize).min(rows.len());
        let mut out = Vec::with_capacity(take_n);
        for row in &rows[..take_n] {
            out.push(row_to_channel(row)?);
        }
        Ok((out, has_more))
    }

    pub async fn update_channel(
        &self,
        principal: &AuthPrincipal,
        id: NotificationChannelId,
        patch: &UpdateChannelDbInput,
        cipher: &dyn SecretCipher,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<Option<NotificationChannelRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let updated = Self::update_channel_in_tx(
            &mut tx, principal, id, patch, cipher, request_id, source_ip,
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(updated)
    }

    pub async fn update_channel_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        id: NotificationChannelId,
        patch: &UpdateChannelDbInput,
        cipher: &dyn SecretCipher,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<Option<NotificationChannelRecord>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot update notification channels",
            ));
        }
        let existing_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                    encrypted_secrets, key_version, nonce, is_enabled,
                    quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                    allow_urgent_override, daily_digest_enabled,
                    last_test_status, last_tested_at, created_at, updated_at, deleted_at
             FROM notification_channels
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?;

        let Some(existing_pg) = existing_row else {
            return Ok(None);
        };
        let existing = row_to_channel(&existing_pg)?;

        if let Some(new_scope) = patch.scope {
            if new_scope != existing.scope && !principal.role.is_super_admin() {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "only super_admin may change channel system_fault scope",
                ));
            }
        }

        let new_scope = patch.scope.unwrap_or(existing.scope);
        let new_tenant_user_id = match new_scope {
            NotificationScope::SystemFault => None,
            NotificationScope::User => Some(existing.tenant_user_id.unwrap_or(principal.user_id).0),
        };
        let new_name = match &patch.name {
            Some(n) => {
                let t = n.trim();
                if t.is_empty() || t.len() > 128 {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "channel name must be 1..=128 characters",
                    ));
                }
                t.to_string()
            }
            None => existing.name.clone(),
        };
        let new_config = patch
            .safe_config_json
            .clone()
            .unwrap_or_else(|| existing.config_json.clone());
        let new_enabled = patch.is_enabled.unwrap_or(existing.is_enabled);

        let encrypted = if let Some(ref pt) = patch.secrets_plaintext {
            let kv = cipher.current_key_version();
            let aad = build_channel_aad(id, kv);
            cipher.encrypt(&aad, pt)?
        } else {
            existing.encrypted_secrets.clone()
        };

        let updated_row = sqlx::query(
            "UPDATE notification_channels
             SET tenant_user_id = $2,
                 scope = $3,
                 name = $4,
                 config_json = $5,
                 encrypted_secrets = $6,
                 key_version = $7,
                 nonce = $8,
                 is_enabled = $9,
                 updated_at = now()
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                       encrypted_secrets, key_version, nonce, is_enabled,
                       quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                       allow_urgent_override, daily_digest_enabled,
                       last_test_status, last_tested_at, created_at, updated_at, deleted_at",
        )
        .bind(id.0)
        .bind(new_tenant_user_id)
        .bind(new_scope.as_db_str())
        .bind(&new_name)
        .bind(&new_config)
        .bind(&encrypted.ciphertext)
        .bind(encrypted.key_version)
        .bind(&encrypted.nonce)
        .bind(new_enabled)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_db_err)?;

        let updated = row_to_channel(&updated_row)?;
        append_d16_audit_in_tx(
            tx,
            principal,
            updated.tenant_user_id,
            source_ip,
            request_id,
            "notification_channel.updated",
            Some(json!({
                "channel_id": existing.id.0,
                "is_enabled": existing.is_enabled,
                "masked_target": existing.masked_target(),
            })),
            Some(json!({
                "channel_id": updated.id.0,
                "is_enabled": updated.is_enabled,
                "masked_target": updated.masked_target(),
            })),
        )
        .await?;

        Ok(Some(updated))
    }

    /// Soft-delete a channel. Blocks with `ResourceConflict` (`409`) if the channel is the last
    /// active enabled channel for a user with an active destruction countdown (`openapi.yaml`).
    pub async fn delete_channel(
        &self,
        principal: &AuthPrincipal,
        id: NotificationChannelId,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let deleted =
            Self::delete_channel_in_tx(&mut tx, principal, id, request_id, source_ip).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(deleted)
    }

    pub async fn delete_channel_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        id: NotificationChannelId,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<bool> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot delete notification channels",
            ));
        }

        let existing_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                    encrypted_secrets, key_version, nonce, is_enabled,
                    quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                    allow_urgent_override, daily_digest_enabled,
                    last_test_status, last_tested_at, created_at, updated_at, deleted_at
             FROM notification_channels
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?;

        let Some(existing_pg) = existing_row else {
            return Ok(false);
        };
        let existing = row_to_channel(&existing_pg)?;

        if existing.scope == NotificationScope::SystemFault && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may delete system_fault notification channels",
            ));
        }

        if let Some(owner_uid) = existing.tenant_user_id {
            let active_countdowns: i64 = sqlx::query_scalar(
                "SELECT count(*)
                 FROM destruction_countdowns
                 WHERE tenant_user_id = $1
                   AND status IN (
                       'pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying',
                       'snapshotting_prereq', 'committing'
                   )",
            )
            .bind(owner_uid.0)
            .fetch_one(&mut **tx)
            .await
            .map_err(map_db_err)?;

            if active_countdowns > 0 {
                let remaining_enabled: i64 = sqlx::query_scalar(
                    "SELECT count(*)
                     FROM notification_channels
                     WHERE tenant_user_id = $1
                       AND id <> $2
                       AND is_enabled = true
                       AND deleted_at IS NULL",
                )
                .bind(owner_uid.0)
                .bind(id.0)
                .fetch_one(&mut **tx)
                .await
                .map_err(map_db_err)?;

                if remaining_enabled == 0 {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        "cannot delete last active notification channel while a destruction countdown is active",
                    ));
                }
            }
        }

        sqlx::query("DELETE FROM notification_subscriptions WHERE channel_id = $1")
            .bind(id.0)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

        sqlx::query(
            "UPDATE notification_channels
             SET deleted_at = now(), is_enabled = false, updated_at = now()
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id.0)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;

        append_d16_audit_in_tx(
            tx,
            principal,
            existing.tenant_user_id,
            source_ip,
            request_id,
            "notification_channel.deleted",
            Some(json!({
                "channel_id": existing.id.0,
                "scope": existing.scope.as_db_str(),
                "masked_target": existing.masked_target(),
            })),
            None,
        )
        .await?;

        Ok(true)
    }

    pub async fn record_channel_test_result(
        &self,
        principal: &AuthPrincipal,
        id: NotificationChannelId,
        succeeded: bool,
        tested_at: DateTime<Utc>,
    ) -> CoreResult<Option<NotificationChannelRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let status = if succeeded { "succeeded" } else { "failed" };
        let row = sqlx::query(
            "UPDATE notification_channels
             SET last_test_status = $2,
                 last_tested_at = $3,
                 updated_at = now()
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                       encrypted_secrets, key_version, nonce, is_enabled,
                       quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                       allow_urgent_override, daily_digest_enabled,
                       last_test_status, last_tested_at, created_at, updated_at, deleted_at",
        )
        .bind(id.0)
        .bind(status)
        .bind(tested_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        row.as_ref().map(row_to_channel).transpose()
    }

    pub fn decrypt_channel_secrets(
        record: &NotificationChannelRecord,
        cipher: &dyn SecretCipher,
    ) -> CoreResult<Value> {
        let aad = build_channel_aad(record.id, record.encrypted_secrets.key_version);
        let pt = cipher.decrypt(&aad, &record.encrypted_secrets)?;
        serde_json::from_slice(pt.as_slice()).map_err(|e| {
            CoreError::new(
                ErrorCode::EncryptionError,
                format!("failed to parse decrypted channel secrets: {e}"),
            )
        })
    }

    pub async fn list_egress_allowlist_entries(&self) -> CoreResult<Vec<(IpNet, String, String)>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let rows = sqlx::query(
            "SELECT cidr, purpose, description
             FROM egress_allowlist_cidrs
             ORDER BY cidr ASC, id ASC",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let cidr: IpNet = row.try_get("cidr").map_err(map_db_err)?;
            let purpose: String = row.try_get("purpose").map_err(map_db_err)?;
            let description: String = row.try_get("description").map_err(map_db_err)?;
            out.push((cidr, purpose, description));
        }
        Ok(out)
    }

    // ========================================================================
    // Rules / Subscriptions & Quiet Hours
    // ========================================================================

    pub async fn create_rule(
        &self,
        principal: &AuthPrincipal,
        input: &CreateOrUpdateRuleDbInput,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<NotificationRuleRecord> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rule =
            Self::create_rule_in_tx(&mut tx, principal, input, request_id, source_ip).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rule)
    }

    pub async fn create_rule_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        input: &CreateOrUpdateRuleDbInput,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<NotificationRuleRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot create notification rules",
            ));
        }
        let categories = normalize_categories(&input.categories)?;
        if input.quiet_hours_start.is_some() ^ input.quiet_hours_end.is_some() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "quiet_hours_start and quiet_hours_end must either both be set or both be null",
            ));
        }

        let chan_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                    encrypted_secrets, key_version, nonce, is_enabled,
                    quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                    allow_urgent_override, daily_digest_enabled,
                    last_test_status, last_tested_at, created_at, updated_at, deleted_at
             FROM notification_channels
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(input.channel_id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::NotFound,
                format!("notification channel {} not found", input.channel_id.0),
            )
        })?;

        let channel = row_to_channel(&chan_row)?;
        let Some(owner_uid) = channel.tenant_user_id else {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "system_fault channels receive system faults automatically and cannot bind user subscription rules",
            ));
        };

        let tz = match input
            .timezone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(t) => {
                parse_iana_timezone(t)?;
                t.to_string()
            }
            None => channel.quiet_iana_timezone.clone(),
        };

        let sev_str = severity_to_db_str(input.min_severity);
        let mut first_sub_id: Option<Uuid> = None;

        for cat in &categories {
            let sub_id: Uuid = sqlx::query_scalar(
                "INSERT INTO notification_subscriptions (
                    channel_id, tenant_user_id, event_type, min_severity, is_enabled
                 ) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (channel_id, event_type) DO UPDATE
                 SET min_severity = EXCLUDED.min_severity,
                     is_enabled = EXCLUDED.is_enabled
                 RETURNING id",
            )
            .bind(channel.id.0)
            .bind(owner_uid.0)
            .bind(cat)
            .bind(sev_str)
            .bind(input.enabled)
            .fetch_one(&mut **tx)
            .await
            .map_err(map_db_err)?;

            if first_sub_id.is_none() {
                first_sub_id = Some(sub_id);
            }
        }

        let rule_id = first_sub_id.expect("categories validated non-empty");
        let mut cfg = channel.config_json.clone();
        set_rule_group_in_config(&mut cfg, rule_id, &categories);

        let effective_qh_start =
            if input.quiet_hours_start.is_some() || input.quiet_hours_end.is_some() {
                input.quiet_hours_start
            } else {
                channel.quiet_hours_start
            };
        let effective_qh_end =
            if input.quiet_hours_start.is_some() || input.quiet_hours_end.is_some() {
                input.quiet_hours_end
            } else {
                channel.quiet_hours_end
            };

        sqlx::query(
            "UPDATE notification_channels
             SET config_json = $2,
                 quiet_hours_start = $3,
                 quiet_hours_end = $4,
                 quiet_iana_timezone = $5,
                 allow_urgent_override = $6,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(channel.id.0)
        .bind(&cfg)
        .bind(effective_qh_start)
        .bind(effective_qh_end)
        .bind(&tz)
        .bind(input.urgent_bypass_quiet_hours)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;

        append_d16_audit_in_tx(
            tx,
            principal,
            Some(owner_uid),
            source_ip,
            request_id,
            "notification_rule.created",
            None,
            Some(json!({
                "rule_id": rule_id,
                "channel_id": channel.id.0,
                "categories": categories,
                "min_severity": sev_str,
                "enabled": input.enabled,
            })),
        )
        .await?;

        Ok(NotificationRuleRecord {
            id: rule_id,
            owner_user_id: owner_uid,
            channel_id: channel.id,
            categories,
            min_severity: input.min_severity,
            quiet_hours_start: effective_qh_start,
            quiet_hours_end: effective_qh_end,
            timezone: tz,
            urgent_bypass_quiet_hours: input.urgent_bypass_quiet_hours,
            enabled: input.enabled,
        })
    }

    pub async fn list_rules(
        &self,
        principal: &AuthPrincipal,
        limit: u32,
        cursor_id: Option<Uuid>,
        sort_dir: SortDir,
    ) -> CoreResult<(Vec<NotificationRuleRecord>, bool)> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let mut rules = Self::load_all_visible_rules_in_tx(&mut tx).await?;
        tx.commit().await.map_err(map_db_err)?;

        match sort_dir {
            SortDir::Asc => rules.sort_by_key(|a| a.id),
            SortDir::Desc => rules.sort_by_key(|a| std::cmp::Reverse(a.id)),
        }

        if let Some(cid) = cursor_id {
            rules.retain(|r| match sort_dir {
                SortDir::Asc => r.id > cid,
                SortDir::Desc => r.id < cid,
            });
        }

        let bounded = limit.clamp(1, 200) as usize;
        let has_more = rules.len() > bounded;
        rules.truncate(bounded);
        Ok((rules, has_more))
    }

    pub async fn get_rule(
        &self,
        principal: &AuthPrincipal,
        rule_id: Uuid,
    ) -> CoreResult<Option<NotificationRuleRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rules = Self::load_all_visible_rules_in_tx(&mut tx).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rules.into_iter().find(|r| r.id == rule_id))
    }

    pub async fn update_rule(
        &self,
        principal: &AuthPrincipal,
        rule_id: Uuid,
        input: &CreateOrUpdateRuleDbInput,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<Option<NotificationRuleRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let updated =
            Self::update_rule_in_tx(&mut tx, principal, rule_id, input, request_id, source_ip)
                .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(updated)
    }

    pub async fn update_rule_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        rule_id: Uuid,
        input: &CreateOrUpdateRuleDbInput,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<Option<NotificationRuleRecord>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot update notification rules",
            ));
        }
        let categories = normalize_categories(&input.categories)?;
        if input.quiet_hours_start.is_some() ^ input.quiet_hours_end.is_some() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "quiet_hours_start and quiet_hours_end must either both be set or both be null",
            ));
        }

        let rules = Self::load_all_visible_rules_in_tx(tx).await?;
        let Some(existing_rule) = rules.into_iter().find(|r| r.id == rule_id) else {
            return Ok(None);
        };

        let chan_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                    encrypted_secrets, key_version, nonce, is_enabled,
                    quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                    allow_urgent_override, daily_digest_enabled,
                    last_test_status, last_tested_at, created_at, updated_at, deleted_at
             FROM notification_channels
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(existing_rule.channel_id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "notification channel not found"))?;
        let channel = row_to_channel(&chan_row)?;
        let owner_uid = existing_rule.owner_user_id;

        if input.channel_id != existing_rule.channel_id {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "rule channel_id cannot be changed on update",
            ));
        }

        let new_set: HashSet<&str> = categories.iter().map(String::as_str).collect();
        for old_cat in &existing_rule.categories {
            if !new_set.contains(old_cat.as_str()) {
                sqlx::query(
                    "DELETE FROM notification_subscriptions
                     WHERE channel_id = $1 AND event_type = $2",
                )
                .bind(channel.id.0)
                .bind(old_cat)
                .execute(&mut **tx)
                .await
                .map_err(map_db_err)?;
            }
        }

        let sev_str = severity_to_db_str(input.min_severity);
        for cat in &categories {
            sqlx::query(
                "INSERT INTO notification_subscriptions (
                    id, channel_id, tenant_user_id, event_type, min_severity, is_enabled
                 ) VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (channel_id, event_type) DO UPDATE
                 SET min_severity = EXCLUDED.min_severity,
                     is_enabled = EXCLUDED.is_enabled",
            )
            .bind(if cat == &categories[0] {
                rule_id
            } else {
                Uuid::new_v4()
            })
            .bind(channel.id.0)
            .bind(owner_uid.0)
            .bind(cat)
            .bind(sev_str)
            .bind(input.enabled)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;
        }

        let tz = match input
            .timezone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(t) => {
                parse_iana_timezone(t)?;
                t.to_string()
            }
            None => channel.quiet_iana_timezone.clone(),
        };

        let mut cfg = channel.config_json.clone();
        set_rule_group_in_config(&mut cfg, rule_id, &categories);

        sqlx::query(
            "UPDATE notification_channels
             SET config_json = $2,
                 quiet_hours_start = $3,
                 quiet_hours_end = $4,
                 quiet_iana_timezone = $5,
                 allow_urgent_override = $6,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(channel.id.0)
        .bind(&cfg)
        .bind(input.quiet_hours_start)
        .bind(input.quiet_hours_end)
        .bind(&tz)
        .bind(input.urgent_bypass_quiet_hours)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;

        append_d16_audit_in_tx(
            tx,
            principal,
            Some(owner_uid),
            source_ip,
            request_id,
            "notification_rule.updated",
            Some(json!({ "rule_id": rule_id, "categories": existing_rule.categories })),
            Some(json!({ "rule_id": rule_id, "categories": categories, "enabled": input.enabled })),
        )
        .await?;

        Ok(Some(NotificationRuleRecord {
            id: rule_id,
            owner_user_id: owner_uid,
            channel_id: channel.id,
            categories,
            min_severity: input.min_severity,
            quiet_hours_start: input.quiet_hours_start,
            quiet_hours_end: input.quiet_hours_end,
            timezone: tz,
            urgent_bypass_quiet_hours: input.urgent_bypass_quiet_hours,
            enabled: input.enabled,
        }))
    }

    pub async fn delete_rule(
        &self,
        principal: &AuthPrincipal,
        rule_id: Uuid,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let deleted =
            Self::delete_rule_in_tx(&mut tx, principal, rule_id, request_id, source_ip).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(deleted)
    }

    pub async fn delete_rule_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        rule_id: Uuid,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<bool> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot delete notification rules",
            ));
        }

        let rules = Self::load_all_visible_rules_in_tx(tx).await?;
        let Some(existing_rule) = rules.into_iter().find(|r| r.id == rule_id) else {
            return Ok(false);
        };

        for cat in &existing_rule.categories {
            sqlx::query(
                "DELETE FROM notification_subscriptions
                 WHERE channel_id = $1 AND event_type = $2",
            )
            .bind(existing_rule.channel_id.0)
            .bind(cat)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;
        }

        if let Some(cfg) = sqlx::query_scalar::<_, Value>(
            "SELECT config_json FROM notification_channels WHERE id = $1 FOR UPDATE",
        )
        .bind(existing_rule.channel_id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?
        {
            let mut next_cfg = cfg;
            remove_rule_group_from_config(&mut next_cfg, rule_id);
            sqlx::query(
                "UPDATE notification_channels SET config_json = $2, updated_at = now() WHERE id = $1",
            )
            .bind(existing_rule.channel_id.0)
            .bind(&next_cfg)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;
        }

        append_d16_audit_in_tx(
            tx,
            principal,
            Some(existing_rule.owner_user_id),
            source_ip,
            request_id,
            "notification_rule.deleted",
            Some(json!({ "rule_id": rule_id, "channel_id": existing_rule.channel_id.0 })),
            None,
        )
        .await?;

        Ok(true)
    }

    async fn load_all_visible_rules_in_tx(
        tx: &mut Transaction<'_, Postgres>,
    ) -> CoreResult<Vec<NotificationRuleRecord>> {
        let rows = sqlx::query(
            "SELECT s.id AS sub_id, s.channel_id, s.tenant_user_id, s.event_type,
                    s.min_severity, s.is_enabled AS sub_enabled,
                    c.config_json, c.quiet_hours_start, c.quiet_hours_end,
                    c.quiet_iana_timezone, c.allow_urgent_override
             FROM notification_subscriptions s
             JOIN notification_channels c ON c.id = s.channel_id
             WHERE c.deleted_at IS NULL
             ORDER BY s.created_at ASC, s.id ASC",
        )
        .fetch_all(&mut **tx)
        .await
        .map_err(map_db_err)?;

        #[derive(Clone)]
        struct SubEntry {
            sub_id: Uuid,
            channel_id: NotificationChannelId,
            owner_user_id: UserId,
            event_type: String,
            min_severity: NotificationSeverity,
            enabled: bool,
            qh_start: Option<NaiveTime>,
            qh_end: Option<NaiveTime>,
            tz: String,
            urgent_bypass: bool,
            config_json: Value,
        }

        let mut by_channel: BTreeMap<Uuid, Vec<SubEntry>> = BTreeMap::new();
        for row in rows {
            let channel_uuid: Uuid = row.try_get("channel_id").map_err(map_db_err)?;
            let sev_str: String = row.try_get("min_severity").map_err(map_db_err)?;
            let entry = SubEntry {
                sub_id: row.try_get("sub_id").map_err(map_db_err)?,
                channel_id: NotificationChannelId::from(channel_uuid),
                owner_user_id: UserId::from(
                    row.try_get::<Uuid, _>("tenant_user_id")
                        .map_err(map_db_err)?,
                ),
                event_type: row.try_get("event_type").map_err(map_db_err)?,
                min_severity: severity_from_db_str(&sev_str)?,
                enabled: row.try_get("sub_enabled").map_err(map_db_err)?,
                qh_start: row.try_get("quiet_hours_start").map_err(map_db_err)?,
                qh_end: row.try_get("quiet_hours_end").map_err(map_db_err)?,
                tz: row.try_get("quiet_iana_timezone").map_err(map_db_err)?,
                urgent_bypass: row.try_get("allow_urgent_override").map_err(map_db_err)?,
                config_json: row.try_get("config_json").map_err(map_db_err)?,
            };
            by_channel.entry(channel_uuid).or_default().push(entry);
        }

        let mut out = Vec::new();
        for (_ch_id, entries) in by_channel {
            let first = &entries[0];
            let mut claimed: HashSet<String> = HashSet::new();

            if let Some(groups) = first
                .config_json
                .get("rule_groups")
                .and_then(Value::as_object)
            {
                for (gid_str, cats_val) in groups {
                    let Ok(gid) = Uuid::parse_str(gid_str) else {
                        continue;
                    };
                    let Some(arr) = cats_val.as_array() else {
                        continue;
                    };
                    let mut group_cats = Vec::new();
                    let mut matched_entries = Vec::new();
                    for item in arr {
                        if let Some(cat) = item.as_str() {
                            if let Some(e) = entries.iter().find(|e| e.event_type == cat) {
                                if claimed.insert(cat.to_string()) {
                                    group_cats.push(cat.to_string());
                                    matched_entries.push(e);
                                }
                            }
                        }
                    }
                    if !group_cats.is_empty() {
                        let ref_e = matched_entries[0];
                        out.push(NotificationRuleRecord {
                            id: gid,
                            owner_user_id: ref_e.owner_user_id,
                            channel_id: ref_e.channel_id,
                            categories: group_cats,
                            min_severity: ref_e.min_severity,
                            quiet_hours_start: ref_e.qh_start,
                            quiet_hours_end: ref_e.qh_end,
                            timezone: ref_e.tz.clone(),
                            urgent_bypass_quiet_hours: ref_e.urgent_bypass,
                            enabled: matched_entries.iter().any(|e| e.enabled),
                        });
                    }
                }
            }

            for e in &entries {
                if !claimed.contains(&e.event_type) {
                    out.push(NotificationRuleRecord {
                        id: e.sub_id,
                        owner_user_id: e.owner_user_id,
                        channel_id: e.channel_id,
                        categories: vec![e.event_type.clone()],
                        min_severity: e.min_severity,
                        quiet_hours_start: e.qh_start,
                        quiet_hours_end: e.qh_end,
                        timezone: e.tz.clone(),
                        urgent_bypass_quiet_hours: e.urgent_bypass,
                        enabled: e.enabled,
                    });
                }
            }
        }

        Ok(out)
    }

    /// Disable matching subscriptions via cryptographically verified unsubscribe claims.
    pub async fn unsubscribe_channel_event_verified(
        &self,
        user_id: UserId,
        channel_id: NotificationChannelId,
        event_type: &str,
    ) -> CoreResult<bool> {
        let mut sys_tx = begin_worker_tx(self.system_pool()).await?;
        let user_row = sqlx::query(
            "SELECT role, status, deleted_at
             FROM users
             WHERE id = $1",
        )
        .bind(user_id.0)
        .fetch_optional(&mut *sys_tx)
        .await
        .map_err(map_db_err)?;
        sys_tx.commit().await.map_err(map_db_err)?;

        let Some(u) = user_row else {
            return Ok(false);
        };
        if u.try_get::<Option<DateTime<Utc>>, _>("deleted_at")
            .map_err(map_db_err)?
            .is_some()
        {
            return Ok(false);
        }
        let role_str: String = u.try_get("role").map_err(map_db_err)?;
        let role = match role_str.as_str() {
            "super_admin" => Role::SuperAdmin,
            "member" => Role::Member,
            "readonly" => Role::Readonly,
            _ => return Ok(false),
        };
        if !role.can_mutate() {
            return Ok(false);
        }

        let synthetic = AuthPrincipal {
            user_id,
            external_id: Uuid::nil(),
            username: String::new(),
            role,
            status: UserStatus::Active,
            token_version: 1,
            identity_type: cp_core::AuthIdentityType::System,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: None,
        };

        let mut rls_tx = begin_rls_tx(&self.pool, &synthetic).await?;
        let res = if event_type.trim() == "*" {
            sqlx::query(
                "UPDATE notification_subscriptions
                 SET is_enabled = false
                 WHERE channel_id = $1 AND tenant_user_id = $2",
            )
            .bind(channel_id.0)
            .bind(user_id.0)
            .execute(&mut *rls_tx)
            .await
            .map_err(map_db_err)?
        } else {
            sqlx::query(
                "UPDATE notification_subscriptions
                 SET is_enabled = false
                 WHERE channel_id = $1 AND tenant_user_id = $2
                   AND (event_type = $3 OR event_type = '*')",
            )
            .bind(channel_id.0)
            .bind(user_id.0)
            .bind(event_type.trim())
            .execute(&mut *rls_tx)
            .await
            .map_err(map_db_err)?
        };
        rls_tx.commit().await.map_err(map_db_err)?;
        Ok(res.rows_affected() > 0)
    }

    // ========================================================================
    // Digest Config, Buffer & Flush
    // ========================================================================

    pub async fn get_digest_config(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<NotificationDigestConfigRecord> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rows = sqlx::query(
            "SELECT id, config_json, quiet_iana_timezone, daily_digest_enabled
             FROM notification_channels
             WHERE deleted_at IS NULL
               AND tenant_user_id = $1
             ORDER BY created_at ASC, id ASC",
        )
        .bind(principal.user_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let mut channel_ids = Vec::new();
        let mut send_time_local: Option<String> = None;
        let mut timezone: Option<String> = None;

        for row in rows {
            let id = NotificationChannelId::from(row.try_get::<Uuid, _>("id").map_err(map_db_err)?);
            let enabled: bool = row.try_get("daily_digest_enabled").map_err(map_db_err)?;
            let cfg: Value = row.try_get("config_json").map_err(map_db_err)?;
            let q_tz: String = row.try_get("quiet_iana_timezone").map_err(map_db_err)?;

            if send_time_local.is_none() {
                if let Some(t) = cfg.get("digest_send_time_local").and_then(Value::as_str) {
                    send_time_local = Some(t.to_string());
                }
            }
            if timezone.is_none() {
                if let Some(t) = cfg.get("digest_timezone").and_then(Value::as_str) {
                    timezone = Some(t.to_string());
                } else if enabled {
                    timezone = Some(q_tz);
                }
            }
            if enabled {
                channel_ids.push(id);
            }
        }

        let fallback_tz = if principal.iana_timezone.trim().is_empty() {
            "UTC".to_string()
        } else {
            principal.iana_timezone.clone()
        };

        Ok(NotificationDigestConfigRecord {
            enabled: !channel_ids.is_empty(),
            send_time_local: send_time_local.unwrap_or_else(|| "09:00".to_string()),
            timezone: timezone.unwrap_or(fallback_tz),
            channel_ids,
        })
    }

    pub async fn update_digest_config(
        &self,
        principal: &AuthPrincipal,
        cfg: &NotificationDigestConfigRecord,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<NotificationDigestConfigRecord> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let out = Self::update_digest_config_in_tx(&mut tx, principal, cfg, request_id, source_ip)
            .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(out)
    }

    pub async fn update_digest_config_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        cfg: &NotificationDigestConfigRecord,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<NotificationDigestConfigRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot update digest configuration",
            ));
        }
        let send_time =
            NaiveTime::parse_from_str(cfg.send_time_local.trim(), "%H:%M").map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "send_time_local must be HH:MM in 24-hour format",
                )
            })?;
        let send_time_str = send_time.format("%H:%M").to_string();
        let tz = if cfg.timezone.trim().is_empty() {
            "UTC"
        } else {
            cfg.timezone.trim()
        };
        parse_iana_timezone(tz)?;

        if cfg.enabled && cfg.channel_ids.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "at least one channel_id is required when daily digest is enabled",
            ));
        }

        let user_channels = sqlx::query(
            "SELECT id, config_json
             FROM notification_channels
             WHERE tenant_user_id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(principal.user_id.0)
        .fetch_all(&mut **tx)
        .await
        .map_err(map_db_err)?;

        let owned_ids: HashSet<Uuid> = user_channels
            .iter()
            .filter_map(|r| r.try_get::<Uuid, _>("id").ok())
            .collect();

        for ch_id in &cfg.channel_ids {
            if !owned_ids.contains(&ch_id.0) {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    format!("notification channel {} not found", ch_id.0),
                ));
            }
        }

        let selected: HashSet<Uuid> = cfg.channel_ids.iter().map(|c| c.0).collect();

        for row in user_channels {
            let id: Uuid = row.try_get("id").map_err(map_db_err)?;
            let mut ch_cfg: Value = row.try_get("config_json").map_err(map_db_err)?;
            if let Some(obj) = ch_cfg.as_object_mut() {
                obj.insert(
                    "digest_send_time_local".to_string(),
                    Value::String(send_time_str.clone()),
                );
                obj.insert("digest_timezone".to_string(), Value::String(tz.to_string()));
            }
            let enable_ch = cfg.enabled && selected.contains(&id);
            sqlx::query(
                "UPDATE notification_channels
                 SET daily_digest_enabled = $2,
                     config_json = $3,
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(id)
            .bind(enable_ch)
            .bind(&ch_cfg)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;
        }

        let effective_ids: Vec<NotificationChannelId> = if cfg.enabled {
            cfg.channel_ids.clone()
        } else {
            Vec::new()
        };

        append_d16_audit_in_tx(
            tx,
            principal,
            Some(principal.user_id),
            source_ip,
            request_id,
            "notification_digest.updated",
            None,
            Some(json!({
                "enabled": cfg.enabled,
                "send_time_local": send_time_str,
                "timezone": tz,
                "channel_ids": effective_ids.iter().map(|c| c.0).collect::<Vec<_>>(),
            })),
        )
        .await?;

        Ok(NotificationDigestConfigRecord {
            enabled: cfg.enabled,
            send_time_local: send_time_str,
            timezone: tz.to_string(),
            channel_ids: effective_ids,
        })
    }

    /// Buffer a non-urgent event into `notification_outbox` with `_digest_pending: true`
    /// and status `'suppressed'` until the daily digest flushes.
    pub async fn buffer_digest_event(
        &self,
        input: &EnqueueOutboxInput,
    ) -> CoreResult<OutboxEnqueueOutcome> {
        let mut payload = input.payload_redacted.clone();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("_digest_pending".to_string(), Value::Bool(true));
        } else {
            payload = json!({
                "data": payload,
                "_digest_pending": true,
            });
        }
        let dedupe_key = input.dedupe_key.clone().unwrap_or_else(|| {
            format!(
                "digest_buf:{}",
                canonical_event_channel_dedupe_key(input.event_id, input.channel_id)
            )
        });

        let mut tx = begin_worker_tx(self.system_pool()).await?;

        if let Some(existing_pair) = sqlx::query(
            "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
             FROM notification_outbox
             WHERE event_id = $1 AND channel_id = $2
             LIMIT 1",
        )
        .bind(input.event_id)
        .bind(input.channel_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?
        {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(OutboxEnqueueOutcome {
                row: row_to_outbox(&existing_pair)?,
                deduplicated: true,
            });
        }

        let inserted = sqlx::query(
            "INSERT INTO notification_outbox (
                tenant_user_id, channel_id, event_id, event_type, severity,
                dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                next_attempt_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'suppressed', 0, $8, $9)
             ON CONFLICT (dedupe_key) DO NOTHING
             RETURNING id, tenant_user_id, channel_id, event_id, event_type, severity,
                       dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                       next_attempt_at, provider_receipt_id, last_error, created_at, sent_at",
        )
        .bind(input.tenant_user_id.map(|u| u.0))
        .bind(input.channel_id.0)
        .bind(input.event_id)
        .bind(input.event_type.trim())
        .bind(severity_to_db_str(input.severity))
        .bind(&dedupe_key)
        .bind(&payload)
        .bind(input.max_attempts.max(1))
        .bind(input.next_attempt_at.unwrap_or_else(Utc::now))
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let outcome = if let Some(row) = inserted {
            OutboxEnqueueOutcome {
                row: row_to_outbox(&row)?,
                deduplicated: false,
            }
        } else {
            let existing = sqlx::query(
                "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                        dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                        next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
                 FROM notification_outbox
                 WHERE dedupe_key = $1",
            )
            .bind(&dedupe_key)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;
            OutboxEnqueueOutcome {
                row: row_to_outbox(&existing)?,
                deduplicated: true,
            }
        };

        tx.commit().await.map_err(map_db_err)?;
        Ok(outcome)
    }

    /// Flush buffered daily digest events into single aggregated `digest.daily_summary` outbox rows.
    pub async fn flush_due_digests(
        &self,
        now: DateTime<Utc>,
        force_all: bool,
    ) -> CoreResult<Vec<NotificationOutboxId>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        let channels = sqlx::query(
            "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                    encrypted_secrets, key_version, nonce, is_enabled,
                    quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                    allow_urgent_override, daily_digest_enabled,
                    last_test_status, last_tested_at, created_at, updated_at, deleted_at
             FROM notification_channels
             WHERE deleted_at IS NULL
               AND is_enabled = true
               AND daily_digest_enabled = true",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let mut flushed_ids = Vec::new();

        for ch_row in channels {
            let ch = row_to_channel(&ch_row)?;
            let tz = parse_iana_timezone(ch.digest_timezone())?;
            let local_dt = now.with_timezone(&tz);
            let local_date: NaiveDate = local_dt.date_naive();
            let send_time = ch.digest_send_time_local();

            let daily_dedupe_key = format!("digest:{}:{}", ch.id.0, local_date);

            if !force_all {
                if local_dt.time() < send_time {
                    continue;
                }
                let already_sent: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM notification_outbox WHERE dedupe_key = $1)",
                )
                .bind(&daily_dedupe_key)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;
                if already_sent {
                    continue;
                }
            }

            let buffered_rows = sqlx::query(
                "SELECT id, event_id, event_type, severity, payload_redacted, created_at
                 FROM notification_outbox
                 WHERE channel_id = $1
                   AND status = 'suppressed'
                   AND COALESCE((payload_redacted->>'_digest_pending')::boolean, false) = true
                 ORDER BY created_at ASC, id ASC
                 LIMIT 500
                 FOR UPDATE SKIP LOCKED",
            )
            .bind(ch.id.0)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_db_err)?;

            if buffered_rows.is_empty() {
                continue;
            }

            let mut items_summary = Vec::with_capacity(buffered_rows.len());
            let mut buffered_ids = Vec::with_capacity(buffered_rows.len());
            let mut max_sev = NotificationSeverity::Info;

            for b in &buffered_rows {
                let bid: Uuid = b.try_get("id").map_err(map_db_err)?;
                let ev_type: String = b.try_get("event_type").map_err(map_db_err)?;
                let sev_str: String = b.try_get("severity").map_err(map_db_err)?;
                let sev = severity_from_db_str(&sev_str)?;
                if sev > max_sev {
                    max_sev = sev;
                }
                let payload: Value = b.try_get("payload_redacted").map_err(map_db_err)?;
                let title = payload
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or(&ev_type);
                let summary = payload.get("summary").and_then(Value::as_str).unwrap_or("");
                buffered_ids.push(bid);
                items_summary.push(json!({
                    "event_type": ev_type,
                    "severity": sev_str,
                    "title": title,
                    "summary": summary,
                }));
            }

            let count = items_summary.len();
            let digest_event_id = Uuid::new_v4();
            let final_dedupe_key = if force_all {
                format!("digest:{}:{}:{}", ch.id.0, local_date, digest_event_id)
            } else {
                daily_dedupe_key
            };

            let summary_lines: Vec<String> = items_summary
                .iter()
                .take(20)
                .map(|it| {
                    format!(
                        "- [{}] {}: {}",
                        it["severity"].as_str().unwrap_or("info"),
                        it["event_type"].as_str().unwrap_or(""),
                        it["title"].as_str().unwrap_or("")
                    )
                })
                .collect();

            let digest_payload = json!({
                "event_id": digest_event_id.to_string(),
                "category": "digest.daily_summary",
                "severity": severity_to_db_str(max_sev),
                "title": format!("CloudPilot Daily Digest ({count} events)"),
                "summary": summary_lines.join("\n"),
                "beneficiary_user_id": ch.tenant_user_id.map(|u| u.0.to_string()),
                "details": {
                    "digest_date": local_date.to_string(),
                    "timezone": ch.digest_timezone(),
                    "event_count": count,
                    "items": items_summary,
                },
                "timestamp": now,
            });

            let inserted_id: Option<Uuid> = sqlx::query_scalar(
                "INSERT INTO notification_outbox (
                    tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at
                 ) VALUES ($1, $2, $3, 'digest.daily_summary', $4, $5, $6, 'pending', 0, 5, $7)
                 ON CONFLICT (dedupe_key) DO NOTHING
                 RETURNING id",
            )
            .bind(ch.tenant_user_id.map(|u| u.0))
            .bind(ch.id.0)
            .bind(digest_event_id)
            .bind(severity_to_db_str(max_sev))
            .bind(&final_dedupe_key)
            .bind(&digest_payload)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;

            if let Some(summary_outbox_id) = inserted_id {
                sqlx::query(
                    "UPDATE notification_outbox
                     SET payload_redacted = payload_redacted || jsonb_build_object('_digest_pending', false, '_digest_summary_id', $2::text)
                     WHERE id = ANY($1)",
                )
                .bind(&buffered_ids)
                .bind(summary_outbox_id)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                flushed_ids.push(NotificationOutboxId::from(summary_outbox_id));
            }
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(flushed_ids)
    }

    // ========================================================================
    // Routing, Dispatch Claiming, Auth Re-check & History / Receipts
    // ========================================================================

    pub async fn list_routing_candidates_worker(
        &self,
        tenant_user_id: Option<UserId>,
        include_system_fault: bool,
    ) -> CoreResult<Vec<NotificationRoutingCandidate>> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;

        let channel_rows = sqlx::query(
            "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                    encrypted_secrets, key_version, nonce, is_enabled,
                    quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                    allow_urgent_override, daily_digest_enabled,
                    last_test_status, last_tested_at, created_at, updated_at, deleted_at
             FROM notification_channels
             WHERE deleted_at IS NULL
               AND is_enabled = true
               AND (
                   ($1::uuid IS NOT NULL AND scope = 'user' AND tenant_user_id = $1)
                   OR ($2 = true AND scope = 'system_fault')
               )
             ORDER BY created_at ASC, id ASC",
        )
        .bind(tenant_user_id.map(|u| u.0))
        .bind(include_system_fault)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let mut channels = Vec::with_capacity(channel_rows.len());
        let mut ch_ids = Vec::with_capacity(channel_rows.len());
        for r in &channel_rows {
            let ch = row_to_channel(r)?;
            ch_ids.push(ch.id.0);
            channels.push(ch);
        }

        let sub_rows = if ch_ids.is_empty() {
            Vec::new()
        } else {
            sqlx::query(
                "SELECT id, channel_id, tenant_user_id, event_type, min_severity, is_enabled, created_at
                 FROM notification_subscriptions
                 WHERE channel_id = ANY($1)
                 ORDER BY created_at ASC, id ASC",
            )
            .bind(&ch_ids)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_db_err)?
        };

        tx.commit().await.map_err(map_db_err)?;

        let mut subs_by_ch: BTreeMap<Uuid, Vec<NotificationSubscriptionRecord>> = BTreeMap::new();
        for sr in sub_rows {
            let ch_uuid: Uuid = sr.try_get("channel_id").map_err(map_db_err)?;
            let sev_str: String = sr.try_get("min_severity").map_err(map_db_err)?;
            let sub = NotificationSubscriptionRecord {
                id: sr.try_get("id").map_err(map_db_err)?,
                channel_id: NotificationChannelId::from(ch_uuid),
                tenant_user_id: UserId::from(
                    sr.try_get::<Uuid, _>("tenant_user_id")
                        .map_err(map_db_err)?,
                ),
                event_type: sr.try_get("event_type").map_err(map_db_err)?,
                min_severity: severity_from_db_str(&sev_str)?,
                is_enabled: sr.try_get("is_enabled").map_err(map_db_err)?,
                created_at: sr.try_get("created_at").map_err(map_db_err)?,
            };
            subs_by_ch.entry(ch_uuid).or_default().push(sub);
        }

        let candidates = channels
            .into_iter()
            .map(|ch| {
                let subs = subs_by_ch.remove(&ch.id.0).unwrap_or_default();
                NotificationRoutingCandidate {
                    channel: ch,
                    subscriptions: subs,
                }
            })
            .collect();

        Ok(candidates)
    }

    pub async fn enqueue_outbox_worker(
        &self,
        input: &EnqueueOutboxInput,
    ) -> CoreResult<OutboxEnqueueOutcome> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let outcome = C08Repo::enqueue_outbox_in_tx(&mut tx, input).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(outcome)
    }

    pub async fn claim_pending_with_channels(
        &self,
        limit: i64,
        now: DateTime<Utc>,
        lease_duration_secs: i64,
    ) -> CoreResult<Vec<ClaimedDispatchRecord>> {
        let c08 = C08Repo::new(self.system_pool().clone());
        let rows = c08
            .claim_pending_outbox_batch(limit, now, lease_duration_secs)
            .await?;

        if rows.is_empty() {
            return Ok(Vec::new());
        }

        let ch_ids: Vec<Uuid> = rows.iter().map(|r| r.channel_id.0).collect();
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let ch_rows = sqlx::query(
            "SELECT id, external_id, tenant_user_id, scope, channel_type, name, config_json,
                    encrypted_secrets, key_version, nonce, is_enabled,
                    quiet_hours_start, quiet_hours_end, quiet_iana_timezone,
                    allow_urgent_override, daily_digest_enabled,
                    last_test_status, last_tested_at, created_at, updated_at, deleted_at
             FROM notification_channels
             WHERE id = ANY($1)",
        )
        .bind(&ch_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let mut ch_map = BTreeMap::new();
        for cr in ch_rows {
            let parsed = row_to_channel(&cr)?;
            ch_map.insert(parsed.id.0, parsed);
        }

        let mut out = Vec::with_capacity(rows.len());
        for ob in rows {
            if let Some(ch) = ch_map.get(&ob.channel_id.0) {
                out.push(ClaimedDispatchRecord {
                    outbox: ob,
                    channel: ch.clone(),
                });
            }
        }
        Ok(out)
    }

    /// Re-check recipient authorization & channel state before sending (`MSG-01-010`).
    pub async fn check_recipient_authorized_worker(
        &self,
        channel_id: NotificationChannelId,
        event_type: &str,
        outbox_tenant_user_id: Option<UserId>,
        payload_redacted: &Value,
    ) -> CoreResult<bool> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let ch_row = sqlx::query(
            "SELECT tenant_user_id, scope, is_enabled, deleted_at
             FROM notification_channels
             WHERE id = $1",
        )
        .bind(channel_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(ch) = ch_row else {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(false);
        };

        let is_enabled: bool = ch.try_get("is_enabled").map_err(map_db_err)?;
        let deleted_at: Option<DateTime<Utc>> = ch.try_get("deleted_at").map_err(map_db_err)?;
        let ch_tenant: Option<Uuid> = ch.try_get("tenant_user_id").map_err(map_db_err)?;
        let scope: String = ch.try_get("scope").map_err(map_db_err)?;

        if !is_enabled || deleted_at.is_some() {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(false);
        }

        if scope == "system_fault" {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(true);
        }

        let Some(owner_uid) = ch_tenant else {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(false);
        };

        if let Some(expected_uid) = outbox_tenant_user_id {
            if expected_uid.0 != owner_uid {
                tx.commit().await.map_err(map_db_err)?;
                return Ok(false);
            }
        }

        // Verify user is active and not deleted
        let user_ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM users
                WHERE id = $1 AND status = 'active' AND deleted_at IS NULL
             )",
        )
        .bind(owner_uid)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if !user_ok {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(false);
        }

        // If payload references a specific instance_id, verify the user STILL owns that instance
        // (prevents leaking details after resource ownership transfer `MSG-01-010`).
        if let Some(inst_id_str) = payload_redacted
            .get("resource")
            .and_then(|r| r.get("instance_id").or_else(|| r.get("id")))
            .and_then(Value::as_str)
        {
            if let Ok(inst_uuid) = Uuid::parse_str(inst_id_str) {
                let owns_inst: Option<bool> = sqlx::query_scalar(
                    "SELECT tenant_user_id = $2 AND deleted_at IS NULL
                     FROM instances
                     WHERE id = $1",
                )
                .bind(inst_uuid)
                .bind(owner_uid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;

                if owns_inst == Some(false) {
                    tx.commit().await.map_err(map_db_err)?;
                    return Ok(false);
                }
            }
        }

        // For non-test, non-digest events, check that subscription wasn't unsubscribed/disabled
        if !matches!(event_type, "notification.test" | "digest.daily_summary") {
            let has_sub: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM notification_subscriptions WHERE channel_id = $1)",
            )
            .bind(channel_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;

            if has_sub {
                let active_match: bool = sqlx::query_scalar(
                    "SELECT EXISTS(
                        SELECT 1 FROM notification_subscriptions
                        WHERE channel_id = $1
                          AND is_enabled = true
                          AND (
                              event_type = '*'
                              OR lower(event_type) = 'all'
                              OR event_type = $2
                              OR ($2 LIKE event_type || '.%')
                              OR (event_type LIKE '%.*' AND ($2 = left(event_type, length(event_type) - 2) OR $2 LIKE left(event_type, length(event_type) - 1) || '%'))
                          )
                     )",
                )
                .bind(channel_id.0)
                .bind(event_type)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

                if !active_match {
                    tx.commit().await.map_err(map_db_err)?;
                    return Ok(false);
                }
            }
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(true)
    }

    pub async fn list_history(
        &self,
        principal: &AuthPrincipal,
        filter: &NotificationOutboxFilter,
        limit: u32,
        cursor: Option<&HistoryKeysetCursor>,
        sort_dir: SortDir,
    ) -> CoreResult<(Vec<NotificationOutboxRow>, bool)> {
        let bounded = i64::from(limit.clamp(1, 200));
        let fetch_limit = bounded + 1;
        let status_str = filter.status.map(status_to_db_str);

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rows = match sort_dir {
            SortDir::Desc => sqlx::query(
                "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                            dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                            next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
                     FROM notification_outbox
                     WHERE NOT COALESCE((payload_redacted->>'_digest_pending')::boolean, false)
                       AND ($1::text IS NULL OR status = $1)
                       AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3))
                     ORDER BY created_at DESC, id DESC
                     LIMIT $4",
            )
            .bind(status_str)
            .bind(cursor.map(|c| c.created_at))
            .bind(cursor.map(|c| c.id))
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_db_err)?,
            SortDir::Asc => sqlx::query(
                "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                            dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                            next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
                     FROM notification_outbox
                     WHERE NOT COALESCE((payload_redacted->>'_digest_pending')::boolean, false)
                       AND ($1::text IS NULL OR status = $1)
                       AND ($2::timestamptz IS NULL OR (created_at, id) > ($2, $3))
                     ORDER BY created_at ASC, id ASC
                     LIMIT $4",
            )
            .bind(status_str)
            .bind(cursor.map(|c| c.created_at))
            .bind(cursor.map(|c| c.id))
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_db_err)?,
        };
        tx.commit().await.map_err(map_db_err)?;

        let has_more = rows.len() > (bounded as usize);
        let take_n = (bounded as usize).min(rows.len());
        let mut out = Vec::with_capacity(take_n);
        for row in &rows[..take_n] {
            out.push(row_to_outbox(row)?);
        }
        Ok((out, has_more))
    }

    pub async fn get_history_item(
        &self,
        principal: &AuthPrincipal,
        id: NotificationOutboxId,
    ) -> CoreResult<Option<NotificationOutboxRow>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
             FROM notification_outbox
             WHERE id = $1
               AND NOT COALESCE((payload_redacted->>'_digest_pending')::boolean, false)",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        row.as_ref().map(row_to_outbox).transpose()
    }

    /// Re-queue a failed notification delivery (`MSG-01-008`). Never replays underlying cloud actions.
    pub async fn resend_history_item(
        &self,
        principal: &AuthPrincipal,
        id: NotificationOutboxId,
        now: DateTime<Utc>,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<NotificationOutboxRow> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot resend notifications",
            ));
        }

        // First verify ownership & visibility under caller's RLS scope (cross-tenant -> 404).
        let mut rls_tx = begin_rls_tx(&self.pool, principal).await?;
        let existing_row = sqlx::query(
            "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
             FROM notification_outbox
             WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&mut *rls_tx)
        .await
        .map_err(map_db_err)?;

        let Some(row) = existing_row else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("notification delivery {} not found", id.0),
            ));
        };
        let existing = row_to_outbox(&row)?;

        if existing.status != NotificationOutboxStatus::Failed {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "only failed notifications can be resent (current status: '{}')",
                    status_to_db_str(existing.status)
                ),
            ));
        }

        let chan_ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM notification_channels
                WHERE id = $1 AND deleted_at IS NULL AND is_enabled = true
             )",
        )
        .bind(existing.channel_id.0)
        .fetch_one(&mut *rls_tx)
        .await
        .map_err(map_db_err)?;

        if !chan_ok {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "target notification channel is disabled or deleted",
            ));
        }

        append_d16_audit_in_tx(
            &mut rls_tx,
            principal,
            existing.tenant_user_id,
            source_ip,
            request_id,
            "notification_outbox.resent",
            Some(json!({ "outbox_id": existing.id.0, "status": "failed" })),
            Some(json!({ "outbox_id": existing.id.0, "status": "pending" })),
        )
        .await?;
        rls_tx.commit().await.map_err(map_db_err)?;

        // Update notification_outbox under worker scope (`p_notif_outbox_update` requires worker/super_admin),
        // keeping ownership predicate intact.
        let mut sys_tx = begin_worker_tx(self.system_pool()).await?;
        let updated_row = sqlx::query(
            "UPDATE notification_outbox
             SET status = 'pending',
                 next_attempt_at = $2,
                 max_attempts = GREATEST(max_attempts, attempt_count + 3),
                 last_error = NULL
             WHERE id = $1 AND status = 'failed'
               AND ($3 OR tenant_user_id = $4)
             RETURNING id, tenant_user_id, channel_id, event_id, event_type, severity,
                       dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                       next_attempt_at, provider_receipt_id, last_error, created_at, sent_at",
        )
        .bind(id.0)
        .bind(now)
        .bind(principal.role.is_super_admin())
        .bind(principal.user_id.0)
        .fetch_optional(&mut *sys_tx)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "notification delivery state changed concurrently",
            )
        })?;
        sys_tx.commit().await.map_err(map_db_err)?;

        row_to_outbox(&updated_row)
    }

    // ========================================================================
    // Confirmation Token & Idempotency Composition
    // ========================================================================

    pub async fn verify_and_consume_confirmation_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        token_hash: &[u8],
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let row = sqlx::query(
            "SELECT id, user_id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
             FROM reauth_confirmations
             WHERE token_hash = $1
             FOR UPDATE",
        )
        .bind(token_hash)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token is invalid or not owned by caller",
            )
        })?;

        let owner_id: Uuid = row.try_get("user_id").map_err(map_db_err)?;
        if owner_id != principal.user_id.0 {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token does not belong to current principal",
            ));
        }

        if row
            .try_get::<Option<DateTime<Utc>>, _>("consumed_at")
            .map_err(map_db_err)?
            .is_some()
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token has already been consumed",
            ));
        }

        let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(map_db_err)?;
        if expires_at <= now {
            return Err(CoreError::new(
                ErrorCode::ConfirmationExpired,
                "confirmation token has expired",
            ));
        }

        let stored_action: String = row.try_get("action_type").map_err(map_db_err)?;
        let stored_scope: Vec<u8> = row.try_get("target_scope_digest").map_err(map_db_err)?;
        let stored_params: Vec<u8> = row.try_get("params_digest").map_err(map_db_err)?;
        if stored_action != action_type
            || stored_scope.as_slice() != target_scope_digest
            || stored_params.as_slice() != params_digest
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token does not match action, target scope, or parameters",
            ));
        }

        let row_id: Uuid = row.try_get("id").map_err(map_db_err)?;
        let res = sqlx::query(
            "UPDATE reauth_confirmations
             SET consumed_at = $2
             WHERE id = $1
               AND user_id = $3
               AND consumed_at IS NULL
               AND expires_at > $2",
        )
        .bind(row_id)
        .bind(now)
        .bind(principal.user_id.0)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;

        if res.rows_affected() == 0 {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token was concurrently consumed or expired",
            ));
        }

        Ok(())
    }

    pub async fn check_idempotency_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        actor_user_id: UserId,
        action_type: &str,
        idempotency_key: &str,
        request_digest: &[u8],
    ) -> CoreResult<IdempotencyLookup> {
        C08Repo::check_idempotency_in_tx(
            tx,
            actor_user_id,
            action_type,
            idempotency_key,
            request_digest,
        )
        .await
    }

    pub async fn store_terminal_idempotency_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        record: &TerminalIdempotencyRecord<'_>,
    ) -> CoreResult<()> {
        C08Repo::store_terminal_idempotency_in_tx(tx, record).await
    }
}

#[async_trait]
impl NotificationRepo for D16Repo {
    async fn find_channel_by_id(
        &self,
        principal: &AuthPrincipal,
        id: NotificationChannelId,
    ) -> CoreResult<Option<NotificationChannelEntity>> {
        let rec = self.get_channel(principal, id).await?;
        Ok(rec.map(|r| r.to_entity()))
    }
}

// ============================================================================
// Internal SQL Mapping & Helpers
// ============================================================================

#[must_use]
pub fn build_channel_aad(channel_id: NotificationChannelId, key_version: i32) -> Vec<u8> {
    format!("notification_channel:{}:{key_version}", channel_id.0).into_bytes()
}

fn normalize_categories(cats: &[String]) -> CoreResult<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for c in cats {
        let trimmed = c.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "notification rule categories must be non-empty strings <= 128 characters",
            ));
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    if out.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "notification rule requires at least one category",
        ));
    }
    Ok(out)
}

fn set_rule_group_in_config(cfg: &mut Value, rule_id: Uuid, categories: &[String]) {
    if !cfg.is_object() {
        *cfg = json!({});
    }
    let obj = cfg.as_object_mut().expect("object");
    let groups_val = obj.entry("rule_groups").or_insert_with(|| json!({}));
    if !groups_val.is_object() {
        *groups_val = json!({});
    }
    let groups = groups_val.as_object_mut().expect("object");
    groups.insert(rule_id.to_string(), json!(categories));
}

fn remove_rule_group_from_config(cfg: &mut Value, rule_id: Uuid) {
    if let Some(groups) = cfg.get_mut("rule_groups").and_then(Value::as_object_mut) {
        groups.remove(&rule_id.to_string());
    }
}

fn row_to_channel(row: &sqlx::postgres::PgRow) -> CoreResult<NotificationChannelRecord> {
    let scope_str: String = row.try_get("scope").map_err(map_db_err)?;
    let kind_str: String = row.try_get("channel_type").map_err(map_db_err)?;
    let ciphertext: Vec<u8> = row.try_get("encrypted_secrets").map_err(map_db_err)?;
    let key_version: i32 = row.try_get("key_version").map_err(map_db_err)?;
    let nonce: Vec<u8> = row.try_get("nonce").map_err(map_db_err)?;

    Ok(NotificationChannelRecord {
        id: NotificationChannelId::from(row.try_get::<Uuid, _>("id").map_err(map_db_err)?),
        external_id: row.try_get("external_id").map_err(map_db_err)?,
        tenant_user_id: row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId::from),
        scope: NotificationScope::from_db_str(&scope_str)?,
        channel_type: channel_kind_from_db_str(&kind_str)?,
        name: row.try_get("name").map_err(map_db_err)?,
        config_json: row.try_get("config_json").map_err(map_db_err)?,
        encrypted_secrets: EncryptedPayload {
            key_version,
            nonce,
            ciphertext,
        },
        is_enabled: row.try_get("is_enabled").map_err(map_db_err)?,
        quiet_hours_start: row.try_get("quiet_hours_start").map_err(map_db_err)?,
        quiet_hours_end: row.try_get("quiet_hours_end").map_err(map_db_err)?,
        quiet_iana_timezone: row.try_get("quiet_iana_timezone").map_err(map_db_err)?,
        allow_urgent_override: row.try_get("allow_urgent_override").map_err(map_db_err)?,
        daily_digest_enabled: row.try_get("daily_digest_enabled").map_err(map_db_err)?,
        last_test_status: row.try_get("last_test_status").map_err(map_db_err)?,
        last_tested_at: row.try_get("last_tested_at").map_err(map_db_err)?,
        created_at: row.try_get("created_at").map_err(map_db_err)?,
        updated_at: row.try_get("updated_at").map_err(map_db_err)?,
        deleted_at: row.try_get("deleted_at").map_err(map_db_err)?,
    })
}

fn row_to_outbox(row: &sqlx::postgres::PgRow) -> CoreResult<NotificationOutboxRow> {
    let severity_str: String = row.try_get("severity").map_err(map_db_err)?;
    let status_str: String = row.try_get("status").map_err(map_db_err)?;
    Ok(NotificationOutboxRow {
        id: NotificationOutboxId::from(row.try_get::<Uuid, _>("id").map_err(map_db_err)?),
        tenant_user_id: row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId::from),
        channel_id: NotificationChannelId::from(
            row.try_get::<Uuid, _>("channel_id").map_err(map_db_err)?,
        ),
        event_id: row.try_get("event_id").map_err(map_db_err)?,
        event_type: row.try_get("event_type").map_err(map_db_err)?,
        severity: severity_from_db_str(&severity_str)?,
        dedupe_key: row.try_get("dedupe_key").map_err(map_db_err)?,
        payload_redacted: row.try_get("payload_redacted").map_err(map_db_err)?,
        status: status_from_db_str(&status_str)?,
        attempt_count: row.try_get("attempt_count").map_err(map_db_err)?,
        max_attempts: row.try_get("max_attempts").map_err(map_db_err)?,
        next_attempt_at: row.try_get("next_attempt_at").map_err(map_db_err)?,
        provider_receipt_id: row.try_get("provider_receipt_id").map_err(map_db_err)?,
        last_error: row.try_get("last_error").map_err(map_db_err)?,
        created_at: row.try_get("created_at").map_err(map_db_err)?,
        sent_at: row.try_get("sent_at").map_err(map_db_err)?,
    })
}

#[allow(clippy::too_many_arguments)]
async fn append_d16_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    beneficiary_user_id: Option<UserId>,
    source_ip: Option<IpAddr>,
    request_id: Option<&str>,
    action: &str,
    before_state: Option<Value>,
    after_state: Option<Value>,
) -> CoreResult<()> {
    let identity_type = match principal.identity_type {
        AuthIdentityType::Session => "session",
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "system",
    };
    let entry_point_str = match principal.identity_type {
        AuthIdentityType::Session => "ui",
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "worker",
    };
    let _ = AuditEntryPoint::Ui;

    sqlx::query(
        "INSERT INTO audit_logs (
            actor_user_id, beneficiary_user_id, auth_identity_type, source_ip,
            entry_point, action, before_state, after_state, request_id, outcome
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'succeeded')",
    )
    .bind(principal.user_id.0)
    .bind(beneficiary_user_id.map(|u| u.0))
    .bind(identity_type)
    .bind(source_ip.map(IpNet::from))
    .bind(entry_point_str)
    .bind(action)
    .bind(before_state)
    .bind(after_state)
    .bind(request_id)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

#[must_use]
pub const fn channel_kind_to_db_str(kind: NotificationChannelKind) -> &'static str {
    match kind {
        NotificationChannelKind::Telegram => "telegram",
        NotificationChannelKind::Bark => "bark",
        NotificationChannelKind::Email => "email",
        NotificationChannelKind::Discord => "discord",
        NotificationChannelKind::CustomWebhook => "custom_webhook",
    }
}

pub fn channel_kind_from_db_str(raw: &str) -> CoreResult<NotificationChannelKind> {
    match raw {
        "telegram" => Ok(NotificationChannelKind::Telegram),
        "bark" => Ok(NotificationChannelKind::Bark),
        "email" => Ok(NotificationChannelKind::Email),
        "discord" => Ok(NotificationChannelKind::Discord),
        "custom_webhook" => Ok(NotificationChannelKind::CustomWebhook),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid notification channel_type in db: {other}"),
        )),
    }
}

#[must_use]
pub const fn severity_to_db_str(sev: NotificationSeverity) -> &'static str {
    match sev {
        NotificationSeverity::Info => "info",
        NotificationSeverity::Warning => "warning",
        NotificationSeverity::High => "high",
        NotificationSeverity::Critical => "critical",
    }
}

pub fn severity_from_db_str(raw: &str) -> CoreResult<NotificationSeverity> {
    match raw {
        "info" => Ok(NotificationSeverity::Info),
        "warning" => Ok(NotificationSeverity::Warning),
        "high" => Ok(NotificationSeverity::High),
        "critical" => Ok(NotificationSeverity::Critical),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid notification severity in db: {other}"),
        )),
    }
}

#[must_use]
pub const fn status_to_db_str(status: NotificationOutboxStatus) -> &'static str {
    match status {
        NotificationOutboxStatus::Pending => "pending",
        NotificationOutboxStatus::Sending => "sending",
        NotificationOutboxStatus::Accepted => "accepted",
        NotificationOutboxStatus::Delivered => "delivered",
        NotificationOutboxStatus::Failed => "failed",
        NotificationOutboxStatus::Suppressed => "suppressed",
    }
}

pub fn status_from_db_str(raw: &str) -> CoreResult<NotificationOutboxStatus> {
    match raw {
        "pending" => Ok(NotificationOutboxStatus::Pending),
        "sending" => Ok(NotificationOutboxStatus::Sending),
        "accepted" => Ok(NotificationOutboxStatus::Accepted),
        "delivered" => Ok(NotificationOutboxStatus::Delivered),
        "failed" => Ok(NotificationOutboxStatus::Failed),
        "suppressed" => Ok(NotificationOutboxStatus::Suppressed),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid notification_outbox status in db: {other}"),
        )),
    }
}

fn map_db_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if let Some(code) = db_err.code() {
            let code_str = code.as_ref();
            if code_str == "42501" {
                return CoreError::new(
                    ErrorCode::Forbidden,
                    "operation denied by PostgreSQL row-level security policy",
                );
            }
            if code_str == "23505" {
                return CoreError::new(
                    ErrorCode::ResourceConflict,
                    "notification resource already exists",
                );
            }
            if code_str == "23503" || code_str == "23514" {
                return CoreError::new(
                    ErrorCode::ValidationError,
                    format!("database constraint violation: {}", db_err.message()),
                );
            }
        }
    }
    CoreError::new(ErrorCode::DatabaseError, err.to_string())
}
