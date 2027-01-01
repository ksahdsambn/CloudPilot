//! Task C04: AWS cloud accounts, encrypted credential bindings, 9-category IAM checks,
//! credential rotation/disable/delete lifecycle, and idempotency/confirmation persistence (`AWS-01`).

use crate::db::{begin_rls_tx, DbContext};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AccountRepo, AuthIdentityType, AuthPrincipal, AwsAccountId, CloudAccountEntity,
    CoreError, CoreResult, CredentialId, CredentialKind, CredentialStatus, EncryptedPayload,
    ErrorCode, PageRequest, PaginationMeta, PermissionCapability, PermissionCheckItem,
    PermissionCheckStatus, SortDir, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::BTreeMap;
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudAccountSummaryRecord {
    pub account: CloudAccountEntity,
    pub credential_count: i64,
    pub sync_state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialBindingRecord {
    pub id: CredentialId,
    pub cloud_account_id: AccountId,
    pub auth_mode: CredentialKind,
    pub label: String,
    pub masked_identity: String,
    pub access_key_id_masked: Option<String>,
    pub role_arn: Option<String>,
    pub source_credential_ref: Option<String>,
    pub session_name: Option<String>,
    pub session_duration_seconds: Option<i32>,
    pub credential_version: i64,
    pub status: CredentialStatus,
    pub verified_caller_arn: Option<String>,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub last_error_code: Option<String>,
    pub last_error_message: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct EncryptedCredentialRecord {
    pub id: CredentialId,
    pub cloud_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub auth_mode: CredentialKind,
    pub label: String,
    pub role_arn: Option<String>,
    pub source_credential_ref: Option<String>,
    pub session_name: Option<String>,
    pub session_duration_seconds: Option<i32>,
    pub encrypted_payload: EncryptedPayload,
    pub credential_version: i64,
    pub status: CredentialStatus,
}

impl std::fmt::Debug for EncryptedCredentialRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedCredentialRecord")
            .field("id", &self.id)
            .field("cloud_account_id", &self.cloud_account_id)
            .field("aws_account_id", &self.aws_account_id)
            .field("auth_mode", &self.auth_mode)
            .field("credential_version", &self.credential_version)
            .field("status", &self.status)
            .field("encrypted_payload", &"[REDACTED_CIPHERTEXT]")
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct NewCredentialBindingInput {
    pub credential_id: CredentialId,
    pub auth_mode: CredentialKind,
    pub label: String,
    pub access_key_id_masked: Option<String>,
    pub role_arn: Option<String>,
    pub source_credential_ref: Option<String>,
    pub session_name: Option<String>,
    pub session_duration_seconds: Option<i32>,
    pub encrypted_payload: EncryptedPayload,
    pub verified_caller_arn: String,
}

#[derive(Clone, Debug)]
pub struct CreateAccountWithCredentialInput {
    pub account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub alias: String,
    pub group_name: String,
    pub tags: BTreeMap<String, String>,
    pub credential: NewCredentialBindingInput,
    pub initial_checks: Vec<PermissionCheckItem>,
    pub request_id: String,
    pub source_ip: Option<IpAddr>,
}

#[derive(Clone, Debug)]
pub struct RotateCredentialInput {
    pub account_id: AccountId,
    pub credential_id: CredentialId,
    pub verified_aws_account_id: AwsAccountId,
    pub auth_mode: CredentialKind,
    pub label: String,
    pub access_key_id_masked: Option<String>,
    pub role_arn: Option<String>,
    pub source_credential_ref: Option<String>,
    pub session_name: Option<String>,
    pub session_duration_seconds: Option<i32>,
    pub encrypted_payload: EncryptedPayload,
    pub verified_caller_arn: String,
    pub request_id: String,
    pub source_ip: Option<IpAddr>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisableCredentialOutcome {
    pub credential: CredentialBindingRecord,
    pub aws_account_id: AwsAccountId,
    pub remaining_active_credentials: i64,
    pub parked_waiting_verification_jobs: Vec<Uuid>,
    pub cancelled_pre_intent_jobs: Vec<Uuid>,
    pub active_instances_count: i64,
    pub active_static_ips_count: i64,
    pub active_snapshots_count: i64,
    pub active_disks_count: i64,
    pub total_active_billing_resources: i64,
    pub admin_alert_emitted: bool,
    pub outbox_alert_enqueued: bool,
    pub billing_warning: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CredentialDependencyCheck {
    pub other_active_credentials: i64,
    pub active_instances: i64,
    pub active_static_ips: i64,
    pub active_snapshots: i64,
    pub active_disks: i64,
    pub active_dns_bindings: i64,
    pub pending_jobs: i64,
    pub unknown_outcome_jobs: i64,
}

impl CredentialDependencyCheck {
    #[must_use]
    pub fn has_blockers(&self) -> bool {
        if self.pending_jobs > 0 || self.unknown_outcome_jobs > 0 {
            return true;
        }
        if self.other_active_credentials == 0
            && (self.active_instances > 0
                || self.active_static_ips > 0
                || self.active_snapshots > 0
                || self.active_disks > 0
                || self.active_dns_bindings > 0)
        {
            return true;
        }
        false
    }
}

#[derive(Clone, Debug)]
pub struct StoredIdempotencyRow {
    pub id: Uuid,
    pub actor_user_id: UserId,
    pub action_type: String,
    pub idempotency_key: String,
    pub request_digest: Vec<u8>,
    pub status: String,
    pub http_status: Option<i32>,
    pub response_body: Option<Value>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct C04Repo {
    pool: PgPool,
}

impl C04Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn find_account_summary_by_id(
        &self,
        principal: &AuthPrincipal,
        id: AccountId,
    ) -> CoreResult<Option<CloudAccountSummaryRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT
                ca.id, ca.external_id, ca.aws_account_id, ca.payer_account_id,
                ca.alias, ca.account_group, ca.tags, ca.is_enabled, ca.sync_interval_seconds,
                ca.last_sync_started_at, ca.last_sync_succeeded_at, ca.last_full_verify_at,
                ca.created_at, ca.updated_at,
                (
                    SELECT COUNT(*)
                    FROM cloud_credential_bindings ccb
                    WHERE ccb.cloud_account_id = ca.id AND ccb.deleted_at IS NULL
                ) AS credential_count,
                COALESCE(
                    (
                        SELECT CASE
                            WHEN bool_or(rs.sync_status = 'syncing') THEN 'syncing'
                            WHEN bool_or(rs.sync_status = 'failed') THEN 'error'
                            WHEN bool_or(rs.sync_status = 'partial') THEN 'partial_error'
                            ELSE 'idle'
                        END
                        FROM cloud_region_sync_states rs
                        WHERE rs.cloud_account_id = ca.id
                    ),
                    'idle'
                ) AS sync_state
            FROM cloud_accounts ca
            WHERE ca.id = $1 AND ca.deleted_at IS NULL
            "#,
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let summary = row.map(|r| decode_account_summary(&r)).transpose()?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(summary)
    }

    pub async fn find_account_by_aws_account_id(
        &self,
        principal: &AuthPrincipal,
        aws_account_id: &AwsAccountId,
    ) -> CoreResult<Option<CloudAccountSummaryRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT
                ca.id, ca.external_id, ca.aws_account_id, ca.payer_account_id,
                ca.alias, ca.account_group, ca.tags, ca.is_enabled, ca.sync_interval_seconds,
                ca.last_sync_started_at, ca.last_sync_succeeded_at, ca.last_full_verify_at,
                ca.created_at, ca.updated_at,
                (
                    SELECT COUNT(*)
                    FROM cloud_credential_bindings ccb
                    WHERE ccb.cloud_account_id = ca.id AND ccb.deleted_at IS NULL
                ) AS credential_count,
                'idle'::text AS sync_state
            FROM cloud_accounts ca
            WHERE ca.aws_account_id = $1 AND ca.deleted_at IS NULL
            "#,
        )
        .bind(&aws_account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let summary = row.map(|r| decode_account_summary(&r)).transpose()?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(summary)
    }

    pub async fn list_account_summaries(
        &self,
        principal: &AuthPrincipal,
        group_name: Option<&str>,
        page: &PageRequest,
    ) -> CoreResult<(Vec<CloudAccountSummaryRecord>, PaginationMeta)> {
        let limit = page.limit.clamp(1, 200);
        let sort_by = match page.sort_by.as_deref() {
            Some("alias") => "alias",
            _ => "created_at",
        };
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let offset: i64 = page
            .cursor
            .as_deref()
            .and_then(|c| c.parse::<i64>().ok())
            .filter(|v| *v >= 0)
            .unwrap_or(0);

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let total_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM cloud_accounts ca
            WHERE ca.deleted_at IS NULL
              AND ($1::text IS NULL OR ca.account_group = $1)
            "#,
        )
        .bind(group_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let order_clause = match (sort_by, sort_dir) {
            ("alias", SortDir::Asc) => "ca.alias ASC, ca.id ASC",
            ("alias", SortDir::Desc) => "ca.alias DESC, ca.id DESC",
            (_, SortDir::Asc) => "ca.created_at ASC, ca.id ASC",
            (_, SortDir::Desc) => "ca.created_at DESC, ca.id DESC",
        };

        let sql = format!(
            r#"
            SELECT
                ca.id, ca.external_id, ca.aws_account_id, ca.payer_account_id,
                ca.alias, ca.account_group, ca.tags, ca.is_enabled, ca.sync_interval_seconds,
                ca.last_sync_started_at, ca.last_sync_succeeded_at, ca.last_full_verify_at,
                ca.created_at, ca.updated_at,
                (
                    SELECT COUNT(*)
                    FROM cloud_credential_bindings ccb
                    WHERE ccb.cloud_account_id = ca.id AND ccb.deleted_at IS NULL
                ) AS credential_count,
                COALESCE(
                    (
                        SELECT CASE
                            WHEN bool_or(rs.sync_status = 'syncing') THEN 'syncing'
                            WHEN bool_or(rs.sync_status = 'failed') THEN 'error'
                            WHEN bool_or(rs.sync_status = 'partial') THEN 'partial_error'
                            ELSE 'idle'
                        END
                        FROM cloud_region_sync_states rs
                        WHERE rs.cloud_account_id = ca.id
                    ),
                    'idle'
                ) AS sync_state
            FROM cloud_accounts ca
            WHERE ca.deleted_at IS NULL
              AND ($1::text IS NULL OR ca.account_group = $1)
            ORDER BY {order_clause}
            LIMIT $2 OFFSET $3
            "#
        );

        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(group_name)
            .bind(i64::from(limit) + 1)
            .bind(offset)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;

        let has_more = rows.len() > limit as usize;
        let take_count = rows.len().min(limit as usize);
        let mut items = Vec::with_capacity(take_count);
        for row in rows.into_iter().take(take_count) {
            items.push(decode_account_summary(&row)?);
        }

        let next_cursor = if has_more {
            Some((offset + take_count as i64).to_string())
        } else {
            None
        };

        tx.commit().await.map_err(map_sqlx_error)?;

        Ok((
            items,
            PaginationMeta {
                limit,
                next_cursor,
                has_more,
                total_count: Some(total_count),
                sort_by: sort_by.to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn create_account_with_credential(
        &self,
        principal: &AuthPrincipal,
        input: &CreateAccountWithCredentialInput,
    ) -> CoreResult<(CloudAccountSummaryRecord, CredentialBindingRecord)> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let existing_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM cloud_accounts WHERE aws_account_id = $1 AND deleted_at IS NULL",
        )
        .bind(&input.aws_account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if let Some(eid) = existing_id {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "AWS account {} is already registered (account_id={eid}); add additional credentials under that account",
                    input.aws_account_id.0
                ),
            ));
        }

        let tags_json = serde_json::to_value(&input.tags).map_err(|e| {
            CoreError::new(ErrorCode::ValidationError, format!("invalid tags: {e}"))
        })?;

        let acct_row = sqlx::query(
            r#"
            INSERT INTO cloud_accounts (
                id, aws_account_id, alias, account_group, tags, is_enabled, created_by_user_id
            ) VALUES ($1, $2, $3, $4, $5, true, $6)
            RETURNING
                id, external_id, aws_account_id, payer_account_id,
                alias, account_group, tags, is_enabled, sync_interval_seconds,
                last_sync_started_at, last_sync_succeeded_at, last_full_verify_at,
                created_at, updated_at,
                1::bigint AS credential_count,
                'idle'::text AS sync_state
            "#,
        )
        .bind(input.account_id.0)
        .bind(&input.aws_account_id.0)
        .bind(&input.alias)
        .bind(&input.group_name)
        .bind(tags_json)
        .bind(principal.user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let cred_record =
            insert_credential_binding_tx(&mut tx, principal, input.account_id, &input.credential)
                .await?;

        upsert_permission_checks_tx(
            &mut tx,
            input.account_id,
            input.credential.credential_id,
            &input.initial_checks,
        )
        .await?;

        append_audit_log_tx(
            &mut tx,
            principal,
            input.source_ip,
            Some(input.account_id),
            "cloud_account.created",
            None,
            Some(json!({
                "account_id": input.account_id.0,
                "aws_account_id": input.aws_account_id.0,
                "alias": input.alias,
                "credential_id": input.credential.credential_id.0,
                "auth_mode": credential_kind_db_str(input.credential.auth_mode),
            })),
            &input.request_id,
            "succeeded",
            None,
        )
        .await?;

        let summary = decode_account_summary(&acct_row)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok((summary, cred_record))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_account_metadata(
        &self,
        principal: &AuthPrincipal,
        id: AccountId,
        alias: Option<&str>,
        group_name: Option<Option<&str>>,
        tags: Option<&BTreeMap<String, String>>,
        enabled: Option<bool>,
        request_id: &str,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<CloudAccountSummaryRecord> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let existing = sqlx::query(
            "SELECT alias, account_group, tags, is_enabled FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "cloud account not found"))?;

        let prev_alias: String = existing.try_get("alias").map_err(map_sqlx_error)?;
        let prev_group: String = existing.try_get("account_group").map_err(map_sqlx_error)?;
        let prev_tags: Value = existing.try_get("tags").map_err(map_sqlx_error)?;
        let prev_enabled: bool = existing.try_get("is_enabled").map_err(map_sqlx_error)?;

        let new_alias = alias.unwrap_or(&prev_alias);
        let new_group = match group_name {
            Some(Some(g)) => g,
            Some(None) => "",
            None => &prev_group,
        };
        let new_tags = match tags {
            Some(t) => serde_json::to_value(t).map_err(|e| {
                CoreError::new(ErrorCode::ValidationError, format!("invalid tags: {e}"))
            })?,
            None => prev_tags.clone(),
        };
        let new_enabled = enabled.unwrap_or(prev_enabled);

        let updated = sqlx::query(
            r#"
            UPDATE cloud_accounts
            SET alias = $2, account_group = $3, tags = $4, is_enabled = $5
            WHERE id = $1 AND deleted_at IS NULL
            RETURNING
                id, external_id, aws_account_id, payer_account_id,
                alias, account_group, tags, is_enabled, sync_interval_seconds,
                last_sync_started_at, last_sync_succeeded_at, last_full_verify_at,
                created_at, updated_at,
                (
                    SELECT COUNT(*)
                    FROM cloud_credential_bindings ccb
                    WHERE ccb.cloud_account_id = cloud_accounts.id AND ccb.deleted_at IS NULL
                ) AS credential_count,
                'idle'::text AS sync_state
            "#,
        )
        .bind(id.0)
        .bind(new_alias)
        .bind(new_group)
        .bind(&new_tags)
        .bind(new_enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        append_audit_log_tx(
            &mut tx,
            principal,
            source_ip,
            Some(id),
            "cloud_account.updated",
            Some(json!({
                "alias": prev_alias,
                "group_name": prev_group,
                "is_enabled": prev_enabled,
            })),
            Some(json!({
                "alias": new_alias,
                "group_name": new_group,
                "is_enabled": new_enabled,
            })),
            request_id,
            "succeeded",
            None,
        )
        .await?;

        let summary = decode_account_summary(&updated)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(summary)
    }

    pub async fn list_credentials(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
    ) -> CoreResult<Vec<CredentialBindingRecord>> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let account_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if !account_exists {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "cloud account not found",
            ));
        }

        let rows = sqlx::query(
            r#"
            SELECT
                id, cloud_account_id, auth_mode, label, access_key_id_masked,
                role_arn, source_credential_ref, session_name, session_duration_seconds,
                credential_version, status, verified_caller_arn, last_verified_at,
                last_error_code, last_error_message, created_at, updated_at
            FROM cloud_credential_bindings
            WHERE cloud_account_id = $1 AND deleted_at IS NULL
            ORDER BY created_at DESC, id DESC
            "#,
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(decode_credential_binding(&row)?);
        }
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(out)
    }

    pub async fn find_credential_binding(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        cred_id: CredentialId,
    ) -> CoreResult<Option<CredentialBindingRecord>> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT
                id, cloud_account_id, auth_mode, label, access_key_id_masked,
                role_arn, source_credential_ref, session_name, session_duration_seconds,
                credential_version, status, verified_caller_arn, last_verified_at,
                last_error_code, last_error_message, created_at, updated_at
            FROM cloud_credential_bindings
            WHERE id = $1 AND cloud_account_id = $2 AND deleted_at IS NULL
            "#,
        )
        .bind(cred_id.0)
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = row.map(|r| decode_credential_binding(&r)).transpose()?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    pub async fn find_encrypted_credential(
        &self,
        principal: &AuthPrincipal,
        account_id: Option<AccountId>,
        cred_id: CredentialId,
    ) -> CoreResult<Option<EncryptedCredentialRecord>> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rec = fetch_encrypted_credential_tx(&mut tx, account_id, cred_id).await?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    pub async fn find_encrypted_credential_for_worker(
        &self,
        cred_id: CredentialId,
    ) -> CoreResult<Option<EncryptedCredentialRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::worker_scope()).await?;
        let rec = fetch_encrypted_credential_tx(&mut tx, None, cred_id).await?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn add_credential(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        verified_aws_account_id: &AwsAccountId,
        input: &NewCredentialBindingInput,
        initial_checks: &[PermissionCheckItem],
        request_id: &str,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<CredentialBindingRecord> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let account_aws_id: Option<String> = sqlx::query_scalar(
            "SELECT aws_account_id FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let expected_aws_id = account_aws_id
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "cloud account not found"))?;

        if expected_aws_id != verified_aws_account_id.0 {
            append_audit_log_tx(
                &mut tx,
                principal,
                source_ip,
                Some(account_id),
                "cloud_credential.add_rejected",
                None,
                Some(json!({
                    "expected_aws_account_id": expected_aws_id,
                    "resolved_aws_account_id": verified_aws_account_id.0,
                })),
                request_id,
                "denied",
                Some("ACCOUNT_ID_MISMATCH"),
            )
            .await?;
            tx.commit().await.map_err(map_sqlx_error)?;
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "ACCOUNT_ID_MISMATCH: resolved AWS account ID {} does not match registered account {}",
                    verified_aws_account_id.0, expected_aws_id
                ),
            ));
        }

        let rec = insert_credential_binding_tx(&mut tx, principal, account_id, input).await?;
        upsert_permission_checks_tx(&mut tx, account_id, input.credential_id, initial_checks)
            .await?;

        append_audit_log_tx(
            &mut tx,
            principal,
            source_ip,
            Some(account_id),
            "cloud_credential.added",
            None,
            Some(json!({
                "credential_id": rec.id.0,
                "auth_mode": credential_kind_db_str(rec.auth_mode),
                "masked_identity": rec.masked_identity,
            })),
            request_id,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    pub async fn rotate_credential(
        &self,
        principal: &AuthPrincipal,
        input: &RotateCredentialInput,
    ) -> CoreResult<CredentialBindingRecord> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let row = sqlx::query(
            r#"
            SELECT ca.aws_account_id, ccb.credential_version, ccb.status, ccb.auth_mode
            FROM cloud_credential_bindings ccb
            JOIN cloud_accounts ca ON ca.id = ccb.cloud_account_id
            WHERE ccb.id = $1 AND ccb.cloud_account_id = $2
              AND ccb.deleted_at IS NULL AND ca.deleted_at IS NULL
            FOR UPDATE OF ccb
            "#,
        )
        .bind(input.credential_id.0)
        .bind(input.account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "credential binding not found"))?;

        let expected_aws_id: String = row.try_get("aws_account_id").map_err(map_sqlx_error)?;
        let prev_version: i64 = row.try_get("credential_version").map_err(map_sqlx_error)?;

        if expected_aws_id != input.verified_aws_account_id.0 {
            append_audit_log_tx(
                &mut tx,
                principal,
                input.source_ip,
                Some(input.account_id),
                "cloud_credential.rotate_rejected",
                Some(json!({
                    "credential_id": input.credential_id.0,
                    "credential_version": prev_version,
                    "expected_aws_account_id": expected_aws_id,
                })),
                Some(json!({
                    "resolved_aws_account_id": input.verified_aws_account_id.0,
                })),
                &input.request_id,
                "denied",
                Some("ACCOUNT_ID_MISMATCH"),
            )
            .await?;
            tx.commit().await.map_err(map_sqlx_error)?;
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "ACCOUNT_ID_MISMATCH: rotated credential resolved to AWS account {}, expected {}",
                    input.verified_aws_account_id.0, expected_aws_id
                ),
            ));
        }

        let updated = sqlx::query(
            r#"
            UPDATE cloud_credential_bindings
            SET
                auth_mode = $3,
                label = $4,
                access_key_id_masked = $5,
                role_arn = $6,
                source_credential_ref = $7,
                external_id_value = NULL,
                session_name = $8,
                session_duration_seconds = $9,
                encrypted_secret_payload = $10,
                key_version = $11,
                nonce = $12,
                credential_version = credential_version + 1,
                status = 'active',
                verified_caller_arn = $13,
                last_verified_at = now(),
                last_error_code = NULL,
                last_error_message = NULL
            WHERE id = $1 AND cloud_account_id = $2 AND deleted_at IS NULL
            RETURNING
                id, cloud_account_id, auth_mode, label, access_key_id_masked,
                role_arn, source_credential_ref, session_name, session_duration_seconds,
                credential_version, status, verified_caller_arn, last_verified_at,
                last_error_code, last_error_message, created_at, updated_at
            "#,
        )
        .bind(input.credential_id.0)
        .bind(input.account_id.0)
        .bind(credential_kind_db_str(input.auth_mode))
        .bind(&input.label)
        .bind(&input.access_key_id_masked)
        .bind(&input.role_arn)
        .bind(&input.source_credential_ref)
        .bind(&input.session_name)
        .bind(input.session_duration_seconds)
        .bind(&input.encrypted_payload.ciphertext)
        .bind(input.encrypted_payload.key_version)
        .bind(&input.encrypted_payload.nonce)
        .bind(&input.verified_caller_arn)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = decode_credential_binding(&updated)?;

        append_audit_log_tx(
            &mut tx,
            principal,
            input.source_ip,
            Some(input.account_id),
            "cloud_credential.rotated",
            Some(json!({
                "credential_id": input.credential_id.0,
                "credential_version": prev_version,
            })),
            Some(json!({
                "credential_id": rec.id.0,
                "credential_version": rec.credential_version,
                "auth_mode": credential_kind_db_str(rec.auth_mode),
                "masked_identity": rec.masked_identity,
            })),
            &input.request_id,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_credential_probe_result(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        cred_id: CredentialId,
        valid: bool,
        verified_caller_arn: Option<&str>,
        checks: &[PermissionCheckItem],
        error_code: Option<&str>,
        error_message: Option<&str>,
        request_id: &str,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<()> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let new_status = if valid { "active" } else { "invalid" };
        let res = sqlx::query(
            r#"
            UPDATE cloud_credential_bindings
            SET
                status = CASE WHEN status = 'disabled' THEN 'disabled' ELSE $3 END,
                verified_caller_arn = COALESCE($4, verified_caller_arn),
                last_verified_at = CASE WHEN $5 THEN now() ELSE last_verified_at END,
                last_error_code = $6,
                last_error_message = $7
            WHERE id = $1 AND cloud_account_id = $2 AND deleted_at IS NULL
            "#,
        )
        .bind(cred_id.0)
        .bind(account_id.0)
        .bind(new_status)
        .bind(verified_caller_arn)
        .bind(valid)
        .bind(error_code)
        .bind(error_message)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if res.rows_affected() == 0 {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "credential binding not found",
            ));
        }

        upsert_permission_checks_tx(&mut tx, account_id, cred_id, checks).await?;

        append_audit_log_tx(
            &mut tx,
            principal,
            source_ip,
            Some(account_id),
            "cloud_credential.tested",
            None,
            Some(json!({
                "credential_id": cred_id.0,
                "valid": valid,
                "checks_count": checks.len(),
            })),
            request_id,
            if valid { "succeeded" } else { "failed" },
            error_code,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(())
    }

    pub async fn disable_credential(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        cred_id: CredentialId,
        reason: &str,
        request_id: &str,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<DisableCredentialOutcome> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let meta_row = sqlx::query(
            r#"
            SELECT ca.aws_account_id, ccb.status
            FROM cloud_credential_bindings ccb
            JOIN cloud_accounts ca ON ca.id = ccb.cloud_account_id
            WHERE ccb.id = $1 AND ccb.cloud_account_id = $2
              AND ccb.deleted_at IS NULL AND ca.deleted_at IS NULL
            FOR UPDATE OF ccb
            "#,
        )
        .bind(cred_id.0)
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "credential binding not found"))?;

        let raw_aws_id: String = meta_row.try_get("aws_account_id").map_err(map_sqlx_error)?;
        let prev_status: String = meta_row.try_get("status").map_err(map_sqlx_error)?;
        let aws_account_id = AwsAccountId(raw_aws_id);

        let updated_row = sqlx::query(
            r#"
            UPDATE cloud_credential_bindings
            SET
                status = 'disabled',
                last_error_code = 'CREDENTIAL_DISABLED',
                last_error_message = $3
            WHERE id = $1 AND cloud_account_id = $2 AND deleted_at IS NULL
            RETURNING
                id, cloud_account_id, auth_mode, label, access_key_id_masked,
                role_arn, source_credential_ref, session_name, session_duration_seconds,
                credential_version, status, verified_caller_arn, last_verified_at,
                last_error_code, last_error_message, created_at, updated_at
            "#,
        )
        .bind(cred_id.0)
        .bind(account_id.0)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let remaining_active_credentials: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM cloud_credential_bindings
            WHERE cloud_account_id = $1
              AND id <> $2
              AND status = 'active'
              AND deleted_at IS NULL
            "#,
        )
        .bind(account_id.0)
        .bind(cred_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let cred_id_str = cred_id.0.to_string();

        let parked_waiting_verification_jobs: Vec<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE jobs
            SET
                status = 'waiting_verification',
                lease_owner = NULL,
                lease_expires_at = NULL,
                last_error_code = 'CREDENTIAL_REVOKED',
                last_error_message = $4,
                updated_at = now()
            WHERE cloud_account_id = $1
              AND status IN ('running', 'waiting_cloud')
              AND action_intent_written = true
              AND (input_ref->>'credential_id' = $2 OR $3 = 0)
            RETURNING id
            "#,
        )
        .bind(account_id.0)
        .bind(&cred_id_str)
        .bind(remaining_active_credentials)
        .bind("Cloud credential disabled/revoked while cloud mutation was in flight; manual verification required")
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let cancelled_pre_intent_jobs: Vec<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE jobs
            SET
                status = 'cancelled',
                lease_owner = NULL,
                lease_expires_at = NULL,
                finished_at = now(),
                last_error_code = 'CREDENTIAL_REVOKED',
                last_error_message = $4,
                updated_at = now()
            WHERE cloud_account_id = $1
              AND status IN ('queued', 'running', 'retrying')
              AND action_intent_written = false
              AND (input_ref->>'credential_id' = $2 OR $3 = 0)
            RETURNING id
            "#,
        )
        .bind(account_id.0)
        .bind(&cred_id_str)
        .bind(remaining_active_credentials)
        .bind("Cancelled before cloud dispatch because cloud credential was disabled/revoked")
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let affected_job_ids: Vec<Uuid> = parked_waiting_verification_jobs
            .iter()
            .chain(cancelled_pre_intent_jobs.iter())
            .copied()
            .collect();
        if !affected_job_ids.is_empty() {
            sqlx::query("DELETE FROM resource_mutex_locks WHERE job_id = ANY($1)")
                .bind(&affected_job_ids)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_error)?;
        }

        let active_instances_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM instances WHERE cloud_account_id = $1 AND deleted_at IS NULL AND lifecycle_state <> 'deleted'",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let active_static_ips_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM static_ips WHERE cloud_account_id = $1 AND deleted_at IS NULL AND lifecycle_state <> 'released'",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let active_snapshots_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM snapshots WHERE cloud_account_id = $1 AND deleted_at IS NULL AND state <> 'deleted'",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let active_disks_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM attached_disks WHERE cloud_account_id = $1 AND deleted_at IS NULL AND state <> 'deleted'",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let total_active_billing_resources = active_instances_count
            + active_static_ips_count
            + active_snapshots_count
            + active_disks_count;

        let billing_warning = format!(
            "Credential {cred_id} disabled for AWS account {}. {} in-flight job(s) parked in waiting_verification, {} queued job(s) cancelled, and {} active cloud resource(s) ({} instances, {} static IPs, {} snapshots, {} disks) continue incurring AWS billing charges.",
            aws_account_id.0,
            parked_waiting_verification_jobs.len(),
            cancelled_pre_intent_jobs.len(),
            total_active_billing_resources,
            active_instances_count,
            active_static_ips_count,
            active_snapshots_count,
            active_disks_count,
        );

        append_audit_log_tx(
            &mut tx,
            principal,
            source_ip,
            Some(account_id),
            "cloud_credential.revoked",
            Some(json!({
                "credential_id": cred_id.0,
                "status": prev_status,
            })),
            Some(json!({
                "credential_id": cred_id.0,
                "status": "disabled",
                "remaining_active_credentials": remaining_active_credentials,
                "parked_waiting_verification_jobs": parked_waiting_verification_jobs.len(),
                "cancelled_pre_intent_jobs": cancelled_pre_intent_jobs.len(),
                "active_billing_resources": total_active_billing_resources,
                "billing_warning": billing_warning,
            })),
            request_id,
            "succeeded",
            None,
        )
        .await?;

        let channel_row = sqlx::query(
            r#"
            SELECT id, tenant_user_id
            FROM notification_channels
            WHERE deleted_at IS NULL
              AND is_enabled = true
              AND (scope = 'system_fault' OR tenant_user_id = $1)
            ORDER BY CASE WHEN scope = 'system_fault' THEN 0 ELSE 1 END, created_at ASC
            LIMIT 1
            "#,
        )
        .bind(principal.user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let outbox_alert_enqueued = if let Some(ch) = channel_row {
            let channel_id: Uuid = ch.try_get("id").map_err(map_sqlx_error)?;
            let tenant_uid: Option<Uuid> = ch.try_get("tenant_user_id").map_err(map_sqlx_error)?;
            let dedupe_key = format!(
                "cred_revoked:{}:{}:{}",
                cred_id.0,
                request_id,
                Uuid::new_v4()
            );
            sqlx::query(
                r#"
                INSERT INTO notification_outbox (
                    tenant_user_id, channel_id, event_type, severity, dedupe_key, payload_redacted, status
                ) VALUES ($1, $2, 'cloud_credential.revoked', 'critical', $3, $4, 'pending')
                "#,
            )
            .bind(tenant_uid)
            .bind(channel_id)
            .bind(dedupe_key)
            .bind(json!({
                "event": "cloud_credential.revoked",
                "cloud_account_id": account_id.0,
                "aws_account_id": aws_account_id.0,
                "credential_id": cred_id.0,
                "parked_waiting_verification_jobs": parked_waiting_verification_jobs.len(),
                "cancelled_pre_intent_jobs": cancelled_pre_intent_jobs.len(),
                "active_billing_resources": total_active_billing_resources,
                "billing_warning": billing_warning,
            }))
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;
            true
        } else {
            false
        };

        let credential = decode_credential_binding(&updated_row)?;
        tx.commit().await.map_err(map_sqlx_error)?;

        Ok(DisableCredentialOutcome {
            credential,
            aws_account_id,
            remaining_active_credentials,
            parked_waiting_verification_jobs,
            cancelled_pre_intent_jobs,
            active_instances_count,
            active_static_ips_count,
            active_snapshots_count,
            active_disks_count,
            total_active_billing_resources,
            admin_alert_emitted: true,
            outbox_alert_enqueued,
            billing_warning,
        })
    }

    pub async fn check_credential_dependencies(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        cred_id: CredentialId,
    ) -> CoreResult<CredentialDependencyCheck> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let check = check_dependencies_tx(&mut tx, account_id, cred_id).await?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(check)
    }

    pub async fn delete_credential(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        cred_id: CredentialId,
        request_id: &str,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<CredentialDependencyCheck> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_credential_bindings WHERE id = $1 AND cloud_account_id = $2 AND deleted_at IS NULL FOR UPDATE)",
        )
        .bind(cred_id.0)
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if !exists {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "credential binding not found",
            ));
        }

        let deps = check_dependencies_tx(&mut tx, account_id, cred_id).await?;
        if deps.has_blockers() {
            let mut err = CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot delete credential while dependent active resources or pending/unknown-outcome jobs exist",
            );
            if deps.pending_jobs > 0 {
                err = err.with_detail(
                    "pending_jobs",
                    format!(
                        "{} active/pending jobs rely on this credential",
                        deps.pending_jobs
                    ),
                );
            }
            if deps.unknown_outcome_jobs > 0 {
                err = err.with_detail(
                    "unknown_outcome_jobs",
                    format!(
                        "{} unknown_outcome or waiting_verification jobs require reconciliation",
                        deps.unknown_outcome_jobs
                    ),
                );
            }
            if deps.other_active_credentials == 0 && deps.active_instances > 0 {
                err = err.with_detail(
                    "active_instances",
                    format!(
                        "{} active instances rely on this credential",
                        deps.active_instances
                    ),
                );
            }
            if deps.other_active_credentials == 0
                && (deps.active_static_ips > 0
                    || deps.active_snapshots > 0
                    || deps.active_disks > 0
                    || deps.active_dns_bindings > 0)
            {
                err = err.with_detail(
                    "companion_resources",
                    format!(
                        "static_ips={}, snapshots={}, disks={}, dns_bindings={}",
                        deps.active_static_ips,
                        deps.active_snapshots,
                        deps.active_disks,
                        deps.active_dns_bindings
                    ),
                );
            }
            return Err(err);
        }

        sqlx::query(
            r#"
            UPDATE cloud_credential_bindings
            SET
                status = 'disabled',
                encrypted_secret_payload = NULL,
                nonce = NULL,
                external_id_value = NULL,
                deleted_at = now()
            WHERE id = $1 AND cloud_account_id = $2 AND deleted_at IS NULL
            "#,
        )
        .bind(cred_id.0)
        .bind(account_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        append_audit_log_tx(
            &mut tx,
            principal,
            source_ip,
            Some(account_id),
            "cloud_credential.deleted",
            None,
            Some(json!({
                "credential_id": cred_id.0,
                "other_active_credentials": deps.other_active_credentials,
            })),
            request_id,
            "succeeded",
            None,
        )
        .await?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(deps)
    }

    /// Consume a single-use `reauth_confirmations` token matching `token_sha256` and `action_type` (`API-01`).
    pub async fn consume_confirmation_token(
        &self,
        principal: &AuthPrincipal,
        token_sha256: &[u8],
        expected_action_type: &str,
        expected_params_digest: &[u8],
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let row = sqlx::query(
            r#"
            SELECT id, action_type, params_digest, expires_at, consumed_at
            FROM reauth_confirmations
            WHERE user_id = $1 AND token_hash = $2
            FOR UPDATE
            "#,
        )
        .bind(principal.user_id.0)
        .bind(token_sha256)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token is invalid or belongs to another user",
            )
        })?;

        let action_type: String = row.try_get("action_type").map_err(map_sqlx_error)?;
        let params_digest: Vec<u8> = row.try_get("params_digest").map_err(map_sqlx_error)?;
        let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(map_sqlx_error)?;
        let consumed_at: Option<DateTime<Utc>> =
            row.try_get("consumed_at").map_err(map_sqlx_error)?;
        let row_id: Uuid = row.try_get("id").map_err(map_sqlx_error)?;

        if consumed_at.is_some() {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token has already been consumed",
            ));
        }
        if expires_at <= Utc::now() {
            return Err(CoreError::new(
                ErrorCode::ConfirmationExpired,
                "confirmation token has expired",
            ));
        }
        if action_type != expected_action_type || params_digest.as_slice() != expected_params_digest
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token action or parameter digest mismatch",
            ));
        }

        let res = sqlx::query(
            "UPDATE reauth_confirmations SET consumed_at = now() WHERE id = $1 AND consumed_at IS NULL",
        )
        .bind(row_id)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if res.rows_affected() == 0 {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token was concurrently consumed",
            ));
        }

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(())
    }

    pub async fn get_idempotency_record(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
    ) -> CoreResult<Option<StoredIdempotencyRow>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT id, actor_user_id, action_type, idempotency_key, request_digest,
                   status, http_status, response_body, expires_at, created_at
            FROM idempotency_keys
            WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
            "#,
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let out = row
            .map(|r| -> CoreResult<StoredIdempotencyRow> {
                Ok(StoredIdempotencyRow {
                    id: r.try_get("id").map_err(map_sqlx_error)?,
                    actor_user_id: UserId(r.try_get("actor_user_id").map_err(map_sqlx_error)?),
                    action_type: r.try_get("action_type").map_err(map_sqlx_error)?,
                    idempotency_key: r.try_get("idempotency_key").map_err(map_sqlx_error)?,
                    request_digest: r.try_get("request_digest").map_err(map_sqlx_error)?,
                    status: r.try_get("status").map_err(map_sqlx_error)?,
                    http_status: r.try_get("http_status").map_err(map_sqlx_error)?,
                    response_body: r.try_get("response_body").map_err(map_sqlx_error)?,
                    expires_at: r.try_get("expires_at").map_err(map_sqlx_error)?,
                    created_at: r.try_get("created_at").map_err(map_sqlx_error)?,
                })
            })
            .transpose()?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_terminal_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        request_digest: &[u8],
        http_status: i32,
        response_body: &Value,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let expires_at = now + chrono::Duration::hours(24);
        sqlx::query(
            r#"
            INSERT INTO idempotency_keys (
                actor_user_id, action_type, idempotency_key, request_digest,
                status, http_status, response_body, terminal_at, expires_at
            ) VALUES ($1, $2, $3, $4, 'terminal', $5, $6, $7, $8)
            ON CONFLICT (actor_user_id, action_type, idempotency_key)
            DO UPDATE SET
                status = 'terminal',
                http_status = EXCLUDED.http_status,
                response_body = EXCLUDED.response_body,
                terminal_at = EXCLUDED.terminal_at,
                expires_at = EXCLUDED.expires_at
            "#,
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .bind(request_digest)
        .bind(http_status)
        .bind(response_body)
        .bind(now)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(())
    }
}

#[async_trait]
impl AccountRepo for C04Repo {
    async fn find_by_id(
        &self,
        principal: &AuthPrincipal,
        id: AccountId,
    ) -> CoreResult<Option<CloudAccountEntity>> {
        self.find_account_summary_by_id(principal, id)
            .await
            .map(|opt| opt.map(|s| s.account))
    }

    async fn list_accounts(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<CloudAccountEntity>, PaginationMeta)> {
        let (summaries, meta) = self.list_account_summaries(principal, None, page).await?;
        Ok((summaries.into_iter().map(|s| s.account).collect(), meta))
    }

    async fn list_permission_checks(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
    ) -> CoreResult<Vec<PermissionCheckItem>> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let rows = sqlx::query(
            r#"
            SELECT DISTINCT ON (pc.capability)
                pc.capability, pc.check_status, pc.detail, pc.checked_at
            FROM cloud_account_permission_checks pc
            JOIN cloud_credential_bindings ccb ON ccb.id = pc.credential_binding_id
            WHERE pc.cloud_account_id = $1
              AND ccb.deleted_at IS NULL
            ORDER BY pc.capability, pc.checked_at DESC
            "#,
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let mut checks = Vec::with_capacity(rows.len());
        for row in rows {
            let cap_str: String = row.try_get("capability").map_err(map_sqlx_error)?;
            let status_str: String = row.try_get("check_status").map_err(map_sqlx_error)?;
            let detail: String = row.try_get("detail").map_err(map_sqlx_error)?;
            let checked_at: DateTime<Utc> = row.try_get("checked_at").map_err(map_sqlx_error)?;

            checks.push(PermissionCheckItem {
                capability: parse_capability(&cap_str)?,
                status: parse_check_status(&status_str)?,
                detail,
                checked_at,
            });
        }
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(checks)
    }
}

fn require_super_admin(principal: &AuthPrincipal) -> CoreResult<()> {
    if principal.role.is_super_admin() {
        Ok(())
    } else {
        Err(CoreError::new(
            ErrorCode::Forbidden,
            "super_admin role is required for cloud account credential management",
        ))
    }
}

async fn insert_credential_binding_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    account_id: AccountId,
    input: &NewCredentialBindingInput,
) -> CoreResult<CredentialBindingRecord> {
    let row = sqlx::query(
        r#"
        INSERT INTO cloud_credential_bindings (
            id, cloud_account_id, auth_mode, label, access_key_id_masked,
            role_arn, source_credential_ref, external_id_value, session_name,
            session_duration_seconds, encrypted_secret_payload, key_version, nonce,
            credential_version, status, verified_caller_arn, last_verified_at, created_by_user_id
        ) VALUES (
            $1, $2, $3, $4, $5,
            $6, $7, NULL, $8,
            $9, $10, $11, $12,
            1, 'active', $13, now(), $14
        )
        RETURNING
            id, cloud_account_id, auth_mode, label, access_key_id_masked,
            role_arn, source_credential_ref, session_name, session_duration_seconds,
            credential_version, status, verified_caller_arn, last_verified_at,
            last_error_code, last_error_message, created_at, updated_at
        "#,
    )
    .bind(input.credential_id.0)
    .bind(account_id.0)
    .bind(credential_kind_db_str(input.auth_mode))
    .bind(&input.label)
    .bind(&input.access_key_id_masked)
    .bind(&input.role_arn)
    .bind(&input.source_credential_ref)
    .bind(&input.session_name)
    .bind(input.session_duration_seconds)
    .bind(&input.encrypted_payload.ciphertext)
    .bind(input.encrypted_payload.key_version)
    .bind(&input.encrypted_payload.nonce)
    .bind(&input.verified_caller_arn)
    .bind(principal.user_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    decode_credential_binding(&row)
}

async fn fetch_encrypted_credential_tx(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Option<AccountId>,
    cred_id: CredentialId,
) -> CoreResult<Option<EncryptedCredentialRecord>> {
    let row = sqlx::query(
        r#"
        SELECT
            ccb.id, ccb.cloud_account_id, ca.aws_account_id, ccb.auth_mode, ccb.label,
            ccb.role_arn, ccb.source_credential_ref, ccb.session_name, ccb.session_duration_seconds,
            ccb.encrypted_secret_payload, ccb.key_version, ccb.nonce,
            ccb.credential_version, ccb.status
        FROM cloud_credential_bindings ccb
        JOIN cloud_accounts ca ON ca.id = ccb.cloud_account_id
        WHERE ccb.id = $1
          AND ($2::uuid IS NULL OR ccb.cloud_account_id = $2)
          AND ccb.deleted_at IS NULL
          AND ca.deleted_at IS NULL
        "#,
    )
    .bind(cred_id.0)
    .bind(account_id.map(|a| a.0))
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let Some(r) = row else {
        return Ok(None);
    };

    let ciphertext: Option<Vec<u8>> = r
        .try_get("encrypted_secret_payload")
        .map_err(map_sqlx_error)?;
    let nonce: Option<Vec<u8>> = r.try_get("nonce").map_err(map_sqlx_error)?;
    let key_version: i32 = r.try_get("key_version").map_err(map_sqlx_error)?;
    let (Some(ciphertext), Some(nonce)) = (ciphertext, nonce) else {
        return Err(CoreError::new(
            ErrorCode::EncryptionError,
            "encrypted credential payload or nonce is missing",
        ));
    };

    let auth_mode_str: String = r.try_get("auth_mode").map_err(map_sqlx_error)?;
    let status_str: String = r.try_get("status").map_err(map_sqlx_error)?;
    let raw_aws_id: String = r.try_get("aws_account_id").map_err(map_sqlx_error)?;

    Ok(Some(EncryptedCredentialRecord {
        id: CredentialId(r.try_get("id").map_err(map_sqlx_error)?),
        cloud_account_id: AccountId(r.try_get("cloud_account_id").map_err(map_sqlx_error)?),
        aws_account_id: AwsAccountId(raw_aws_id),
        auth_mode: parse_credential_kind(&auth_mode_str)?,
        label: r.try_get("label").map_err(map_sqlx_error)?,
        role_arn: r.try_get("role_arn").map_err(map_sqlx_error)?,
        source_credential_ref: r.try_get("source_credential_ref").map_err(map_sqlx_error)?,
        session_name: r.try_get("session_name").map_err(map_sqlx_error)?,
        session_duration_seconds: r
            .try_get("session_duration_seconds")
            .map_err(map_sqlx_error)?,
        encrypted_payload: EncryptedPayload {
            key_version,
            nonce,
            ciphertext,
        },
        credential_version: r.try_get("credential_version").map_err(map_sqlx_error)?,
        status: parse_credential_status(&status_str)?,
    }))
}

async fn upsert_permission_checks_tx(
    tx: &mut Transaction<'_, Postgres>,
    account_id: AccountId,
    cred_id: CredentialId,
    checks: &[PermissionCheckItem],
) -> CoreResult<()> {
    for item in checks {
        let cap_str = capability_db_str(item.capability);
        let status_str = item.status.as_db_str();
        sqlx::query(
            r#"
            INSERT INTO cloud_account_permission_checks (
                cloud_account_id, credential_binding_id, capability, check_status, detail, checked_at
            ) VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (cloud_account_id, credential_binding_id, capability)
            DO UPDATE SET
                check_status = EXCLUDED.check_status,
                detail = EXCLUDED.detail,
                checked_at = EXCLUDED.checked_at
            "#,
        )
        .bind(account_id.0)
        .bind(cred_id.0)
        .bind(cap_str)
        .bind(status_str)
        .bind(&item.detail)
        .bind(item.checked_at)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_error)?;
    }
    Ok(())
}

async fn check_dependencies_tx(
    tx: &mut Transaction<'_, Postgres>,
    account_id: AccountId,
    cred_id: CredentialId,
) -> CoreResult<CredentialDependencyCheck> {
    let other_active_credentials: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM cloud_credential_bindings WHERE cloud_account_id = $1 AND id <> $2 AND status = 'active' AND deleted_at IS NULL",
    )
    .bind(account_id.0)
    .bind(cred_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let active_instances: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM instances WHERE cloud_account_id = $1 AND deleted_at IS NULL AND lifecycle_state <> 'deleted'",
    )
    .bind(account_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let active_static_ips: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM static_ips WHERE cloud_account_id = $1 AND deleted_at IS NULL AND lifecycle_state <> 'released'",
    )
    .bind(account_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let active_snapshots: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM snapshots WHERE cloud_account_id = $1 AND deleted_at IS NULL AND state <> 'deleted'",
    )
    .bind(account_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let active_disks: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM attached_disks WHERE cloud_account_id = $1 AND deleted_at IS NULL AND state <> 'deleted'",
    )
    .bind(account_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let active_dns_bindings: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM dns_bindings WHERE cloud_account_id = $1 AND deleted_at IS NULL AND status <> 'withdrawn'",
    )
    .bind(account_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let cred_id_str = cred_id.0.to_string();
    let pending_jobs: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM jobs
        WHERE cloud_account_id = $1
          AND status IN ('queued', 'running', 'waiting_cloud', 'retrying')
          AND (input_ref->>'credential_id' = $2 OR $3 = 0)
        "#,
    )
    .bind(account_id.0)
    .bind(&cred_id_str)
    .bind(other_active_credentials)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let unknown_outcome_jobs: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM jobs
        WHERE cloud_account_id = $1
          AND status IN ('waiting_verification', 'unknown_outcome')
          AND (input_ref->>'credential_id' = $2 OR $3 = 0)
        "#,
    )
    .bind(account_id.0)
    .bind(&cred_id_str)
    .bind(other_active_credentials)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    Ok(CredentialDependencyCheck {
        other_active_credentials,
        active_instances,
        active_static_ips,
        active_snapshots,
        active_disks,
        active_dns_bindings,
        pending_jobs,
        unknown_outcome_jobs,
    })
}

#[allow(clippy::too_many_arguments)]
async fn append_audit_log_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    source_ip: Option<IpAddr>,
    cloud_account_id: Option<AccountId>,
    action: &str,
    before_state: Option<Value>,
    after_state: Option<Value>,
    request_id: &str,
    outcome: &str,
    error_code: Option<&str>,
) -> CoreResult<()> {
    let (auth_identity_type, entry_point) = match principal.identity_type {
        AuthIdentityType::Session => ("session", "ui"),
        AuthIdentityType::ApiToken => ("api_token", "api_token"),
        AuthIdentityType::Cli => ("cli", "cli"),
        AuthIdentityType::Scheduler => ("scheduler", "scheduler"),
        AuthIdentityType::System => ("system", "worker"),
    };
    let source_ip_net = source_ip.map(ipnet::IpNet::from);

    sqlx::query(
        r#"
        INSERT INTO audit_logs (
            actor_user_id, auth_identity_type, source_ip, entry_point,
            cloud_account_id, action, before_state, after_state,
            request_id, outcome, error_code
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        "#,
    )
    .bind(principal.user_id.0)
    .bind(auth_identity_type)
    .bind(source_ip_net)
    .bind(entry_point)
    .bind(cloud_account_id.map(|a| a.0))
    .bind(action)
    .bind(before_state)
    .bind(after_state)
    .bind(request_id)
    .bind(outcome)
    .bind(error_code)
    .execute(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    Ok(())
}

fn decode_account_summary(row: &sqlx::postgres::PgRow) -> CoreResult<CloudAccountSummaryRecord> {
    let raw_aws_id: String = row.try_get("aws_account_id").map_err(map_sqlx_error)?;
    let payer_raw: Option<String> = row.try_get("payer_account_id").map_err(map_sqlx_error)?;
    let tags_val: Value = row.try_get("tags").map_err(map_sqlx_error)?;
    let tags: BTreeMap<String, String> = serde_json::from_value(tags_val).unwrap_or_default();

    Ok(CloudAccountSummaryRecord {
        account: CloudAccountEntity {
            id: AccountId(row.try_get("id").map_err(map_sqlx_error)?),
            external_id: row.try_get("external_id").map_err(map_sqlx_error)?,
            aws_account_id: AwsAccountId(raw_aws_id),
            payer_account_id: payer_raw.map(AwsAccountId),
            alias: row.try_get("alias").map_err(map_sqlx_error)?,
            account_group: row.try_get("account_group").map_err(map_sqlx_error)?,
            tags,
            is_enabled: row.try_get("is_enabled").map_err(map_sqlx_error)?,
            sync_interval_seconds: row
                .try_get("sync_interval_seconds")
                .map_err(map_sqlx_error)?,
            last_sync_started_at: row
                .try_get("last_sync_started_at")
                .map_err(map_sqlx_error)?,
            last_sync_succeeded_at: row
                .try_get("last_sync_succeeded_at")
                .map_err(map_sqlx_error)?,
            last_full_verify_at: row.try_get("last_full_verify_at").map_err(map_sqlx_error)?,
            created_at: row.try_get("created_at").map_err(map_sqlx_error)?,
            updated_at: row.try_get("updated_at").map_err(map_sqlx_error)?,
        },
        credential_count: row.try_get("credential_count").map_err(map_sqlx_error)?,
        sync_state: row.try_get("sync_state").map_err(map_sqlx_error)?,
    })
}

fn decode_credential_binding(row: &sqlx::postgres::PgRow) -> CoreResult<CredentialBindingRecord> {
    let auth_mode_str: String = row.try_get("auth_mode").map_err(map_sqlx_error)?;
    let status_str: String = row.try_get("status").map_err(map_sqlx_error)?;
    let auth_mode = parse_credential_kind(&auth_mode_str)?;
    let status = parse_credential_status(&status_str)?;
    let access_key_id_masked: Option<String> = row
        .try_get("access_key_id_masked")
        .map_err(map_sqlx_error)?;
    let role_arn: Option<String> = row.try_get("role_arn").map_err(map_sqlx_error)?;
    let masked_identity = match auth_mode {
        CredentialKind::AccessKey => access_key_id_masked
            .clone()
            .unwrap_or_else(|| "****".to_string()),
        CredentialKind::AssumeRole => role_arn
            .clone()
            .unwrap_or_else(|| "arn:aws:iam::****:role/****".to_string()),
    };

    Ok(CredentialBindingRecord {
        id: CredentialId(row.try_get("id").map_err(map_sqlx_error)?),
        cloud_account_id: AccountId(row.try_get("cloud_account_id").map_err(map_sqlx_error)?),
        auth_mode,
        label: row.try_get("label").map_err(map_sqlx_error)?,
        masked_identity,
        access_key_id_masked,
        role_arn,
        source_credential_ref: row
            .try_get("source_credential_ref")
            .map_err(map_sqlx_error)?,
        session_name: row.try_get("session_name").map_err(map_sqlx_error)?,
        session_duration_seconds: row
            .try_get("session_duration_seconds")
            .map_err(map_sqlx_error)?,
        credential_version: row.try_get("credential_version").map_err(map_sqlx_error)?,
        status,
        verified_caller_arn: row.try_get("verified_caller_arn").map_err(map_sqlx_error)?,
        last_verified_at: row.try_get("last_verified_at").map_err(map_sqlx_error)?,
        last_error_code: row.try_get("last_error_code").map_err(map_sqlx_error)?,
        last_error_message: row.try_get("last_error_message").map_err(map_sqlx_error)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_error)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_error)?,
    })
}

fn credential_kind_db_str(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::AccessKey => "access_key",
        CredentialKind::AssumeRole => "assume_role",
    }
}

fn parse_credential_kind(raw: &str) -> CoreResult<CredentialKind> {
    match raw {
        "access_key" => Ok(CredentialKind::AccessKey),
        "assume_role" => Ok(CredentialKind::AssumeRole),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown credential auth_mode: {other}"),
        )),
    }
}

fn parse_credential_status(raw: &str) -> CoreResult<CredentialStatus> {
    match raw {
        "active" => Ok(CredentialStatus::Active),
        "disabled" => Ok(CredentialStatus::Disabled),
        "invalid" => Ok(CredentialStatus::Invalid),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown credential status: {other}"),
        )),
    }
}

fn parse_capability(raw: &str) -> CoreResult<PermissionCapability> {
    match raw {
        "discovery" => Ok(PermissionCapability::Discovery),
        "monitoring" => Ok(PermissionCapability::Monitoring),
        "create" => Ok(PermissionCapability::Create),
        "lifecycle" => Ok(PermissionCapability::Lifecycle),
        "delete" => Ok(PermissionCapability::Delete),
        "network" => Ok(PermissionCapability::Network),
        "dns" => Ok(PermissionCapability::Dns),
        "billing" => Ok(PermissionCapability::Billing),
        "auto_destroy_scoped" => Ok(PermissionCapability::AutoDestroyScoped),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown permission capability: {other}"),
        )),
    }
}

fn parse_check_status(raw: &str) -> CoreResult<PermissionCheckStatus> {
    match raw {
        "verified" => Ok(PermissionCheckStatus::Verified),
        "missing" => Ok(PermissionCheckStatus::Missing),
        "unverified" => Ok(PermissionCheckStatus::Unverified),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown permission check status: {other}"),
        )),
    }
}

#[must_use]
pub fn capability_db_str(cap: PermissionCapability) -> &'static str {
    match cap {
        PermissionCapability::Discovery => "discovery",
        PermissionCapability::Monitoring => "monitoring",
        PermissionCapability::Create => "create",
        PermissionCapability::Lifecycle => "lifecycle",
        PermissionCapability::Delete => "delete",
        PermissionCapability::Network => "network",
        PermissionCapability::Dns => "dns",
        PermissionCapability::Billing => "billing",
        PermissionCapability::AutoDestroyScoped => "auto_destroy_scoped",
    }
}

fn map_sqlx_error(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(db_err) = &err {
        match db_err.code().as_deref() {
            Some("23505") => {
                return CoreError::new(
                    ErrorCode::ResourceConflict,
                    "resource already exists (unique constraint violation)",
                );
            }
            Some("42501") => {
                return CoreError::new(
                    ErrorCode::Forbidden,
                    "database row-level security policy denied access",
                );
            }
            _ => {}
        }
    }
    tracing::error!(error = %err, "C04Repo database error");
    CoreError::new(ErrorCode::DatabaseError, "database operation failed")
}
