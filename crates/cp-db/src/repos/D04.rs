//! Task D04: Compute Access & Security repository (`VM-01`, `VM-04`, `ID-02`):
//! - User- & region-isolated SSH keys (`ssh_keys`) with one-time encrypted private key storage & atomic purge
//! - Reusable firewall templates (`firewall_templates`)
//! - Instance firewall rules (`firewall_rules`) with optimistic version concurrency & audit history (`audit_logs`)
//! - Windows RDP credential metadata & single-use reveal tracking (`windows_rdp_credentials`)
//! - Forced RLS (`begin_rls_tx`) on `cp_app` for all tenant-scoped reads and writes.

use crate::db::{begin_rls_tx, begin_worker_tx, DbContext};
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, CloudCallContext, CoreError,
    CoreResult, CredentialId, EncryptedPayload, ErrorCode, FirewallRuleEntity, FirewallRuleId,
    FirewallTemplateId, InstanceEntity, InstanceId, InstanceLifecycleState, InstancePlatform,
    InstancePowerState, IpAddressType, JobId, OwnershipStatus, PageRequest, PaginationMeta,
    RequestId, SortDir, SshKeyId, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::BTreeMap;
use std::net::IpAddr;
use uuid::Uuid;

/// Persisted SSH key metadata (never carries plaintext private key material).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshKeyRecord {
    pub id: SshKeyId,
    pub external_id: Uuid,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub key_name: String,
    pub cloud_key_name: String,
    pub fingerprint: String,
    pub public_key: String,
    pub private_download_available: bool,
    pub privkey_downloaded_at: Option<DateTime<Utc>>,
    pub is_default: bool,
    pub referenced_instance_count: i64,
    pub created_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

/// Input for inserting a generated or imported SSH keypair.
#[derive(Clone)]
pub struct CreateSshKeyInput {
    pub id: SshKeyId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub key_name: String,
    pub cloud_key_name: String,
    pub fingerprint: String,
    pub public_key: String,
    pub encrypted_one_time_privkey: Option<EncryptedPayload>,
    pub is_default: bool,
}

impl std::fmt::Debug for CreateSshKeyInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateSshKeyInput")
            .field("id", &self.id)
            .field("tenant_user_id", &self.tenant_user_id)
            .field("cloud_account_id", &self.cloud_account_id)
            .field("region", &self.region)
            .field("key_name", &self.key_name)
            .field("cloud_key_name", &self.cloud_key_name)
            .field("fingerprint", &self.fingerprint)
            .field(
                "has_encrypted_privkey",
                &self.encrypted_one_time_privkey.is_some(),
            )
            .field("is_default", &self.is_default)
            .finish()
    }
}

/// Encrypted one-time private key blob retrieved atomically during purge-on-download.
#[derive(Clone)]
pub struct ConsumedOneTimePrivateKey {
    pub id: SshKeyId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub key_name: String,
    pub encrypted_payload: EncryptedPayload,
}

impl std::fmt::Debug for ConsumedOneTimePrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsumedOneTimePrivateKey")
            .field("id", &self.id)
            .field("tenant_user_id", &self.tenant_user_id)
            .field("region", &self.region)
            .field("encrypted_payload", &"[REDACTED]")
            .finish()
    }
}

/// Query parameters for listing SSH keys.
#[derive(Clone, Debug, Default)]
pub struct SshKeyListFilter {
    pub region: Option<String>,
    pub page: PageRequest,
    pub offset: Option<u64>,
}

/// Normalized firewall rule specification persisted inside templates and rules.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct FirewallRuleSpec {
    pub protocol: String,
    pub from_port: i32,
    pub to_port: i32,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub ipv6_cidrs: Vec<String>,
    #[serde(default)]
    pub cidr_list_aliases: Vec<String>,
}

/// Persisted firewall template (`firewall_templates`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallTemplateRecord {
    pub id: FirewallTemplateId,
    pub tenant_user_id: Option<UserId>,
    pub name: String,
    pub description: String,
    pub is_system_preset: bool,
    pub is_host_firewall_template: bool,
    pub rules: Vec<FirewallRuleSpec>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Verified firewall state for an instance (`instances` + `firewall_rules`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceFirewallRecord {
    pub instance_id: InstanceId,
    pub cloud_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub region: String,
    pub cloud_name: String,
    pub tenant_user_id: Option<UserId>,
    pub resource_generation: i64,
    pub version: i64,
    pub ip_address_type: IpAddressType,
    pub rules: Vec<FirewallRuleEntity>,
    pub verified_at: DateTime<Utc>,
}

/// Firewall application audit history item (`audit_logs`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallHistoryRecord {
    pub id: i64,
    pub external_id: Uuid,
    pub instance_id: InstanceId,
    pub resource_generation: Option<i64>,
    pub actor_user_id: Option<UserId>,
    pub action: String,
    pub outcome: String,
    pub before_state: Option<Value>,
    pub after_state: Option<Value>,
    pub request_id: Option<String>,
    pub aws_request_id: Option<String>,
    pub job_id: Option<JobId>,
    pub occurred_at: DateTime<Utc>,
}

/// Windows RDP credential metadata (`windows_rdp_credentials`).
#[derive(Clone)]
pub struct WindowsRdpCredentialRecord {
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub key_type: String,
    pub encrypted_password_data: Option<EncryptedPayload>,
    pub is_plaintext_allowed: bool,
    pub ready_at: Option<DateTime<Utc>>,
    pub revealed_once_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl std::fmt::Debug for WindowsRdpCredentialRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsRdpCredentialRecord")
            .field("instance_id", &self.instance_id)
            .field("key_type", &self.key_type)
            .field(
                "has_encrypted_password_data",
                &self.encrypted_password_data.is_some(),
            )
            .field("is_plaintext_allowed", &self.is_plaintext_allowed)
            .field("ready_at", &self.ready_at)
            .field("revealed_once_at", &self.revealed_once_at)
            .finish()
    }
}

/// Instance access metadata (`instances` + `windows_rdp_credentials` + `ssh_keys`).
#[derive(Clone, Debug)]
pub struct InstanceAccessRecord {
    pub instance: InstanceEntity,
    pub key_pair_name: Option<String>,
    pub ssh_key_id: Option<SshKeyId>,
    pub rdp_cred: Option<WindowsRdpCredentialRecord>,
}

/// Repository for D04 Compute Access & Security operations (`cp_app` Forced RLS).
#[derive(Clone, Debug)]
pub struct D04Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D04Repo {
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

    /// Resolve an authorized cloud account ID for `principal` in `region` when creating an SSH key.
    ///
    /// Note `ssh_keys` enforces `fk_ssh_keys_grant (tenant_user_id, cloud_account_id) -> user_account_grants`.
    /// For `member`, an active non-expired grant permitting `region` must exist.
    /// For `super_admin`, if an explicit enabled account has no grant row yet for the admin,
    /// ensures a self-grant row exists so the FK constraint is satisfied without opening member access.
    pub async fn resolve_ssh_key_account(
        &self,
        principal: &AuthPrincipal,
        requested_account_id: Option<AccountId>,
        region: &str,
    ) -> CoreResult<AccountId> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot create SSH keys",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let account_id = if let Some(req_acc) = requested_account_id {
            let acc_exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM cloud_accounts WHERE id = $1 AND is_enabled = true AND deleted_at IS NULL)",
            )
            .bind(req_acc.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("check cloud_accounts", e))?;

            if !acc_exists {
                return Err(CoreError::new(
                    if principal.role.is_super_admin() {
                        ErrorCode::NotFound
                    } else {
                        ErrorCode::Forbidden
                    },
                    "Cloud account not found, disabled, or not granted",
                ));
            }

            if principal.role.is_super_admin() {
                ensure_super_admin_self_grant_tx(&mut tx, principal.user_id, req_acc).await?;
                req_acc
            } else {
                let granted: Option<Uuid> = sqlx::query_scalar(
                    "SELECT g.cloud_account_id
                     FROM user_account_grants g
                     WHERE g.tenant_user_id = $1
                       AND g.cloud_account_id = $2
                       AND g.status = 'active'
                       AND (g.expires_at IS NULL OR g.expires_at > now())
                       AND (g.allowed_regions IS NULL OR $3 = ANY(g.allowed_regions))",
                )
                .bind(principal.user_id.0)
                .bind(req_acc.0)
                .bind(region)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_db_err("check user_account_grants", e))?;

                let Some(aid) = granted else {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        "No active account grant permits SSH key creation in this region",
                    ));
                };
                AccountId(aid)
            }
        } else {
            let granted: Option<Uuid> = sqlx::query_scalar(
                "SELECT g.cloud_account_id
                 FROM user_account_grants g
                 JOIN cloud_accounts ca ON ca.id = g.cloud_account_id
                 WHERE g.tenant_user_id = $1
                   AND g.status = 'active'
                   AND (g.expires_at IS NULL OR g.expires_at > now())
                   AND (g.allowed_regions IS NULL OR $2 = ANY(g.allowed_regions))
                   AND ca.is_enabled = true
                   AND ca.deleted_at IS NULL
                 ORDER BY g.created_at ASC, g.cloud_account_id ASC
                 LIMIT 1",
            )
            .bind(principal.user_id.0)
            .bind(region)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("resolve user_account_grants", e))?;

            if let Some(aid) = granted {
                AccountId(aid)
            } else if principal.role.is_super_admin() {
                let any_acc: Option<Uuid> = sqlx::query_scalar(
                    "SELECT id FROM cloud_accounts
                     WHERE is_enabled = true AND deleted_at IS NULL
                     ORDER BY created_at ASC, id ASC
                     LIMIT 1",
                )
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_db_err("resolve fallback cloud_account", e))?;
                let Some(aid) = any_acc else {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "No enabled cloud account available for SSH key creation",
                    ));
                };
                let acc_id = AccountId(aid);
                ensure_super_admin_self_grant_tx(&mut tx, principal.user_id, acc_id).await?;
                acc_id
            } else {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "No active account grant permits SSH key creation in this region",
                ));
            }
        };

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit resolve_ssh_key_account", e))?;
        Ok(account_id)
    }

    /// Resolve a `CloudCallContext` for an enabled `cloud_account_id` + `region`.
    /// Uses `system_pool` (when available) to look up active credential binding ID/version
    /// internally without exposing credential records to non-admin principals.
    pub async fn resolve_cloud_call_context(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        region: &str,
        request_id: &RequestId,
    ) -> CoreResult<CloudCallContext> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let aws_account_raw: Option<String> = sqlx::query_scalar(
            "SELECT aws_account_id FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lookup cloud_accounts aws_account_id", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit cloud_accounts lookup", e))?;

        let aws_raw = aws_account_raw.ok_or_else(|| {
            CoreError::new(
                ErrorCode::NotFound,
                "cloud account not found or inaccessible",
            )
        })?;
        let aws_account_id = AwsAccountId::parse(&aws_raw)
            .map_err(|e| CoreError::new(ErrorCode::InternalError, e))?;

        let (cred_id, cred_ver) = if let Some(sys_pool) = &self.system_pool {
            let mut stx = begin_worker_tx(sys_pool).await?;
            let row = sqlx::query(
                "SELECT id, credential_version
                 FROM cloud_credential_bindings
                 WHERE cloud_account_id = $1 AND status = 'active' AND deleted_at IS NULL
                 ORDER BY created_at DESC
                 LIMIT 1",
            )
            .bind(account_id.0)
            .fetch_optional(&mut *stx)
            .await
            .map_err(|e| map_db_err("lookup active credential binding", e))?;
            stx.commit()
                .await
                .map_err(|e| map_db_err("commit credential binding lookup", e))?;
            match row {
                Some(r) => (
                    CredentialId(r.try_get("id").map_err(|e| map_db_err("cred id", e))?),
                    r.try_get("credential_version")
                        .map_err(|e| map_db_err("cred version", e))?,
                ),
                None => (CredentialId(Uuid::nil()), 1),
            }
        } else if principal.role.is_super_admin() {
            let mut tx2 = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
            let row = sqlx::query(
                "SELECT id, credential_version
                 FROM cloud_credential_bindings
                 WHERE cloud_account_id = $1 AND status = 'active' AND deleted_at IS NULL
                 ORDER BY created_at DESC
                 LIMIT 1",
            )
            .bind(account_id.0)
            .fetch_optional(&mut *tx2)
            .await
            .map_err(|e| map_db_err("lookup admin credential binding", e))?;
            tx2.commit().await.ok();
            match row {
                Some(r) => (
                    CredentialId(r.try_get("id").map_err(|e| map_db_err("cred id", e))?),
                    r.try_get("credential_version")
                        .map_err(|e| map_db_err("cred version", e))?,
                ),
                None => (CredentialId(Uuid::nil()), 1),
            }
        } else {
            (CredentialId(Uuid::nil()), 1)
        };

        Ok(CloudCallContext {
            account_id,
            aws_account_id,
            region: region.to_string(),
            credential_id: cred_id,
            credential_version: cred_ver,
            request_id: request_id.clone(),
        })
    }

    /// Create an SSH keypair record in PostgreSQL under Forced RLS.
    pub async fn create_ssh_key(
        &self,
        principal: &AuthPrincipal,
        input: &CreateSshKeyInput,
    ) -> CoreResult<SshKeyRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot create SSH keys",
            ));
        }
        if !principal.role.is_super_admin() && input.tenant_user_id != principal.user_id {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Cannot create SSH key on behalf of another user",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let dup_user_name: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM ssh_keys
                WHERE tenant_user_id = $1
                  AND cloud_account_id = $2
                  AND region = $3
                  AND key_name = $4
                  AND deleted_at IS NULL
            )",
        )
        .bind(input.tenant_user_id.0)
        .bind(input.cloud_account_id.0)
        .bind(&input.region)
        .bind(&input.key_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("check duplicate ssh key name", e))?;

        if dup_user_name {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "SSH key '{}' already exists in region {}",
                    input.key_name, input.region
                ),
            ));
        }

        if input.is_default {
            sqlx::query(
                "UPDATE ssh_keys
                 SET is_default = false
                 WHERE tenant_user_id = $1
                   AND cloud_account_id = $2
                   AND region = $3
                   AND is_default = true
                   AND deleted_at IS NULL",
            )
            .bind(input.tenant_user_id.0)
            .bind(input.cloud_account_id.0)
            .bind(&input.region)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("clear previous default ssh key", e))?;
        }

        let (priv_ct, priv_ver, priv_nonce) = match &input.encrypted_one_time_privkey {
            Some(p) => (
                Some(p.ciphertext.as_slice()),
                Some(p.key_version),
                Some(p.nonce.as_slice()),
            ),
            None => (None, None, None),
        };

        let row = sqlx::query(
            "INSERT INTO ssh_keys (
                id, external_id, tenant_user_id, cloud_account_id, region,
                key_name, cloud_key_name, fingerprint, public_key,
                encrypted_one_time_privkey, privkey_key_version, privkey_nonce,
                privkey_downloaded_at, is_default
            ) VALUES (
                $1, $1, $2, $3, $4,
                $5, $6, $7, $8,
                $9, $10, $11,
                NULL, $12
            )
            RETURNING id, external_id, tenant_user_id, cloud_account_id, region,
                      key_name, cloud_key_name, fingerprint, public_key,
                      (encrypted_one_time_privkey IS NOT NULL AND privkey_downloaded_at IS NULL) AS private_download_available,
                      privkey_downloaded_at, is_default, created_at, deleted_at",
        )
        .bind(input.id.0)
        .bind(input.tenant_user_id.0)
        .bind(input.cloud_account_id.0)
        .bind(&input.region)
        .bind(&input.key_name)
        .bind(&input.cloud_key_name)
        .bind(&input.fingerprint)
        .bind(&input.public_key)
        .bind(priv_ct)
        .bind(priv_ver)
        .bind(priv_nonce)
        .bind(input.is_default)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert ssh_keys", e))?;

        let rec = row_to_ssh_key_record(&row, 0)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit create_ssh_key", e))?;
        Ok(rec)
    }

    /// List SSH keys visible under Forced RLS with optional region filter and stable pagination.
    pub async fn list_ssh_keys(
        &self,
        principal: &AuthPrincipal,
        filter: &SshKeyListFilter,
    ) -> CoreResult<(Vec<SshKeyRecord>, PaginationMeta)> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let limit = filter.page.limit.clamp(1, 200) as i64;
        let offset = filter
            .offset
            .or_else(|| {
                filter
                    .page
                    .cursor
                    .as_deref()
                    .and_then(|c| c.strip_prefix("offset:"))
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .unwrap_or(0) as i64;
        let (sort_key, sort_col) = match filter.page.sort_by.as_deref() {
            Some("name") => ("name", "k.key_name"),
            Some("region") => ("region", "k.region"),
            _ => ("created_at", "k.created_at"),
        };
        let eff_dir = filter.page.sort_dir.unwrap_or(SortDir::Desc);
        let sort_dir = match eff_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };

        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM ssh_keys k
             WHERE k.deleted_at IS NULL
               AND ($1::text IS NULL OR k.region = $1)",
        )
        .bind(filter.region.as_deref())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("count ssh_keys", e))?;

        let sql = format!(
            "SELECT k.id, k.external_id, k.tenant_user_id, k.cloud_account_id, k.region,
                    k.key_name, k.cloud_key_name, k.fingerprint, k.public_key,
                    (k.encrypted_one_time_privkey IS NOT NULL AND k.privkey_downloaded_at IS NULL) AS private_download_available,
                    k.privkey_downloaded_at, k.is_default, k.created_at, k.deleted_at,
                    (
                        SELECT COUNT(*)
                        FROM instances i
                        WHERE i.deleted_at IS NULL
                          AND i.cloud_account_id = k.cloud_account_id
                          AND i.region = k.region
                          AND (
                              i.tags->>'ssh_key_id' = k.id::text
                              OR i.tags->>'SshKeyId' = k.id::text
                              OR i.tags->>'key_pair_name' = k.cloud_key_name
                              OR i.tags->>'KeyPairName' = k.cloud_key_name
                          )
                    ) AS referenced_instance_count
             FROM ssh_keys k
             WHERE k.deleted_at IS NULL
               AND ($1::text IS NULL OR k.region = $1)
             ORDER BY {sort_col} {sort_dir}, k.id {sort_dir}
             LIMIT $2 OFFSET $3"
        );

        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(filter.region.as_deref())
            .bind(limit)
            .bind(offset)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list ssh_keys", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            let refs: i64 = row.try_get("referenced_instance_count").unwrap_or(0);
            items.push(row_to_ssh_key_record(row, refs)?);
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_ssh_keys", e))?;

        let next_offset = offset + (items.len() as i64);
        let has_more = next_offset < total;
        let meta = PaginationMeta {
            limit: limit as u32,
            has_more,
            next_cursor: if has_more {
                Some(format!("offset:{next_offset}"))
            } else {
                None
            },
            total_count: Some(total),
            sort_by: sort_key.to_string(),
            sort_dir: eff_dir,
        };
        Ok((items, meta))
    }

    /// Fetch a single SSH key by ID under Forced RLS (never exposes private key bytes).
    pub async fn get_ssh_key(
        &self,
        principal: &AuthPrincipal,
        id: SshKeyId,
    ) -> CoreResult<Option<SshKeyRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rec = fetch_ssh_key_in_tx(&mut tx, id).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_ssh_key", e))?;
        Ok(rec)
    }

    /// Rename an SSH key and/or mark it as default for `(tenant_user_id, cloud_account_id, region)`.
    pub async fn update_ssh_key(
        &self,
        principal: &AuthPrincipal,
        id: SshKeyId,
        name: Option<&str>,
        is_default: Option<bool>,
    ) -> CoreResult<SshKeyRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot update SSH keys",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let existing = fetch_ssh_key_in_tx(&mut tx, id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "SSH key not found"))?;

        if let Some(new_name) = name {
            if new_name != existing.key_name {
                let conflict: bool = sqlx::query_scalar(
                    "SELECT EXISTS(
                        SELECT 1 FROM ssh_keys
                        WHERE tenant_user_id = $1
                          AND cloud_account_id = $2
                          AND region = $3
                          AND key_name = $4
                          AND id <> $5
                          AND deleted_at IS NULL
                    )",
                )
                .bind(existing.tenant_user_id.0)
                .bind(existing.cloud_account_id.0)
                .bind(&existing.region)
                .bind(new_name)
                .bind(id.0)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_db_err("check ssh key rename conflict", e))?;
                if conflict {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!(
                            "SSH key '{new_name}' already exists in region {}",
                            existing.region
                        ),
                    ));
                }
            }
        }

        if is_default == Some(true) {
            sqlx::query(
                "UPDATE ssh_keys
                 SET is_default = false
                 WHERE tenant_user_id = $1
                   AND cloud_account_id = $2
                   AND region = $3
                   AND id <> $4
                   AND is_default = true
                   AND deleted_at IS NULL",
            )
            .bind(existing.tenant_user_id.0)
            .bind(existing.cloud_account_id.0)
            .bind(&existing.region)
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("unset other default ssh keys", e))?;
        }

        sqlx::query(
            "UPDATE ssh_keys
             SET key_name = COALESCE($2, key_name),
                 is_default = COALESCE($3, is_default)
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id.0)
        .bind(name)
        .bind(is_default)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("update ssh_keys", e))?;

        let updated = fetch_ssh_key_in_tx(&mut tx, id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "SSH key not found"))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_ssh_key", e))?;
        Ok(updated)
    }

    /// Soft-delete an SSH key (purging any unconsumed private key material) if unreferenced or `force = true`.
    pub async fn soft_delete_ssh_key(
        &self,
        principal: &AuthPrincipal,
        id: SshKeyId,
        force: bool,
    ) -> CoreResult<SshKeyRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot delete SSH keys",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let existing = fetch_ssh_key_in_tx(&mut tx, id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "SSH key not found"))?;

        if existing.referenced_instance_count > 0 && !force {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "SSH key is referenced by {} active instance(s); pass force=true to delete",
                    existing.referenced_instance_count
                ),
            ));
        }

        sqlx::query(
            "UPDATE ssh_keys
             SET deleted_at = now(),
                 is_default = false,
                 encrypted_one_time_privkey = NULL,
                 privkey_key_version = NULL,
                 privkey_nonce = NULL
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("soft delete ssh_keys", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit soft_delete_ssh_key", e))?;
        Ok(existing)
    }

    /// Atomically consume and purge the one-time encrypted private key for `id`.
    ///
    /// Security invariants (`VM-04`):
    /// - `readonly` is always denied (`403 Forbidden`).
    /// - Cross-user download is strictly denied even for `super_admin` (`403 Forbidden`).
    /// - Row lock (`FOR UPDATE`) ensures two concurrent requests cannot both download the key.
    /// - Immediately sets `encrypted_one_time_privkey = NULL`, `privkey_key_version = NULL`,
    ///   `privkey_nonce = NULL`, and `privkey_downloaded_at = now()`.
    pub async fn consume_one_time_private_key(
        &self,
        principal: &AuthPrincipal,
        id: SshKeyId,
        now: DateTime<Utc>,
    ) -> CoreResult<ConsumedOneTimePrivateKey> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot download private SSH keys",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, region, key_name,
                    encrypted_one_time_privkey, privkey_key_version, privkey_nonce,
                    privkey_downloaded_at
             FROM ssh_keys
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lock ssh_keys for one-time download", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "SSH key not found"))?;

        let owner_id = UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("owner", e))?,
        );
        if owner_id != principal.user_id {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "One-time private key download is restricted strictly to the key creator",
            ));
        }

        let downloaded_at: Option<DateTime<Utc>> = row
            .try_get("privkey_downloaded_at")
            .map_err(|e| map_db_err("privkey_downloaded_at", e))?;
        let ct: Option<Vec<u8>> = row
            .try_get("encrypted_one_time_privkey")
            .map_err(|e| map_db_err("encrypted_one_time_privkey", e))?;
        let key_ver: Option<i32> = row
            .try_get("privkey_key_version")
            .map_err(|e| map_db_err("privkey_key_version", e))?;
        let nonce: Option<Vec<u8>> = row
            .try_get("privkey_nonce")
            .map_err(|e| map_db_err("privkey_nonce", e))?;

        if downloaded_at.is_some() || ct.is_none() || key_ver.is_none() || nonce.is_none() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "One-time private key has already been downloaded or is not available",
            ));
        }

        let updated = sqlx::query(
            "UPDATE ssh_keys
             SET encrypted_one_time_privkey = NULL,
                 privkey_key_version = NULL,
                 privkey_nonce = NULL,
                 privkey_downloaded_at = $2
             WHERE id = $1
               AND tenant_user_id = $3
               AND deleted_at IS NULL
               AND privkey_downloaded_at IS NULL
               AND encrypted_one_time_privkey IS NOT NULL",
        )
        .bind(id.0)
        .bind(now)
        .bind(principal.user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("purge one-time private key", e))?;

        if updated.rows_affected() != 1 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "One-time private key was concurrently consumed",
            ));
        }

        let cloud_account_id = AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        );
        let region: String = row.try_get("region").map_err(|e| map_db_err("region", e))?;
        let key_name: String = row
            .try_get("key_name")
            .map_err(|e| map_db_err("key_name", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit consume_one_time_private_key", e))?;

        Ok(ConsumedOneTimePrivateKey {
            id,
            tenant_user_id: owner_id,
            cloud_account_id,
            region,
            key_name,
            encrypted_payload: EncryptedPayload {
                key_version: key_ver.unwrap_or(1),
                nonce: nonce.unwrap_or_default(),
                ciphertext: ct.unwrap_or_default(),
            },
        })
    }

    /// Bind an existing SSH key to an owned active instance in the same account & region (`tags` metadata).
    pub async fn bind_ssh_key_to_instance(
        &self,
        principal: &AuthPrincipal,
        key_id: SshKeyId,
        instance_id: InstanceId,
    ) -> CoreResult<SshKeyRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot bind SSH keys",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let key = fetch_ssh_key_in_tx(&mut tx, key_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "SSH key not found"))?;

        let inst_row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, region, tags
             FROM instances
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lock instance for ssh key bind", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

        let inst_owner: Option<Uuid> = inst_row
            .try_get("tenant_user_id")
            .map_err(|e| map_db_err("inst owner", e))?;
        let inst_account = AccountId(
            inst_row
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("inst account", e))?,
        );
        let inst_region: String = inst_row
            .try_get("region")
            .map_err(|e| map_db_err("inst region", e))?;

        if inst_owner != Some(key.tenant_user_id.0) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Cannot bind an SSH key to an instance owned by another user",
            ));
        }
        if inst_account != key.cloud_account_id || inst_region != key.region {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "SSH key account and region must match instance account and region",
            ));
        }

        let mut tags: Value = inst_row
            .try_get("tags")
            .unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
        if !tags.is_object() {
            tags = Value::Object(serde_json::Map::new());
        }
        if let Some(obj) = tags.as_object_mut() {
            obj.insert(
                "ssh_key_id".to_string(),
                Value::String(key.id.0.to_string()),
            );
            obj.insert(
                "key_pair_name".to_string(),
                Value::String(key.cloud_key_name.clone()),
            );
        }

        sqlx::query("UPDATE instances SET tags = $2 WHERE id = $1")
            .bind(instance_id.0)
            .bind(&tags)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("update instance ssh_key tags", e))?;

        let updated = fetch_ssh_key_in_tx(&mut tx, key_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "SSH key not found"))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit bind_ssh_key_to_instance", e))?;
        Ok(updated)
    }

    /// List firewall templates visible to `principal` under Forced RLS.
    pub async fn list_firewall_templates(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
        explicit_offset: Option<u64>,
    ) -> CoreResult<(Vec<FirewallTemplateRecord>, PaginationMeta)> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let limit = page.limit.clamp(1, 200) as i64;
        let offset = explicit_offset
            .or_else(|| {
                page.cursor
                    .as_deref()
                    .and_then(|c| c.strip_prefix("offset:"))
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .unwrap_or(0) as i64;
        let (sort_key, sort_col) = match page.sort_by.as_deref() {
            Some("name") => ("name", "name"),
            _ => ("created_at", "created_at"),
        };
        let eff_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let sort_dir = match eff_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };

        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM firewall_templates")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("count firewall_templates", e))?;

        let sql = format!(
            "SELECT id, tenant_user_id, name, is_system_preset, is_host_firewall_template,
                    rules_json, description, created_at, updated_at
             FROM firewall_templates
             ORDER BY {sort_col} {sort_dir}, id {sort_dir}
             LIMIT $1 OFFSET $2"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(limit)
            .bind(offset)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list firewall_templates", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(row_to_firewall_template(row)?);
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_firewall_templates", e))?;

        let next_offset = offset + (items.len() as i64);
        let has_more = next_offset < total;
        let meta = PaginationMeta {
            limit: limit as u32,
            has_more,
            next_cursor: if has_more {
                Some(format!("offset:{next_offset}"))
            } else {
                None
            },
            total_count: Some(total),
            sort_by: sort_key.to_string(),
            sort_dir: eff_dir,
        };
        Ok((items, meta))
    }

    pub async fn get_firewall_template(
        &self,
        principal: &AuthPrincipal,
        id: FirewallTemplateId,
    ) -> CoreResult<Option<FirewallTemplateRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            "SELECT id, tenant_user_id, name, is_system_preset, is_host_firewall_template,
                    rules_json, description, created_at, updated_at
             FROM firewall_templates
             WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get firewall_template", e))?;
        let rec = row.as_ref().map(row_to_firewall_template).transpose()?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_firewall_template", e))?;
        Ok(rec)
    }

    pub async fn create_firewall_template(
        &self,
        principal: &AuthPrincipal,
        name: &str,
        description: &str,
        is_system_preset: bool,
        is_host_firewall_template: bool,
        rules: &[FirewallRuleSpec],
    ) -> CoreResult<FirewallTemplateRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot create firewall templates",
            ));
        }
        if (is_system_preset || is_host_firewall_template) && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Only super administrators may create system or host firewall presets",
            ));
        }

        let rules_json = serde_json::to_value(rules).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid firewall rules: {e}"),
            )
        })?;
        let id = FirewallTemplateId::new_v4();

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            "INSERT INTO firewall_templates (
                id, tenant_user_id, name, is_system_preset, is_host_firewall_template,
                rules_json, description
            ) VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING id, tenant_user_id, name, is_system_preset, is_host_firewall_template,
                      rules_json, description, created_at, updated_at",
        )
        .bind(id.0)
        .bind(principal.user_id.0)
        .bind(name)
        .bind(is_system_preset)
        .bind(is_host_firewall_template)
        .bind(&rules_json)
        .bind(description)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert firewall_templates", e))?;

        let rec = row_to_firewall_template(&row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit create_firewall_template", e))?;
        Ok(rec)
    }

    pub async fn update_firewall_template(
        &self,
        principal: &AuthPrincipal,
        id: FirewallTemplateId,
        name: &str,
        description: &str,
        rules: &[FirewallRuleSpec],
    ) -> CoreResult<FirewallTemplateRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot update firewall templates",
            ));
        }
        let rules_json = serde_json::to_value(rules).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid firewall rules: {e}"),
            )
        })?;

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            "UPDATE firewall_templates
             SET name = $2,
                 description = $3,
                 rules_json = $4,
                 updated_at = now()
             WHERE id = $1
             RETURNING id, tenant_user_id, name, is_system_preset, is_host_firewall_template,
                       rules_json, description, created_at, updated_at",
        )
        .bind(id.0)
        .bind(name)
        .bind(description)
        .bind(&rules_json)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("update firewall_templates", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Firewall template not found"))?;

        let rec = row_to_firewall_template(&row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_firewall_template", e))?;
        Ok(rec)
    }

    pub async fn delete_firewall_template(
        &self,
        principal: &AuthPrincipal,
        id: FirewallTemplateId,
    ) -> CoreResult<bool> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot delete firewall templates",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let res = sqlx::query("DELETE FROM firewall_templates WHERE id = $1")
            .bind(id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("delete firewall_templates", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit delete_firewall_template", e))?;

        if res.rows_affected() == 0 {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Firewall template not found",
            ));
        }
        Ok(true)
    }

    /// Fetch an instance's current persisted firewall rules and optimistic version under Forced RLS.
    pub async fn get_instance_firewall(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<InstanceFirewallRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rec = fetch_instance_firewall_in_tx(&mut tx, instance_id).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_instance_firewall", e))?;
        Ok(rec)
    }

    /// Atomically persist verified instance firewall rules, increment `instances.version`
    /// with optimistic concurrency check, and append an `audit_logs` history record.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_instance_firewall_rules(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        expected_version: i64,
        rules: &[FirewallRuleSpec],
        sync_state: &str,
        rule_source: &str,
        verified_at: DateTime<Utc>,
        request_id: Option<&str>,
        aws_request_id: Option<&str>,
        job_id: Option<JobId>,
    ) -> CoreResult<InstanceFirewallRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot modify instance firewall rules",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let inst_row = sqlx::query(
            "SELECT id, cloud_account_id, tenant_user_id, aws_account_id, region, cloud_name,
                    resource_generation, version, ip_address_type, lifecycle_state
             FROM instances
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lock instance for firewall update", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

        let current_version: i64 = inst_row
            .try_get("version")
            .map_err(|e| map_db_err("instance version", e))?;
        if current_version != expected_version {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "Firewall optimistic version conflict: expected {expected_version}, current {current_version}"
                ),
            ));
        }

        let lifecycle_raw: String = inst_row
            .try_get("lifecycle_state")
            .map_err(|e| map_db_err("lifecycle_state", e))?;
        if lifecycle_raw == "transferring"
            || lifecycle_raw == "deleting"
            || lifecycle_raw == "deleted"
        {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("Cannot modify firewall while instance is in state '{lifecycle_raw}'"),
            ));
        }

        let tenant_user_id: Uuid = inst_row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(|e| map_db_err("tenant_user_id", e))?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Cannot apply firewall rules to an unassigned instance",
                )
            })?;
        let cloud_account_id = AccountId(
            inst_row
                .try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        );
        let region: String = inst_row
            .try_get("region")
            .map_err(|e| map_db_err("region", e))?;
        let resource_generation: i64 = inst_row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?;

        let previous_rules = fetch_firewall_rules_in_tx(&mut tx, instance_id).await?;
        let before_state = json!({
            "version": current_version,
            "rules": previous_rules,
        });

        sqlx::query("DELETE FROM firewall_rules WHERE instance_id = $1")
            .bind(instance_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("clear previous firewall_rules", e))?;

        for rule in rules {
            let mut combined_cidrs = Vec::with_capacity(rule.cidrs.len() + rule.ipv6_cidrs.len());
            for c in &rule.cidrs {
                if !combined_cidrs.contains(c) {
                    combined_cidrs.push(c.clone());
                }
            }
            for c6 in &rule.ipv6_cidrs {
                if !combined_cidrs.contains(c6) {
                    combined_cidrs.push(c6.clone());
                }
            }

            sqlx::query(
                "INSERT INTO firewall_rules (
                    id, instance_id, tenant_user_id, cloud_account_id,
                    protocol, from_port, to_port, cidrs, cidr_list_aliases,
                    rule_source, sync_state, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(Uuid::new_v4())
            .bind(instance_id.0)
            .bind(tenant_user_id)
            .bind(cloud_account_id.0)
            .bind(&rule.protocol)
            .bind(rule.from_port)
            .bind(rule.to_port)
            .bind(&combined_cidrs)
            .bind(&rule.cidr_list_aliases)
            .bind(rule_source)
            .bind(sync_state)
            .bind(verified_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("insert firewall_rules", e))?;
        }

        let new_version = current_version + 1;
        sqlx::query(
            "UPDATE instances
             SET version = $2,
                 last_synced_at = $3
             WHERE id = $1",
        )
        .bind(instance_id.0)
        .bind(new_version)
        .bind(verified_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("bump instance firewall version", e))?;

        let new_rules = fetch_firewall_rules_in_tx(&mut tx, instance_id).await?;
        let after_state = json!({
            "version": new_version,
            "sync_state": sync_state,
            "rules": new_rules,
        });

        let entry_point = match principal.identity_type {
            AuthIdentityType::Session => "ui",
            AuthIdentityType::ApiToken => "api_token",
            AuthIdentityType::Cli => "cli",
            AuthIdentityType::Scheduler => "scheduler",
            AuthIdentityType::System => "worker",
        };
        let auth_id_type = match principal.identity_type {
            AuthIdentityType::Session => "session",
            AuthIdentityType::ApiToken => "api_token",
            AuthIdentityType::Cli => "cli",
            AuthIdentityType::Scheduler => "scheduler",
            AuthIdentityType::System => "system",
        };

        sqlx::query(
            "INSERT INTO audit_logs (
                external_id, occurred_at, actor_user_id, beneficiary_user_id,
                auth_identity_type, entry_point, cloud_account_id, region,
                instance_id, resource_generation, action,
                before_state, after_state, request_id, aws_request_id, job_id,
                attempt_count, outcome
            ) VALUES (
                $1, $2, $3, $4,
                $5, $6, $7, $8,
                $9, $10, 'firewall_update',
                $11, $12, $13, $14, $15,
                1, 'succeeded'
            )",
        )
        .bind(Uuid::new_v4())
        .bind(verified_at)
        .bind(principal.user_id.0)
        .bind(tenant_user_id)
        .bind(auth_id_type)
        .bind(entry_point)
        .bind(cloud_account_id.0)
        .bind(&region)
        .bind(instance_id.0)
        .bind(resource_generation)
        .bind(&before_state)
        .bind(&after_state)
        .bind(request_id)
        .bind(aws_request_id)
        .bind(job_id.map(|j| j.0))
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert firewall audit_logs", e))?;

        let updated = fetch_instance_firewall_in_tx(&mut tx, instance_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit apply_instance_firewall_rules", e))?;

        Ok(updated)
    }

    /// List firewall application audit history for `instance_id` under Forced RLS.
    pub async fn list_instance_firewall_history(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        limit: u32,
        offset: u64,
    ) -> CoreResult<(Vec<FirewallHistoryRecord>, PaginationMeta)> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let inst_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM instances WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("check instance existence for firewall history", e))?;
        if !inst_exists {
            return Err(CoreError::new(ErrorCode::NotFound, "Instance not found"));
        }

        let lim = limit.clamp(1, 200) as i64;
        let off = offset as i64;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM audit_logs
             WHERE instance_id = $1
               AND action IN ('firewall_update', 'compute.firewall', 'firewall_apply')",
        )
        .bind(instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("count firewall history", e))?;

        let rows = sqlx::query(
            "SELECT id, external_id, instance_id, resource_generation, actor_user_id,
                    action, outcome, before_state, after_state, request_id,
                    aws_request_id, job_id, occurred_at
             FROM audit_logs
             WHERE instance_id = $1
               AND action IN ('firewall_update', 'compute.firewall', 'firewall_apply')
             ORDER BY occurred_at DESC, id DESC
             LIMIT $2 OFFSET $3",
        )
        .bind(instance_id.0)
        .bind(lim)
        .bind(off)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list firewall history", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(FirewallHistoryRecord {
                id: r.try_get("id").map_err(|e| map_db_err("hist id", e))?,
                external_id: r
                    .try_get("external_id")
                    .map_err(|e| map_db_err("hist external_id", e))?,
                instance_id: InstanceId(
                    r.try_get("instance_id")
                        .map_err(|e| map_db_err("hist instance_id", e))?,
                ),
                resource_generation: r.try_get("resource_generation").unwrap_or(None),
                actor_user_id: r
                    .try_get::<Option<Uuid>, _>("actor_user_id")
                    .unwrap_or(None)
                    .map(UserId),
                action: r
                    .try_get("action")
                    .map_err(|e| map_db_err("hist action", e))?,
                outcome: r
                    .try_get("outcome")
                    .map_err(|e| map_db_err("hist outcome", e))?,
                before_state: r.try_get("before_state").unwrap_or(None),
                after_state: r.try_get("after_state").unwrap_or(None),
                request_id: r.try_get("request_id").unwrap_or(None),
                aws_request_id: r.try_get("aws_request_id").unwrap_or(None),
                job_id: r
                    .try_get::<Option<Uuid>, _>("job_id")
                    .unwrap_or(None)
                    .map(JobId),
                occurred_at: r
                    .try_get("occurred_at")
                    .map_err(|e| map_db_err("hist occurred_at", e))?,
            });
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_instance_firewall_history", e))?;

        let next_off = off + (items.len() as i64);
        let has_more = next_off < total;
        Ok((
            items,
            PaginationMeta {
                limit: lim as u32,
                has_more,
                next_cursor: if has_more {
                    Some(format!("offset:{next_off}"))
                } else {
                    None
                },
                total_count: Some(total),
                sort_by: "occurred_at".to_string(),
                sort_dir: SortDir::Desc,
            },
        ))
    }

    /// Fetch instance access metadata (`instances` + `windows_rdp_credentials`) under Forced RLS.
    /// Rejects `readonly` principals (`403 Forbidden`) per `ui-matrix.md` and `openapi.yaml`.
    pub async fn get_instance_access(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<InstanceAccessRecord>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot access host SSH/RDP credentials",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let Some(instance) = fetch_instance_entity_in_tx(&mut tx, instance_id).await? else {
            tx.commit().await.ok();
            return Ok(None);
        };

        let key_pair_name = instance
            .tags
            .get("key_pair_name")
            .or_else(|| instance.tags.get("KeyPairName"))
            .cloned();
        let ssh_key_id = instance
            .tags
            .get("ssh_key_id")
            .or_else(|| instance.tags.get("SshKeyId"))
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(SshKeyId);

        let rdp_row = sqlx::query(
            "SELECT instance_id, tenant_user_id, cloud_account_id, key_type,
                    encrypted_password_data, key_version, nonce,
                    is_plaintext_allowed, ready_at, revealed_once_at, updated_at
             FROM windows_rdp_credentials
             WHERE instance_id = $1",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("fetch windows_rdp_credentials", e))?;

        let rdp_cred = rdp_row.as_ref().map(row_to_windows_rdp_cred).transpose()?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_instance_access", e))?;

        Ok(Some(InstanceAccessRecord {
            instance,
            key_pair_name,
            ssh_key_id,
            rdp_cred,
        }))
    }

    /// Upsert Windows RDP credential metadata (stores encrypted AWS `passwordData` ciphertext for
    /// `user_custom_key`; never caches or persists plaintext passwords for `default_managed`).
    pub async fn upsert_windows_rdp_metadata(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        key_type: &str,
        encrypted_password_data: Option<&EncryptedPayload>,
        is_plaintext_allowed: bool,
        ready_at: Option<DateTime<Utc>>,
    ) -> CoreResult<WindowsRdpCredentialRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot update RDP credential metadata",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let instance = fetch_instance_entity_in_tx(&mut tx, instance_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;
        let owner_id = instance.tenant_user_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "Unassigned instance has no owner for RDP credential tracking",
            )
        })?;

        let (ct, kv, nonce) = match encrypted_password_data {
            Some(p) if key_type == "user_custom_key" => (
                Some(p.ciphertext.as_slice()),
                Some(p.key_version),
                Some(p.nonce.as_slice()),
            ),
            _ => (None, None, None),
        };

        let row = sqlx::query(
            "INSERT INTO windows_rdp_credentials (
                instance_id, tenant_user_id, cloud_account_id, key_type,
                encrypted_password_data, key_version, nonce,
                is_plaintext_allowed, ready_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
            ON CONFLICT (instance_id) DO UPDATE SET
                key_type = EXCLUDED.key_type,
                encrypted_password_data = EXCLUDED.encrypted_password_data,
                key_version = EXCLUDED.key_version,
                nonce = EXCLUDED.nonce,
                is_plaintext_allowed = EXCLUDED.is_plaintext_allowed,
                ready_at = COALESCE(windows_rdp_credentials.ready_at, EXCLUDED.ready_at),
                updated_at = now()
            RETURNING instance_id, tenant_user_id, cloud_account_id, key_type,
                      encrypted_password_data, key_version, nonce,
                      is_plaintext_allowed, ready_at, revealed_once_at, updated_at",
        )
        .bind(instance_id.0)
        .bind(owner_id.0)
        .bind(instance.cloud_account_id.0)
        .bind(key_type)
        .bind(ct)
        .bind(kv)
        .bind(nonce)
        .bind(is_plaintext_allowed)
        .bind(ready_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("upsert windows_rdp_credentials", e))?;

        let rec = row_to_windows_rdp_cred(&row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit upsert_windows_rdp_metadata", e))?;
        Ok(rec)
    }

    /// Verify and atomically consume a single-use `reauth_confirmations` token and record
    /// `revealed_once_at` on `windows_rdp_credentials` inside a single Forced-RLS transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_and_consume_rdp_reveal(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        token_sha256: &[u8],
        expected_action_type: &str,
        expected_target_scope_digest: &[u8],
        expected_params_digest: &[u8],
        expected_generation: Option<i64>,
        now: DateTime<Utc>,
    ) -> CoreResult<InstanceAccessRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot reveal Windows RDP passwords",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let instance = fetch_instance_entity_in_tx(&mut tx, instance_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

        if instance.platform != InstancePlatform::Windows {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "RDP password reveal is only applicable to Windows instances",
            ));
        }

        if instance.tenant_user_id != Some(principal.user_id) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Cannot reveal Windows RDP credentials owned by another user",
            ));
        }

        if let Some(exp_gen) = expected_generation {
            if instance.resource_generation != exp_gen {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "Instance generation mismatch: expected {exp_gen}, current {}",
                        instance.resource_generation
                    ),
                ));
            }
        }

        // Verify and consume single-use confirmation token
        let conf_row = sqlx::query(
            "SELECT id, user_id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
             FROM reauth_confirmations
             WHERE token_hash = $1
             FOR UPDATE",
        )
        .bind(token_sha256)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("select reauth_confirmations", e))?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "Confirmation token is invalid or not found",
            )
        })?;

        let conf_owner: Uuid = conf_row
            .try_get("user_id")
            .map_err(|e| map_db_err("conf user_id", e))?;
        if conf_owner != principal.user_id.0 {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "Confirmation token does not belong to current user",
            ));
        }
        let consumed_at: Option<DateTime<Utc>> = conf_row
            .try_get("consumed_at")
            .map_err(|e| map_db_err("conf consumed_at", e))?;
        if consumed_at.is_some() {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "Confirmation token has already been consumed",
            ));
        }
        let expires_at: DateTime<Utc> = conf_row
            .try_get("expires_at")
            .map_err(|e| map_db_err("conf expires_at", e))?;
        if expires_at <= now {
            return Err(CoreError::new(
                ErrorCode::ConfirmationExpired,
                "Confirmation token has expired",
            ));
        }
        let action_type: String = conf_row
            .try_get("action_type")
            .map_err(|e| map_db_err("conf action_type", e))?;
        let scope_digest: Vec<u8> = conf_row
            .try_get("target_scope_digest")
            .map_err(|e| map_db_err("conf scope_digest", e))?;
        let params_digest: Vec<u8> = conf_row
            .try_get("params_digest")
            .map_err(|e| map_db_err("conf params_digest", e))?;

        if action_type != expected_action_type
            || scope_digest.as_slice() != expected_target_scope_digest
            || params_digest.as_slice() != expected_params_digest
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "Confirmation token does not match action, target instance, or parameters",
            ));
        }

        let conf_id: Uuid = conf_row
            .try_get("id")
            .map_err(|e| map_db_err("conf id", e))?;
        let conf_upd = sqlx::query(
            "UPDATE reauth_confirmations
             SET consumed_at = $2
             WHERE id = $1 AND user_id = $3 AND consumed_at IS NULL",
        )
        .bind(conf_id)
        .bind(now)
        .bind(principal.user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("consume reauth_confirmations", e))?;
        if conf_upd.rows_affected() != 1 {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "Confirmation token was concurrently consumed",
            ));
        }

        let rdp_row = sqlx::query(
            "SELECT instance_id, tenant_user_id, cloud_account_id, key_type,
                    encrypted_password_data, key_version, nonce,
                    is_plaintext_allowed, ready_at, revealed_once_at, updated_at
             FROM windows_rdp_credentials
             WHERE instance_id = $1
             FOR UPDATE",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lock windows_rdp_credentials", e))?;

        let rdp_cred = if let Some(row) = rdp_row {
            let rec = row_to_windows_rdp_cred(&row)?;
            if rec.key_type == "user_custom_key" {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Instance uses a user custom SSH key; decrypt passwordData locally with your private key",
                ));
            }
            if !rec.is_plaintext_allowed {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Plaintext RDP reveal is disabled for this instance",
                ));
            }
            if rec.revealed_once_at.is_some() {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Windows RDP plaintext password has already been revealed once",
                ));
            }
            let upd = sqlx::query(
                "UPDATE windows_rdp_credentials
                 SET revealed_once_at = $2, updated_at = $2
                 WHERE instance_id = $1 AND revealed_once_at IS NULL
                 RETURNING instance_id, tenant_user_id, cloud_account_id, key_type,
                           encrypted_password_data, key_version, nonce,
                           is_plaintext_allowed, ready_at, revealed_once_at, updated_at",
            )
            .bind(instance_id.0)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("mark revealed_once_at", e))?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Windows RDP plaintext password was concurrently revealed",
                )
            })?;
            Some(row_to_windows_rdp_cred(&upd)?)
        } else {
            let row = sqlx::query(
                "INSERT INTO windows_rdp_credentials (
                    instance_id, tenant_user_id, cloud_account_id, key_type,
                    is_plaintext_allowed, ready_at, revealed_once_at, updated_at
                ) VALUES ($1, $2, $3, 'default_managed', true, $4, $4, $4)
                RETURNING instance_id, tenant_user_id, cloud_account_id, key_type,
                          encrypted_password_data, key_version, nonce,
                          is_plaintext_allowed, ready_at, revealed_once_at, updated_at",
            )
            .bind(instance_id.0)
            .bind(principal.user_id.0)
            .bind(instance.cloud_account_id.0)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("insert revealed windows_rdp_credentials", e))?;
            Some(row_to_windows_rdp_cred(&row)?)
        };

        let key_pair_name = instance
            .tags
            .get("key_pair_name")
            .or_else(|| instance.tags.get("KeyPairName"))
            .cloned();
        let ssh_key_id = instance
            .tags
            .get("ssh_key_id")
            .or_else(|| instance.tags.get("SshKeyId"))
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(SshKeyId);

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit authorize_and_consume_rdp_reveal", e))?;

        Ok(InstanceAccessRecord {
            instance,
            key_pair_name,
            ssh_key_id,
            rdp_cred,
        })
    }

    /// Update an existing `jobs` row status & result (e.g. after inline verified firewall apply).
    #[allow(clippy::too_many_arguments)]
    pub async fn mark_firewall_job_result(
        &self,
        job_id: JobId,
        status: &str,
        cloud_operation_id: Option<&str>,
        cloud_result: Option<&Value>,
        error_code: Option<&str>,
        error_message: Option<&str>,
        finished_at: DateTime<Utc>,
    ) -> CoreResult<()> {
        let Some(sys_pool) = &self.system_pool else {
            return Ok(());
        };
        let mut tx = begin_worker_tx(sys_pool).await?;
        sqlx::query(
            "UPDATE jobs
             SET status = $2,
                 cloud_operation_id = COALESCE($3, cloud_operation_id),
                 cloud_result = COALESCE($4, cloud_result),
                 error_code = $5,
                 error_message = $6,
                 finished_at = CASE WHEN $2 IN ('succeeded', 'failed', 'cancelled') THEN $7 ELSE finished_at END,
                 updated_at = $7
             WHERE id = $1",
        )
        .bind(job_id.0)
        .bind(status)
        .bind(cloud_operation_id)
        .bind(cloud_result)
        .bind(error_code)
        .bind(error_message)
        .bind(finished_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("update firewall job result", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit mark_firewall_job_result", e))?;
        Ok(())
    }

    /// Check whether a terminal idempotency record already exists for `(principal, action_type, key)`.
    pub async fn has_terminal_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM idempotency_keys
                WHERE actor_user_id = $1
                  AND action_type = $2
                  AND idempotency_key = $3
                  AND status = 'terminal'
            )",
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key.trim())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("check terminal idempotency_keys", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit has_terminal_idempotency", e))?;
        Ok(exists)
    }
}

async fn ensure_super_admin_self_grant_tx(
    tx: &mut Transaction<'_, Postgres>,
    admin_user_id: UserId,
    account_id: AccountId,
) -> CoreResult<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM user_account_grants
            WHERE tenant_user_id = $1 AND cloud_account_id = $2
        )",
    )
    .bind(admin_user_id.0)
    .bind(account_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_db_err("check admin self grant", e))?;

    if !exists {
        sqlx::query(
            "INSERT INTO user_account_grants (
                id, tenant_user_id, cloud_account_id, allowed_actions,
                status, granted_by_user_id
            ) VALUES (
                $1, $2, $3,
                ARRAY['create','start','stop','reboot','rotate_ip','snapshot','firewall','static_ip','dns','destroy'],
                'active', $2
            )
            ON CONFLICT (tenant_user_id, cloud_account_id) DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(admin_user_id.0)
        .bind(account_id.0)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err("insert admin self grant", e))?;
    }
    Ok(())
}

async fn fetch_ssh_key_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: SshKeyId,
) -> CoreResult<Option<SshKeyRecord>> {
    let row = sqlx::query(
        "SELECT k.id, k.external_id, k.tenant_user_id, k.cloud_account_id, k.region,
                k.key_name, k.cloud_key_name, k.fingerprint, k.public_key,
                (k.encrypted_one_time_privkey IS NOT NULL AND k.privkey_downloaded_at IS NULL) AS private_download_available,
                k.privkey_downloaded_at, k.is_default, k.created_at, k.deleted_at,
                (
                    SELECT COUNT(*)
                    FROM instances i
                    WHERE i.deleted_at IS NULL
                      AND i.cloud_account_id = k.cloud_account_id
                      AND i.region = k.region
                      AND (
                          i.tags->>'ssh_key_id' = k.id::text
                          OR i.tags->>'SshKeyId' = k.id::text
                          OR i.tags->>'key_pair_name' = k.cloud_key_name
                          OR i.tags->>'KeyPairName' = k.cloud_key_name
                      )
                ) AS referenced_instance_count
         FROM ssh_keys k
         WHERE k.id = $1 AND k.deleted_at IS NULL",
    )
    .bind(id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("fetch ssh_key", e))?;

    row.as_ref()
        .map(|r| {
            let refs: i64 = r.try_get("referenced_instance_count").unwrap_or(0);
            row_to_ssh_key_record(r, refs)
        })
        .transpose()
}

async fn fetch_firewall_rules_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
) -> CoreResult<Vec<FirewallRuleEntity>> {
    let rows = sqlx::query(
        "SELECT id, instance_id, protocol, from_port, to_port, cidrs, cidr_list_aliases,
                rule_source, sync_state
         FROM firewall_rules
         WHERE instance_id = $1
         ORDER BY protocol ASC, from_port ASC, to_port ASC, id ASC",
    )
    .bind(instance_id.0)
    .fetch_all(&mut **tx)
    .await
    .map_err(|e| map_db_err("fetch firewall_rules", e))?;

    let mut rules = Vec::with_capacity(rows.len());
    for r in &rows {
        rules.push(FirewallRuleEntity {
            id: FirewallRuleId(r.try_get("id").map_err(|e| map_db_err("fw id", e))?),
            instance_id: InstanceId(
                r.try_get("instance_id")
                    .map_err(|e| map_db_err("fw instance_id", e))?,
            ),
            protocol: r
                .try_get("protocol")
                .map_err(|e| map_db_err("fw protocol", e))?,
            from_port: r
                .try_get("from_port")
                .map_err(|e| map_db_err("fw from_port", e))?,
            to_port: r
                .try_get("to_port")
                .map_err(|e| map_db_err("fw to_port", e))?,
            cidrs: r.try_get("cidrs").unwrap_or_default(),
            cidr_list_aliases: r.try_get("cidr_list_aliases").unwrap_or_default(),
            rule_source: r
                .try_get("rule_source")
                .map_err(|e| map_db_err("fw rule_source", e))?,
            sync_state: r
                .try_get("sync_state")
                .map_err(|e| map_db_err("fw sync_state", e))?,
        });
    }
    Ok(rules)
}

async fn fetch_instance_firewall_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
) -> CoreResult<Option<InstanceFirewallRecord>> {
    let row = sqlx::query(
        "SELECT id, cloud_account_id, tenant_user_id, aws_account_id, region, cloud_name,
                resource_generation, version, ip_address_type, last_synced_at, updated_at
         FROM instances
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(instance_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("fetch instance for firewall", e))?;

    let Some(r) = row else {
        return Ok(None);
    };

    let rules = fetch_firewall_rules_in_tx(tx, instance_id).await?;
    let aws_raw: String = r
        .try_get("aws_account_id")
        .map_err(|e| map_db_err("aws_account_id", e))?;
    let aws_account_id =
        AwsAccountId::parse(&aws_raw).map_err(|e| CoreError::new(ErrorCode::InternalError, e))?;
    let ip_type_raw: String = r
        .try_get("ip_address_type")
        .map_err(|e| map_db_err("ip_address_type", e))?;
    let ip_address_type = match ip_type_raw.as_str() {
        "ipv4" => IpAddressType::Ipv4,
        "ipv6" => IpAddressType::Ipv6,
        _ => IpAddressType::Dualstack,
    };
    let last_synced_at: Option<DateTime<Utc>> = r.try_get("last_synced_at").unwrap_or(None);
    let updated_at: DateTime<Utc> = r
        .try_get("updated_at")
        .map_err(|e| map_db_err("updated_at", e))?;

    Ok(Some(InstanceFirewallRecord {
        instance_id,
        cloud_account_id: AccountId(
            r.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        aws_account_id,
        region: r.try_get("region").map_err(|e| map_db_err("region", e))?,
        cloud_name: r
            .try_get("cloud_name")
            .map_err(|e| map_db_err("cloud_name", e))?,
        tenant_user_id: r
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .unwrap_or(None)
            .map(UserId),
        resource_generation: r
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?,
        version: r.try_get("version").map_err(|e| map_db_err("version", e))?,
        ip_address_type,
        rules,
        verified_at: last_synced_at.unwrap_or(updated_at),
    }))
}

async fn fetch_instance_entity_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
) -> CoreResult<Option<InstanceEntity>> {
    let row = sqlx::query(
        "SELECT id, external_id, cloud_account_id, tenant_user_id, aws_account_id,
                region, availability_zone, cloud_name, display_alias, arn,
                resource_generation, cloud_created_at, platform, blueprint_id, bundle_id,
                equivalence_group_key, power_state, lifecycle_state, ownership_status,
                ip_address_type, public_ipv4, private_ipv4, ipv6_addresses,
                is_static_ip, static_ip_name, destroy_protected, monitoring_excluded,
                auto_destroy_authorized, manual_lock, manual_lock_reason, manual_lock_expires_at,
                circuit_breaker_locked, tags, version, last_synced_at, deleted_at
         FROM instances
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(instance_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("fetch instance entity", e))?;

    let Some(r) = row else {
        return Ok(None);
    };

    let aws_raw: String = r
        .try_get("aws_account_id")
        .map_err(|e| map_db_err("aws_account_id", e))?;
    let aws_account_id =
        AwsAccountId::parse(&aws_raw).map_err(|e| CoreError::new(ErrorCode::InternalError, e))?;
    let platform = match r
        .try_get::<String, _>("platform")
        .map_err(|e| map_db_err("platform", e))?
        .as_str()
    {
        "windows" => InstancePlatform::Windows,
        _ => InstancePlatform::Linux,
    };
    let power_state = match r
        .try_get::<String, _>("power_state")
        .map_err(|e| map_db_err("power_state", e))?
        .as_str()
    {
        "pending" => InstancePowerState::Pending,
        "running" => InstancePowerState::Running,
        "stopping" => InstancePowerState::Stopping,
        "stopped" => InstancePowerState::Stopped,
        "rebooting" => InstancePowerState::Rebooting,
        "deleting" => InstancePowerState::Deleting,
        "deleted" => InstancePowerState::Deleted,
        "unmonitored" => InstancePowerState::Unmonitored,
        _ => InstancePowerState::Unknown,
    };
    let lifecycle_state = match r
        .try_get::<String, _>("lifecycle_state")
        .map_err(|e| map_db_err("lifecycle_state", e))?
        .as_str()
    {
        "creating" => InstanceLifecycleState::Creating,
        "active" => InstanceLifecycleState::Active,
        "unmonitored" => InstanceLifecycleState::Unmonitored,
        "suspected_missing" => InstanceLifecycleState::SuspectedMissing,
        "deleting" => InstanceLifecycleState::Deleting,
        "deleted" => InstanceLifecycleState::Deleted,
        "transferring" => InstanceLifecycleState::Transferring,
        _ => InstanceLifecycleState::Active,
    };
    let ownership_status = match r
        .try_get::<String, _>("ownership_status")
        .map_err(|e| map_db_err("ownership_status", e))?
        .as_str()
    {
        "unassigned" => OwnershipStatus::Unassigned,
        "transferred_out" => OwnershipStatus::TransferredOut,
        _ => OwnershipStatus::Assigned,
    };
    let ip_address_type = match r
        .try_get::<String, _>("ip_address_type")
        .map_err(|e| map_db_err("ip_address_type", e))?
        .as_str()
    {
        "ipv4" => IpAddressType::Ipv4,
        "ipv6" => IpAddressType::Ipv6,
        _ => IpAddressType::Dualstack,
    };

    let public_ipv4 = r
        .try_get::<Option<ipnet::IpNet>, _>("public_ipv4")
        .unwrap_or(None)
        .map(|n| n.addr());
    let private_ipv4 = r
        .try_get::<Option<ipnet::IpNet>, _>("private_ipv4")
        .unwrap_or(None)
        .map(|n| n.addr());
    let ipv6_addresses: Vec<IpAddr> = r
        .try_get::<Vec<ipnet::IpNet>, _>("ipv6_addresses")
        .unwrap_or_default()
        .into_iter()
        .map(|n| n.addr())
        .collect();
    let tags_val: Value = r.try_get("tags").unwrap_or_else(|_| json!({}));
    let tags: BTreeMap<String, String> = serde_json::from_value(tags_val).unwrap_or_default();

    Ok(Some(InstanceEntity {
        id: InstanceId(r.try_get("id").map_err(|e| map_db_err("id", e))?),
        external_id: r
            .try_get("external_id")
            .map_err(|e| map_db_err("external_id", e))?,
        cloud_account_id: AccountId(
            r.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        tenant_user_id: r
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .unwrap_or(None)
            .map(UserId),
        aws_account_id,
        region: r.try_get("region").map_err(|e| map_db_err("region", e))?,
        availability_zone: r.try_get("availability_zone").unwrap_or_default(),
        cloud_name: r
            .try_get("cloud_name")
            .map_err(|e| map_db_err("cloud_name", e))?,
        display_alias: r
            .try_get("display_alias")
            .map_err(|e| map_db_err("display_alias", e))?,
        arn: r.try_get("arn").unwrap_or(None),
        resource_generation: r
            .try_get("resource_generation")
            .map_err(|e| map_db_err("resource_generation", e))?,
        cloud_created_at: r.try_get("cloud_created_at").unwrap_or(None),
        platform,
        blueprint_id: r
            .try_get("blueprint_id")
            .map_err(|e| map_db_err("blueprint_id", e))?,
        bundle_id: r
            .try_get("bundle_id")
            .map_err(|e| map_db_err("bundle_id", e))?,
        equivalence_group_key: r.try_get("equivalence_group_key").unwrap_or(None),
        power_state,
        lifecycle_state,
        ownership_status,
        ip_address_type,
        public_ipv4,
        private_ipv4,
        ipv6_addresses,
        is_static_ip: r.try_get("is_static_ip").unwrap_or(false),
        static_ip_name: r.try_get("static_ip_name").unwrap_or(None),
        destroy_protected: r.try_get("destroy_protected").unwrap_or(true),
        monitoring_excluded: r.try_get("monitoring_excluded").unwrap_or(false),
        auto_destroy_authorized: r.try_get("auto_destroy_authorized").unwrap_or(false),
        manual_lock: r.try_get("manual_lock").unwrap_or(false),
        manual_lock_reason: r.try_get("manual_lock_reason").unwrap_or(None),
        manual_lock_expires_at: r.try_get("manual_lock_expires_at").unwrap_or(None),
        circuit_breaker_locked: r.try_get("circuit_breaker_locked").unwrap_or(false),
        tags,
        version: r.try_get("version").map_err(|e| map_db_err("version", e))?,
        last_synced_at: r.try_get("last_synced_at").unwrap_or(None),
        deleted_at: r.try_get("deleted_at").unwrap_or(None),
    }))
}

fn row_to_ssh_key_record(
    row: &sqlx::postgres::PgRow,
    referenced_instance_count: i64,
) -> CoreResult<SshKeyRecord> {
    Ok(SshKeyRecord {
        id: SshKeyId(row.try_get("id").map_err(|e| map_db_err("id", e))?),
        external_id: row
            .try_get("external_id")
            .map_err(|e| map_db_err("external_id", e))?,
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("cloud_account_id", e))?,
        ),
        region: row.try_get("region").map_err(|e| map_db_err("region", e))?,
        key_name: row
            .try_get("key_name")
            .map_err(|e| map_db_err("key_name", e))?,
        cloud_key_name: row
            .try_get("cloud_key_name")
            .map_err(|e| map_db_err("cloud_key_name", e))?,
        fingerprint: row
            .try_get("fingerprint")
            .map_err(|e| map_db_err("fingerprint", e))?,
        public_key: row
            .try_get("public_key")
            .map_err(|e| map_db_err("public_key", e))?,
        private_download_available: row.try_get("private_download_available").unwrap_or(false),
        privkey_downloaded_at: row.try_get("privkey_downloaded_at").unwrap_or(None),
        is_default: row.try_get("is_default").unwrap_or(false),
        referenced_instance_count,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("created_at", e))?,
        deleted_at: row.try_get("deleted_at").unwrap_or(None),
    })
}

fn row_to_firewall_template(row: &sqlx::postgres::PgRow) -> CoreResult<FirewallTemplateRecord> {
    let rules_val: Value = row
        .try_get("rules_json")
        .map_err(|e| map_db_err("rules_json", e))?;
    let rules: Vec<FirewallRuleSpec> = serde_json::from_value(rules_val).map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("decode firewall template rules_json: {e}"),
        )
    })?;
    Ok(FirewallTemplateRecord {
        id: FirewallTemplateId(row.try_get("id").map_err(|e| map_db_err("tpl id", e))?),
        tenant_user_id: row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .unwrap_or(None)
            .map(UserId),
        name: row.try_get("name").map_err(|e| map_db_err("tpl name", e))?,
        description: row.try_get("description").unwrap_or_default(),
        is_system_preset: row.try_get("is_system_preset").unwrap_or(false),
        is_host_firewall_template: row.try_get("is_host_firewall_template").unwrap_or(false),
        rules,
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("tpl created_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("tpl updated_at", e))?,
    })
}

fn row_to_windows_rdp_cred(row: &sqlx::postgres::PgRow) -> CoreResult<WindowsRdpCredentialRecord> {
    let ct: Option<Vec<u8>> = row.try_get("encrypted_password_data").unwrap_or(None);
    let kv: Option<i32> = row.try_get("key_version").unwrap_or(None);
    let nonce: Option<Vec<u8>> = row.try_get("nonce").unwrap_or(None);
    let encrypted_password_data = match (ct, kv, nonce) {
        (Some(ciphertext), Some(key_version), Some(nonce)) => Some(EncryptedPayload {
            key_version,
            nonce,
            ciphertext,
        }),
        _ => None,
    };

    Ok(WindowsRdpCredentialRecord {
        instance_id: InstanceId(
            row.try_get("instance_id")
                .map_err(|e| map_db_err("rdp instance_id", e))?,
        ),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("rdp tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("rdp cloud_account_id", e))?,
        ),
        key_type: row
            .try_get("key_type")
            .map_err(|e| map_db_err("rdp key_type", e))?,
        encrypted_password_data,
        is_plaintext_allowed: row.try_get("is_plaintext_allowed").unwrap_or(false),
        ready_at: row.try_get("ready_at").unwrap_or(None),
        revealed_once_at: row.try_get("revealed_once_at").unwrap_or(None),
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("rdp updated_at", e))?,
    })
}

fn map_db_err(context: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        match db_err.code().as_deref() {
            Some("23505") => {
                return CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!("{context}: resource already exists"),
                );
            }
            Some("42501") => {
                return CoreError::new(
                    ErrorCode::Forbidden,
                    format!("{context}: permission denied by database policy"),
                );
            }
            Some("23503") => {
                return CoreError::new(
                    ErrorCode::ValidationError,
                    format!("{context}: invalid foreign key reference"),
                );
            }
            Some("23514") => {
                return CoreError::new(
                    ErrorCode::ValidationError,
                    format!("{context}: constraint validation failed"),
                );
            }
            _ => {}
        }
    }
    CoreError::new(
        ErrorCode::DatabaseError,
        format!("{context}: database operation failed: {err}"),
    )
}
