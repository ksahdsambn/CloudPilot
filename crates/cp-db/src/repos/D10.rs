//! Task D10: DNS providers, authorized zones, zone grants, bindings, and managed records repository (`DNS-01`, `DNS-02`).

use crate::db::{begin_rls_tx, begin_worker_tx, DbContext};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuthIdentityType, AuthPrincipal, CoreError,
    CoreResult, DnsBindingEntity, DnsBindingId, DnsBindingStatus, DnsPropagationStatus,
    DnsProviderEntity, DnsProviderId, DnsProviderKind, DnsRecordMode, DnsRecordType, DnsRepo,
    DnsSyncState, DnsZoneGrantId, EncryptedPayload, ErrorCode, GrantStatus, InstanceId,
    InstanceLifecycleState, InstancePowerState, IpAddressType, PageRequest, PaginationMeta,
    SortDir, UserId,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct D10Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D10Repo {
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DnsProviderSortField {
    Name,
    Kind,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DnsZoneSortField {
    ZoneName,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DnsBindingSortField {
    Fqdn,
    LastSyncedAt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsZoneConfigEntry {
    pub id: Uuid,
    pub zone_name: String,
    #[serde(default)]
    pub allowed_suffixes: Vec<String>,
    pub max_records: Option<i32>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsProviderRecord {
    pub id: DnsProviderId,
    pub external_id: Uuid,
    pub owner_user_id: Option<UserId>,
    pub is_admin_managed: bool,
    pub provider_type: DnsProviderKind,
    pub name: String,
    pub status: String,
    pub endpoint_url: Option<String>,
    pub masked_config: BTreeMap<String, String>,
    pub config_json: Value,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub last_test_ok: Option<bool>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl DnsProviderRecord {
    #[must_use]
    pub fn to_entity(&self) -> DnsProviderEntity {
        DnsProviderEntity {
            id: self.id,
            external_id: self.external_id,
            owner_user_id: self.owner_user_id,
            is_admin_managed: self.is_admin_managed,
            provider_type: self.provider_type,
            name: self.name.clone(),
            status: self.status.clone(),
        }
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.status == "active"
    }
}

#[derive(Clone, Debug)]
pub struct DnsProviderSecretRecord {
    pub provider: DnsProviderRecord,
    pub encrypted_secrets: EncryptedPayload,
}

#[derive(Clone, Debug)]
pub struct CreateDnsProviderDbInput {
    pub owner_user_id: Option<UserId>,
    pub is_admin_managed: bool,
    pub provider_type: DnsProviderKind,
    pub name: String,
    pub endpoint_url: Option<String>,
    pub masked_config: BTreeMap<String, String>,
    pub extra_config: Value,
    pub encrypted_secrets: EncryptedPayload,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub struct UpdateDnsProviderDbInput {
    pub name: Option<String>,
    pub provider_type: Option<DnsProviderKind>,
    pub endpoint_url: Option<Option<String>>,
    pub masked_config: Option<BTreeMap<String, String>>,
    pub extra_config: Option<Value>,
    pub encrypted_secrets: Option<EncryptedPayload>,
    pub enabled: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsZoneRecord {
    pub id: Uuid,
    pub provider_id: DnsProviderId,
    pub zone_name: String,
    pub allowed_suffixes: Vec<String>,
    pub max_records: Option<i32>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct CreateDnsZoneDbInput {
    pub provider_id: DnsProviderId,
    pub zone_name: String,
    pub allowed_suffixes: Vec<String>,
    pub max_records: Option<i32>,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub struct UpdateDnsZoneDbInput {
    pub zone_name: Option<String>,
    pub allowed_suffixes: Option<Vec<String>>,
    pub max_records: Option<Option<i32>>,
    pub enabled: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsZoneGrantRecord {
    pub id: DnsZoneGrantId,
    pub zone_id: Uuid,
    pub dns_provider_id: DnsProviderId,
    pub tenant_user_id: UserId,
    pub zone_name: String,
    pub allowed_subdomain_suffixes: Vec<String>,
    pub max_records: i32,
    pub allowed_operations: Vec<String>,
    pub status: GrantStatus,
    pub grant_version: i64,
    pub granted_by_user_id: UserId,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct PutDnsZoneGrantDbInput {
    pub allowed_subdomain_suffixes: Vec<String>,
    pub max_records: i32,
    pub allowed_operations: Vec<String>,
    pub status: GrantStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsBindingRecord {
    pub id: DnsBindingId,
    pub external_id: Uuid,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub instance_id: InstanceId,
    pub resource_generation: i64,
    pub dns_provider_id: DnsProviderId,
    pub dns_zone_grant_id: DnsZoneGrantId,
    pub zone_id: Uuid,
    pub zone_name: String,
    pub fqdn: String,
    pub record_mode: DnsRecordMode,
    pub ttl: i32,
    pub dns_group: String,
    pub proxied: bool,
    pub naming_template: Option<String>,
    pub sync_on_events: bool,
    pub withdraw_on_stop_or_delete: bool,
    pub binding_version: i64,
    pub status: DnsBindingStatus,
    pub last_a_status: Option<String>,
    pub last_aaaa_status: Option<String>,
    pub last_api_readback_at: Option<DateTime<Utc>>,
    pub last_dns_propagated_at: Option<DateTime<Utc>>,
    pub propagation_status: DnsPropagationStatus,
    pub conflict_diff: Option<Value>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl DnsBindingRecord {
    #[must_use]
    pub fn to_entity(&self) -> DnsBindingEntity {
        DnsBindingEntity {
            id: self.id,
            external_id: self.external_id,
            tenant_user_id: self.tenant_user_id,
            cloud_account_id: self.cloud_account_id,
            instance_id: self.instance_id,
            resource_generation: self.resource_generation,
            dns_provider_id: self.dns_provider_id,
            dns_zone_grant_id: self.dns_zone_grant_id,
            fqdn: self.fqdn.clone(),
            record_mode: self.record_mode,
            ttl: self.ttl,
            dns_group: self.dns_group.clone(),
            proxied: self.proxied,
            binding_version: self.binding_version,
            status: self.status,
            propagation_status: self.propagation_status,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CreateDnsBindingDbInput {
    pub zone_id: Uuid,
    pub instance_id: InstanceId,
    pub fqdn: String,
    pub record_mode: DnsRecordMode,
    pub ttl: i32,
    pub dns_group: String,
    pub proxied: bool,
    pub naming_template: Option<String>,
    pub sync_on_events: bool,
    pub withdraw_on_stop_or_delete: bool,
}

#[derive(Clone, Debug)]
pub struct UpdateDnsBindingDbInput {
    pub fqdn: Option<String>,
    pub record_mode: Option<DnsRecordMode>,
    pub ttl: Option<i32>,
    pub dns_group: Option<String>,
    pub proxied: Option<bool>,
    pub withdraw_on_stop_or_delete: Option<bool>,
    pub expected_version: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct DnsBindingSyncStateUpdate {
    pub status: DnsBindingStatus,
    pub last_a_status: Option<String>,
    pub last_aaaa_status: Option<String>,
    pub last_api_readback_at: Option<DateTime<Utc>>,
    pub last_dns_propagated_at: Option<DateTime<Utc>>,
    pub conflict_diff: Option<Value>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsManagedRecordRow {
    pub id: Uuid,
    pub dns_binding_id: DnsBindingId,
    pub tenant_user_id: UserId,
    pub record_type: DnsRecordType,
    pub fqdn: String,
    pub provider_record_id: Option<String>,
    pub member_key: String,
    pub expected_value: Option<IpAddr>,
    pub last_known_value: Option<IpAddr>,
    pub is_managed: bool,
    pub sync_state: DnsSyncState,
    pub last_readback_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct UpsertManagedRecordInput {
    pub dns_binding_id: DnsBindingId,
    pub tenant_user_id: UserId,
    pub record_type: DnsRecordType,
    pub fqdn: String,
    pub provider_record_id: Option<String>,
    pub member_key: String,
    pub expected_value: Option<IpAddr>,
    pub last_known_value: Option<IpAddr>,
    pub is_managed: bool,
    pub sync_state: DnsSyncState,
    pub last_readback_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
pub struct DnsInstanceIpSnapshot {
    pub instance_id: InstanceId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub power_state: InstancePowerState,
    pub lifecycle_state: InstanceLifecycleState,
    pub ip_address_type: IpAddressType,
    pub public_ipv4: Option<IpAddr>,
    pub ipv6_addresses: Vec<IpAddr>,
    pub is_static_ip: bool,
}

#[derive(Clone, Debug)]
pub struct DnsBindingContextSnapshot {
    pub binding: DnsBindingRecord,
    pub zone: DnsZoneRecord,
    pub grant: DnsZoneGrantRecord,
    pub instance: DnsInstanceIpSnapshot,
    pub managed_records: Vec<DnsManagedRecordRow>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum DnsIdempotencyOutcome {
    ProceedNew,
    Replay {
        http_status: i32,
        response_body: Value,
    },
    InProgress,
}

#[async_trait]
impl DnsRepo for D10Repo {
    async fn find_binding_by_id(
        &self,
        principal: &AuthPrincipal,
        id: DnsBindingId,
    ) -> CoreResult<Option<DnsBindingEntity>> {
        let rec = self.find_binding_detail_by_id(principal, id).await?;
        Ok(rec.map(|b| b.to_entity()))
    }
}

impl D10Repo {
    // -------------------------------------------------------------------------
    // DNS Providers CRUD
    // -------------------------------------------------------------------------

    pub async fn create_provider(
        &self,
        principal: &AuthPrincipal,
        input: CreateDnsProviderDbInput,
    ) -> CoreResult<DnsProviderRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let name = input.name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "provider name must be between 1 and 128 characters",
            )
            .with_detail("name", "invalid length"));
        }

        let config_json = build_provider_config_json(
            input.endpoint_url.as_deref(),
            &input.masked_config,
            Some(&input.extra_config),
            &[],
            None,
        );
        let status = if input.enabled { "active" } else { "disabled" };

        let row = sqlx::query(
            r#"
            INSERT INTO dns_providers (
                owner_user_id, is_admin_managed, provider_type, name,
                config_json, encrypted_secrets, key_version, nonce, status
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            RETURNING id, external_id, owner_user_id, is_admin_managed, provider_type,
                      name, config_json, status, last_verified_at, last_error,
                      created_at, updated_at
            "#,
        )
        .bind(input.owner_user_id.map(|u| u.0))
        .bind(input.is_admin_managed)
        .bind(provider_kind_to_db(input.provider_type))
        .bind(name)
        .bind(config_json)
        .bind(&input.encrypted_secrets.ciphertext)
        .bind(input.encrypted_secrets.key_version)
        .bind(&input.encrypted_secrets.nonce)
        .bind(status)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = decode_provider_row(&row)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    pub async fn get_provider(
        &self,
        principal: &AuthPrincipal,
        id: DnsProviderId,
    ) -> CoreResult<Option<DnsProviderRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT id, external_id, owner_user_id, is_admin_managed, provider_type,
                   name, config_json, status, last_verified_at, last_error,
                   created_at, updated_at
            FROM dns_providers
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = row.as_ref().map(decode_provider_row).transpose()?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    pub async fn get_provider_with_secrets(
        &self,
        principal: &AuthPrincipal,
        id: DnsProviderId,
    ) -> CoreResult<Option<DnsProviderSecretRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT id, external_id, owner_user_id, is_admin_managed, provider_type,
                   name, config_json, status, last_verified_at, last_error,
                   created_at, updated_at, encrypted_secrets, key_version, nonce
            FROM dns_providers
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = row.as_ref().map(decode_provider_secret_row).transpose()?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    pub async fn get_provider_with_secrets_worker(
        &self,
        id: DnsProviderId,
    ) -> CoreResult<Option<DnsProviderSecretRecord>> {
        let sys_pool = self.system_pool.as_ref().unwrap_or(&self.pool);
        let mut tx = begin_worker_tx(sys_pool).await?;
        let row = sqlx::query(
            r#"
            SELECT id, external_id, owner_user_id, is_admin_managed, provider_type,
                   name, config_json, status, last_verified_at, last_error,
                   created_at, updated_at, encrypted_secrets, key_version, nonce
            FROM dns_providers
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = row.as_ref().map(decode_provider_secret_row).transpose()?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    pub async fn list_providers(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
        only_enabled: bool,
    ) -> CoreResult<(Vec<DnsProviderRecord>, PaginationMeta)> {
        let limit = page.limit.clamp(1, 200);
        let sort_field = match page.sort_by.as_deref() {
            Some("kind") => DnsProviderSortField::Kind,
            _ => DnsProviderSortField::Name,
        };
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Asc);
        let offset = parse_offset_cursor(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let total_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM dns_providers
            WHERE deleted_at IS NULL
              AND ($1::bool = false OR status = 'active')
            "#,
        )
        .bind(only_enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let order_col = match sort_field {
            DnsProviderSortField::Name => "name",
            DnsProviderSortField::Kind => "provider_type",
        };
        let dir_sql = match sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        let sql = format!(
            r#"
            SELECT id, external_id, owner_user_id, is_admin_managed, provider_type,
                   name, config_json, status, last_verified_at, last_error,
                   created_at, updated_at
            FROM dns_providers
            WHERE deleted_at IS NULL
              AND ($1::bool = false OR status = 'active')
            ORDER BY {order_col} {dir_sql}, id {dir_sql}
            LIMIT $2 OFFSET $3
            "#
        );

        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(only_enabled)
            .bind(i64::from(limit) + 1)
            .bind(offset)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;

        let has_more = rows.len() > limit as usize;
        let take_count = rows.len().min(limit as usize);
        let mut items = Vec::with_capacity(take_count);
        for row in rows.into_iter().take(take_count) {
            items.push(decode_provider_row(&row)?);
        }
        tx.commit().await.map_err(map_sqlx_error)?;

        let next_cursor = if has_more {
            Some((offset + i64::try_from(take_count).unwrap_or(0)).to_string())
        } else {
            None
        };
        let meta = PaginationMeta {
            limit,
            next_cursor,
            has_more,
            total_count: Some(total_count),
            sort_by: order_col.to_string(),
            sort_dir,
        };
        Ok((items, meta))
    }

    pub async fn update_provider(
        &self,
        principal: &AuthPrincipal,
        id: DnsProviderId,
        input: UpdateDnsProviderDbInput,
    ) -> CoreResult<Option<DnsProviderRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let existing_row = sqlx::query(
            r#"
            SELECT id, external_id, owner_user_id, is_admin_managed, provider_type,
                   name, config_json, status, last_verified_at, last_error,
                   created_at, updated_at, encrypted_secrets, key_version, nonce
            FROM dns_providers
            WHERE id = $1 AND deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let Some(existing_row) = existing_row else {
            tx.commit().await.map_err(map_sqlx_error)?;
            return Ok(None);
        };
        let existing = decode_provider_secret_row(&existing_row)?;

        let new_name = match input.name {
            Some(ref n) => {
                let trimmed = n.trim();
                if trimmed.is_empty() || trimmed.len() > 128 {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "provider name must be between 1 and 128 characters",
                    ));
                }
                trimmed.to_string()
            }
            None => existing.provider.name.clone(),
        };
        let new_kind = input
            .provider_type
            .unwrap_or(existing.provider.provider_type);
        let new_endpoint = match input.endpoint_url {
            Some(ep) => ep,
            None => existing.provider.endpoint_url.clone(),
        };
        let new_masked = input
            .masked_config
            .unwrap_or_else(|| existing.provider.masked_config.clone());
        let existing_zones = extract_authorized_zones(&existing.provider.config_json);
        let new_config = build_provider_config_json(
            new_endpoint.as_deref(),
            &new_masked,
            input.extra_config.as_ref(),
            &existing_zones,
            existing.provider.last_test_ok,
        );
        let new_secrets = input
            .encrypted_secrets
            .unwrap_or(existing.encrypted_secrets);
        let new_status = match input.enabled {
            Some(true) => "active",
            Some(false) => "disabled",
            None => existing.provider.status.as_str(),
        };

        let updated_row = sqlx::query(
            r#"
            UPDATE dns_providers
            SET name = $2,
                provider_type = $3,
                config_json = $4,
                encrypted_secrets = $5,
                key_version = $6,
                nonce = $7,
                status = $8,
                updated_at = now()
            WHERE id = $1 AND deleted_at IS NULL
            RETURNING id, external_id, owner_user_id, is_admin_managed, provider_type,
                      name, config_json, status, last_verified_at, last_error,
                      created_at, updated_at
            "#,
        )
        .bind(id.0)
        .bind(&new_name)
        .bind(provider_kind_to_db(new_kind))
        .bind(new_config)
        .bind(&new_secrets.ciphertext)
        .bind(new_secrets.key_version)
        .bind(&new_secrets.nonce)
        .bind(new_status)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = decode_provider_row(&updated_row)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(Some(rec))
    }

    pub async fn update_provider_test_result(
        &self,
        principal: &AuthPrincipal,
        id: DnsProviderId,
        ok: bool,
        error_msg: Option<&str>,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let existing = sqlx::query(
            r#"
            SELECT config_json, status
            FROM dns_providers
            WHERE id = $1 AND deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let Some(row) = existing else {
            tx.commit().await.map_err(map_sqlx_error)?;
            return Ok(false);
        };
        let mut config_json: Value = row.try_get("config_json").map_err(map_sqlx_error)?;
        if let Some(obj) = config_json.as_object_mut() {
            obj.insert("last_test_ok".to_string(), json!(ok));
        }
        let current_status: String = row.try_get("status").map_err(map_sqlx_error)?;
        let next_status = if current_status == "disabled" {
            "disabled"
        } else if ok {
            "active"
        } else {
            "error"
        };

        sqlx::query(
            r#"
            UPDATE dns_providers
            SET config_json = $2,
                status = $3,
                last_verified_at = now(),
                last_error = $4,
                updated_at = now()
            WHERE id = $1
            "#,
        )
        .bind(id.0)
        .bind(config_json)
        .bind(next_status)
        .bind(error_msg)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(true)
    }

    pub async fn delete_provider(
        &self,
        principal: &AuthPrincipal,
        id: DnsProviderId,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let exists: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM dns_providers WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if exists.is_none() {
            tx.commit().await.map_err(map_sqlx_error)?;
            return Ok(false);
        }

        let active_bindings: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM dns_bindings
            WHERE dns_provider_id = $1
              AND deleted_at IS NULL
              AND status <> 'withdrawn'
            "#,
        )
        .bind(id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if active_bindings > 0 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot delete DNS provider while active DNS bindings exist",
            ));
        }

        let active_grants: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM dns_zone_grants
            WHERE dns_provider_id = $1
              AND status = 'active'
            "#,
        )
        .bind(id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if active_grants > 0 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot delete DNS provider while active zone grants exist",
            ));
        }

        sqlx::query(
            r#"
            UPDATE dns_providers
            SET deleted_at = now(),
                status = 'disabled',
                updated_at = now()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(true)
    }

    // -------------------------------------------------------------------------
    // Authorized DNS Zones & Zone Grants CRUD
    // -------------------------------------------------------------------------

    pub async fn create_dns_zone(
        &self,
        principal: &AuthPrincipal,
        input: CreateDnsZoneDbInput,
    ) -> CoreResult<DnsZoneRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let zone_name = normalize_zone_name(&input.zone_name)?;
        if let Some(max) = input.max_records {
            if max < 1 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "zone max_records must be >= 1",
                )
                .with_detail("max_records", "must be >= 1"));
            }
        }

        let row = sqlx::query(
            r#"
            SELECT config_json
            FROM dns_providers
            WHERE id = $1 AND deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .bind(input.provider_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS provider not found"))?;

        let mut config_json: Value = row.try_get("config_json").map_err(map_sqlx_error)?;
        let mut zones = extract_authorized_zones(&config_json);
        if zones
            .iter()
            .any(|z| z.zone_name.eq_ignore_ascii_case(&zone_name))
        {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("DNS zone '{zone_name}' is already authorized on this provider"),
            ));
        }

        let now = Utc::now();
        let entry = DnsZoneConfigEntry {
            id: Uuid::new_v4(),
            zone_name,
            allowed_suffixes: normalize_suffix_list(&input.allowed_suffixes),
            max_records: input.max_records,
            enabled: input.enabled,
            created_at: now,
            updated_at: now,
        };
        zones.push(entry.clone());
        set_authorized_zones(&mut config_json, &zones);

        sqlx::query("UPDATE dns_providers SET config_json = $2, updated_at = now() WHERE id = $1")
            .bind(input.provider_id.0)
            .bind(config_json)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(DnsZoneRecord {
            id: entry.id,
            provider_id: input.provider_id,
            zone_name: entry.zone_name,
            allowed_suffixes: entry.allowed_suffixes,
            max_records: entry.max_records,
            enabled: entry.enabled,
            created_at: entry.created_at,
            updated_at: entry.updated_at,
        })
    }

    pub async fn list_dns_zones(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<DnsZoneRecord>, PaginationMeta)> {
        let limit = page.limit.clamp(1, 200);
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Asc);
        let offset = parse_offset_cursor(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let provider_rows = sqlx::query(
            r#"
            SELECT id, config_json, status, created_at, updated_at
            FROM dns_providers
            WHERE deleted_at IS NULL
            "#,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let grant_rows = if principal.role.is_super_admin() {
            Vec::new()
        } else {
            sqlx::query(
                r#"
                SELECT id, dns_provider_id, zone_name, allowed_subdomain_suffixes,
                       max_records, status, created_at, updated_at
                FROM dns_zone_grants
                WHERE tenant_user_id = $1 AND status = 'active'
                "#,
            )
            .bind(principal.user_id.0)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_sqlx_error)?
        };

        let mut all_zones: Vec<DnsZoneRecord> = Vec::new();
        let mut seen_keys: BTreeSet<(Uuid, String)> = BTreeSet::new();

        if principal.role.is_super_admin() {
            for prow in &provider_rows {
                let provider_id = DnsProviderId(prow.try_get("id").map_err(map_sqlx_error)?);
                let config_json: Value = prow.try_get("config_json").map_err(map_sqlx_error)?;
                for z in extract_authorized_zones(&config_json) {
                    let norm = z.zone_name.to_ascii_lowercase();
                    if seen_keys.insert((provider_id.0, norm)) {
                        all_zones.push(DnsZoneRecord {
                            id: z.id,
                            provider_id,
                            zone_name: z.zone_name,
                            allowed_suffixes: z.allowed_suffixes,
                            max_records: z.max_records,
                            enabled: z.enabled,
                            created_at: z.created_at,
                            updated_at: z.updated_at,
                        });
                    }
                }
            }
            let extra_grants = sqlx::query(
                r#"
                SELECT DISTINCT ON (dns_provider_id, lower(zone_name))
                       id, dns_provider_id, zone_name, allowed_subdomain_suffixes,
                       max_records, status, created_at, updated_at
                FROM dns_zone_grants
                ORDER BY dns_provider_id, lower(zone_name), created_at ASC
                "#,
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;

            for grow in extra_grants {
                let provider_id =
                    DnsProviderId(grow.try_get("dns_provider_id").map_err(map_sqlx_error)?);
                let zone_name: String = grow.try_get("zone_name").map_err(map_sqlx_error)?;
                let norm = zone_name.to_ascii_lowercase();
                if seen_keys.insert((provider_id.0, norm)) {
                    let grant_id: Uuid = grow.try_get("id").map_err(map_sqlx_error)?;
                    let suffixes: Vec<String> = grow
                        .try_get("allowed_subdomain_suffixes")
                        .map_err(map_sqlx_error)?;
                    let max_records: i32 = grow.try_get("max_records").map_err(map_sqlx_error)?;
                    let status_str: String = grow.try_get("status").map_err(map_sqlx_error)?;
                    let created_at: DateTime<Utc> =
                        grow.try_get("created_at").map_err(map_sqlx_error)?;
                    let updated_at: DateTime<Utc> =
                        grow.try_get("updated_at").map_err(map_sqlx_error)?;
                    all_zones.push(DnsZoneRecord {
                        id: grant_id,
                        provider_id,
                        zone_name,
                        allowed_suffixes: suffixes,
                        max_records: Some(max_records),
                        enabled: status_str == "active",
                        created_at,
                        updated_at,
                    });
                }
            }
        } else {
            let mut provider_zone_map: BTreeMap<(Uuid, String), (DnsZoneConfigEntry, bool)> =
                BTreeMap::new();
            for prow in &provider_rows {
                let pid: Uuid = prow.try_get("id").map_err(map_sqlx_error)?;
                let p_status: String = prow.try_get("status").map_err(map_sqlx_error)?;
                let p_active = p_status == "active";
                let config_json: Value = prow.try_get("config_json").map_err(map_sqlx_error)?;
                for z in extract_authorized_zones(&config_json) {
                    provider_zone_map
                        .insert((pid, z.zone_name.to_ascii_lowercase()), (z, p_active));
                }
            }
            for grow in grant_rows {
                let grant_id: Uuid = grow.try_get("id").map_err(map_sqlx_error)?;
                let pid: Uuid = grow.try_get("dns_provider_id").map_err(map_sqlx_error)?;
                let zone_name: String = grow.try_get("zone_name").map_err(map_sqlx_error)?;
                let suffixes: Vec<String> = grow
                    .try_get("allowed_subdomain_suffixes")
                    .map_err(map_sqlx_error)?;
                let max_records: i32 = grow.try_get("max_records").map_err(map_sqlx_error)?;
                let created_at: DateTime<Utc> =
                    grow.try_get("created_at").map_err(map_sqlx_error)?;
                let updated_at: DateTime<Utc> =
                    grow.try_get("updated_at").map_err(map_sqlx_error)?;

                let key = (pid, zone_name.to_ascii_lowercase());
                if let Some((z, p_active)) = provider_zone_map.get(&key) {
                    if z.enabled && *p_active {
                        all_zones.push(DnsZoneRecord {
                            id: z.id,
                            provider_id: DnsProviderId(pid),
                            zone_name: z.zone_name.clone(),
                            allowed_suffixes: if suffixes.is_empty() {
                                z.allowed_suffixes.clone()
                            } else {
                                suffixes
                            },
                            max_records: Some(
                                z.max_records.map_or(max_records, |zm| zm.min(max_records)),
                            ),
                            enabled: true,
                            created_at: z.created_at,
                            updated_at: z.updated_at,
                        });
                    }
                } else {
                    all_zones.push(DnsZoneRecord {
                        id: grant_id,
                        provider_id: DnsProviderId(pid),
                        zone_name,
                        allowed_suffixes: suffixes,
                        max_records: Some(max_records),
                        enabled: true,
                        created_at,
                        updated_at,
                    });
                }
            }
        }

        tx.commit().await.map_err(map_sqlx_error)?;

        all_zones.sort_by(|a, b| {
            let ord = a.zone_name.cmp(&b.zone_name).then_with(|| a.id.cmp(&b.id));
            match sort_dir {
                SortDir::Asc => ord,
                SortDir::Desc => ord.reverse(),
            }
        });

        let total_count = i64::try_from(all_zones.len()).unwrap_or(0);
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let items: Vec<DnsZoneRecord> = if start >= all_zones.len() {
            Vec::new()
        } else {
            all_zones
                .into_iter()
                .skip(start)
                .take(limit as usize)
                .collect()
        };
        let has_more =
            start.saturating_add(items.len()) < usize::try_from(total_count).unwrap_or(0);
        let next_cursor = if has_more {
            Some((offset + i64::try_from(items.len()).unwrap_or(0)).to_string())
        } else {
            None
        };
        Ok((
            items,
            PaginationMeta {
                limit,
                next_cursor,
                has_more,
                total_count: Some(total_count),
                sort_by: "zone_name".to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn get_dns_zone(
        &self,
        principal: &AuthPrincipal,
        zone_id: Uuid,
    ) -> CoreResult<Option<DnsZoneRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let found = resolve_zone_in_tx(&mut tx, principal, zone_id).await?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(found)
    }

    pub async fn update_dns_zone(
        &self,
        principal: &AuthPrincipal,
        zone_id: Uuid,
        input: UpdateDnsZoneDbInput,
    ) -> CoreResult<Option<DnsZoneRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        if let Some(Some(max)) = input.max_records {
            if max < 1 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "zone max_records must be >= 1",
                ));
            }
        }

        let providers = sqlx::query(
            r#"
            SELECT id, config_json
            FROM dns_providers
            WHERE deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        for prow in providers {
            let pid: Uuid = prow.try_get("id").map_err(map_sqlx_error)?;
            let mut config_json: Value = prow.try_get("config_json").map_err(map_sqlx_error)?;
            let mut zones = extract_authorized_zones(&config_json);
            if let Some(pos) = zones.iter().position(|z| z.id == zone_id) {
                if let Some(ref raw_name) = input.zone_name {
                    let norm = normalize_zone_name(raw_name)?;
                    if zones
                        .iter()
                        .enumerate()
                        .any(|(i, z)| i != pos && z.zone_name.eq_ignore_ascii_case(&norm))
                    {
                        return Err(CoreError::new(
                            ErrorCode::ResourceConflict,
                            format!("DNS zone '{norm}' already exists on this provider"),
                        ));
                    }
                    zones[pos].zone_name = norm;
                }
                if let Some(ref suffixes) = input.allowed_suffixes {
                    zones[pos].allowed_suffixes = normalize_suffix_list(suffixes);
                }
                if let Some(max_opt) = input.max_records {
                    zones[pos].max_records = max_opt;
                }
                if let Some(enabled) = input.enabled {
                    zones[pos].enabled = enabled;
                }
                zones[pos].updated_at = Utc::now();
                let updated_entry = zones[pos].clone();
                set_authorized_zones(&mut config_json, &zones);

                sqlx::query(
                    "UPDATE dns_providers SET config_json = $2, updated_at = now() WHERE id = $1",
                )
                .bind(pid)
                .bind(config_json)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_error)?;

                tx.commit().await.map_err(map_sqlx_error)?;
                return Ok(Some(DnsZoneRecord {
                    id: updated_entry.id,
                    provider_id: DnsProviderId(pid),
                    zone_name: updated_entry.zone_name,
                    allowed_suffixes: updated_entry.allowed_suffixes,
                    max_records: updated_entry.max_records,
                    enabled: updated_entry.enabled,
                    created_at: updated_entry.created_at,
                    updated_at: updated_entry.updated_at,
                }));
            }
        }

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(None)
    }

    pub async fn delete_dns_zone(
        &self,
        principal: &AuthPrincipal,
        zone_id: Uuid,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let providers = sqlx::query(
            r#"
            SELECT id, config_json
            FROM dns_providers
            WHERE deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        for prow in providers {
            let pid: Uuid = prow.try_get("id").map_err(map_sqlx_error)?;
            let mut config_json: Value = prow.try_get("config_json").map_err(map_sqlx_error)?;
            let mut zones = extract_authorized_zones(&config_json);
            if let Some(pos) = zones.iter().position(|z| z.id == zone_id) {
                let zone_name = zones[pos].zone_name.clone();
                let active_bindings: i64 = sqlx::query_scalar(
                    r#"
                    SELECT COUNT(*)
                    FROM dns_bindings b
                    JOIN dns_zone_grants g ON g.id = b.dns_zone_grant_id
                    WHERE g.dns_provider_id = $1
                      AND lower(g.zone_name) = lower($2)
                      AND b.deleted_at IS NULL
                      AND b.status <> 'withdrawn'
                    "#,
                )
                .bind(pid)
                .bind(&zone_name)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx_error)?;

                if active_bindings > 0 {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        "cannot delete DNS zone while active bindings exist",
                    ));
                }

                zones.remove(pos);
                set_authorized_zones(&mut config_json, &zones);

                sqlx::query(
                    "UPDATE dns_providers SET config_json = $2, updated_at = now() WHERE id = $1",
                )
                .bind(pid)
                .bind(config_json)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_error)?;

                sqlx::query(
                    r#"
                    UPDATE dns_zone_grants
                    SET status = 'revoked',
                        grant_version = grant_version + 1,
                        updated_at = now()
                    WHERE dns_provider_id = $1
                      AND lower(zone_name) = lower($2)
                      AND status <> 'revoked'
                    "#,
                )
                .bind(pid)
                .bind(&zone_name)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_error)?;

                tx.commit().await.map_err(map_sqlx_error)?;
                return Ok(true);
            }
        }

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(false)
    }

    pub async fn list_zone_grants(
        &self,
        principal: &AuthPrincipal,
        zone_id: Uuid,
    ) -> CoreResult<Option<Vec<DnsZoneGrantRecord>>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let Some(zone) = resolve_zone_in_tx(&mut tx, principal, zone_id).await? else {
            tx.commit().await.map_err(map_sqlx_error)?;
            return Ok(None);
        };

        let rows = sqlx::query(
            r#"
            SELECT id, dns_provider_id, tenant_user_id, zone_name,
                   allowed_subdomain_suffixes, max_records, allowed_operations,
                   status, grant_version, granted_by_user_id, created_at, updated_at
            FROM dns_zone_grants
            WHERE dns_provider_id = $1
              AND lower(zone_name) = lower($2)
            ORDER BY tenant_user_id ASC
            "#,
        )
        .bind(zone.provider_id.0)
        .bind(&zone.zone_name)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(decode_zone_grant_row(&row, zone.id)?);
        }
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(Some(out))
    }

    pub async fn put_zone_grant(
        &self,
        principal: &AuthPrincipal,
        zone_id: Uuid,
        target_user_id: UserId,
        input: PutDnsZoneGrantDbInput,
    ) -> CoreResult<DnsZoneGrantRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let zone = resolve_zone_in_tx(&mut tx, principal, zone_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS zone not found"))?;

        let user_exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL")
                .bind(target_user_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx_error)?;
        if user_exists.is_none() {
            return Err(CoreError::new(ErrorCode::NotFound, "target user not found"));
        }

        if input.max_records < 0 {
            return Err(
                CoreError::new(ErrorCode::ValidationError, "max_records must be >= 0")
                    .with_detail("max_records", "must be >= 0"),
            );
        }
        for op in &input.allowed_operations {
            if !matches!(op.as_str(), "create" | "update" | "delete") {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("unsupported DNS zone operation '{op}'"),
                )
                .with_detail("allowed_operations", "must be create, update, or delete"));
            }
        }

        let suffixes = normalize_suffix_list(&input.allowed_subdomain_suffixes);
        let row = sqlx::query(
            r#"
            INSERT INTO dns_zone_grants (
                dns_provider_id, tenant_user_id, zone_name,
                allowed_subdomain_suffixes, max_records, allowed_operations,
                status, grant_version, granted_by_user_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8)
            ON CONFLICT (dns_provider_id, tenant_user_id, zone_name) DO UPDATE
            SET allowed_subdomain_suffixes = EXCLUDED.allowed_subdomain_suffixes,
                max_records = EXCLUDED.max_records,
                allowed_operations = EXCLUDED.allowed_operations,
                status = EXCLUDED.status,
                grant_version = dns_zone_grants.grant_version + 1,
                granted_by_user_id = EXCLUDED.granted_by_user_id,
                updated_at = now()
            RETURNING id, dns_provider_id, tenant_user_id, zone_name,
                      allowed_subdomain_suffixes, max_records, allowed_operations,
                      status, grant_version, granted_by_user_id, created_at, updated_at
            "#,
        )
        .bind(zone.provider_id.0)
        .bind(target_user_id.0)
        .bind(&zone.zone_name)
        .bind(&suffixes)
        .bind(input.max_records)
        .bind(&input.allowed_operations)
        .bind(grant_status_to_db(input.status))
        .bind(principal.user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = decode_zone_grant_row(&row, zone.id)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    pub async fn delete_zone_grant(
        &self,
        principal: &AuthPrincipal,
        zone_id: Uuid,
        target_user_id: UserId,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let Some(zone) = resolve_zone_in_tx(&mut tx, principal, zone_id).await? else {
            tx.commit().await.map_err(map_sqlx_error)?;
            return Ok(false);
        };

        let res = sqlx::query(
            r#"
            UPDATE dns_zone_grants
            SET status = 'revoked',
                grant_version = grant_version + 1,
                updated_at = now()
            WHERE dns_provider_id = $1
              AND tenant_user_id = $2
              AND lower(zone_name) = lower($3)
              AND status <> 'revoked'
            "#,
        )
        .bind(zone.provider_id.0)
        .bind(target_user_id.0)
        .bind(&zone.zone_name)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(res.rows_affected() > 0)
    }

    // -------------------------------------------------------------------------
    // Bindings & Managed Records CRUD
    // -------------------------------------------------------------------------

    pub async fn load_instance_for_binding(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<DnsInstanceIpSnapshot>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let snap = load_instance_snapshot_in_tx(&mut tx, instance_id).await?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(snap)
    }

    pub async fn count_active_bindings_for_grant(
        &self,
        principal: &AuthPrincipal,
        grant_id: DnsZoneGrantId,
    ) -> CoreResult<i32> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM dns_bindings
            WHERE dns_zone_grant_id = $1
              AND deleted_at IS NULL
              AND status <> 'withdrawn'
            "#,
        )
        .bind(grant_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(i32::try_from(count).unwrap_or(i32::MAX))
    }

    pub async fn check_unique_provider_zone_record_conflict(
        &self,
        principal: &AuthPrincipal,
        provider_id: DnsProviderId,
        zone_name: &str,
        record_type: DnsRecordType,
        fqdn: &str,
        exclude_binding_id: Option<DnsBindingId>,
    ) -> CoreResult<Option<DnsBindingId>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let conflict_id = check_unique_record_conflict_in_tx(
            &mut tx,
            provider_id,
            zone_name,
            Some(record_type),
            fqdn,
            exclude_binding_id,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(conflict_id)
    }

    pub async fn create_binding(
        &self,
        principal: &AuthPrincipal,
        input: CreateDnsBindingDbInput,
        grant_validator: impl FnOnce(&DnsZoneRecord, &DnsZoneGrantRecord, i32, i32) -> CoreResult<()>,
    ) -> CoreResult<DnsBindingRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let instance = load_instance_snapshot_in_tx(&mut tx, input.instance_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "instance not found"))?;

        if !principal.role.is_super_admin() && instance.tenant_user_id != principal.user_id {
            return Err(CoreError::new(ErrorCode::NotFound, "instance not found"));
        }

        if matches!(
            instance.lifecycle_state,
            InstanceLifecycleState::Deleting | InstanceLifecycleState::Deleted
        ) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot bind DNS to a deleting or deleted instance",
            ));
        }

        let zone = resolve_zone_in_tx(&mut tx, principal, input.zone_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS zone not found"))?;

        if !zone.enabled {
            return Err(CoreError::new(ErrorCode::Forbidden, "DNS zone is disabled")
                .with_detail("zone_id", "DNS_ZONE_UNAUTHORIZED"));
        }

        let mut grant_row = sqlx::query(
            r#"
            SELECT id, dns_provider_id, tenant_user_id, zone_name,
                   allowed_subdomain_suffixes, max_records, allowed_operations,
                   status, grant_version, granted_by_user_id, created_at, updated_at
            FROM dns_zone_grants
            WHERE dns_provider_id = $1
              AND tenant_user_id = $2
              AND lower(zone_name) = lower($3)
            "#,
        )
        .bind(zone.provider_id.0)
        .bind(instance.tenant_user_id.0)
        .bind(&zone.zone_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if grant_row.is_none() && principal.role.is_super_admin() {
            let max_rec = zone.max_records.unwrap_or(100);
            let inserted = sqlx::query(
                r#"
                INSERT INTO dns_zone_grants (
                    dns_provider_id, tenant_user_id, zone_name,
                    allowed_subdomain_suffixes, max_records, allowed_operations,
                    status, grant_version, granted_by_user_id
                )
                VALUES ($1, $2, $3, $4, $5, '{create,update,delete}', 'active', 1, $6)
                RETURNING id, dns_provider_id, tenant_user_id, zone_name,
                          allowed_subdomain_suffixes, max_records, allowed_operations,
                          status, grant_version, granted_by_user_id, created_at, updated_at
                "#,
            )
            .bind(zone.provider_id.0)
            .bind(instance.tenant_user_id.0)
            .bind(&zone.zone_name)
            .bind(&zone.allowed_suffixes)
            .bind(max_rec)
            .bind(principal.user_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;
            grant_row = Some(inserted);
        }

        let grant_row = grant_row.ok_or_else(|| {
            CoreError::new(
                ErrorCode::Forbidden,
                "user does not have an authorized grant on this DNS zone",
            )
            .with_detail("zone_id", "DNS_ZONE_UNAUTHORIZED")
        })?;
        let grant = decode_zone_grant_row(&grant_row, zone.id)?;

        // Serialize concurrent binding creation per tenant and per zone grant.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtext($1)), pg_advisory_xact_lock(hashtext($2))",
        )
        .bind(format!("d10_tenant:{}", instance.tenant_user_id.0))
        .bind(format!("d10_grant:{}", grant.id.0))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        // Ensure and row-lock user_quota_counters FOR UPDATE before checking quotas (aligned with C03).
        sqlx::query(
            "INSERT INTO user_quota_counters (tenant_user_id) VALUES ($1) ON CONFLICT (tenant_user_id) DO NOTHING",
        )
        .bind(instance.tenant_user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let counter_row = sqlx::query(
            r#"
            SELECT ddns_bindings_used, ddns_bindings_reserved
            FROM user_quota_counters
            WHERE tenant_user_id = $1
            FOR UPDATE
            "#,
        )
        .bind(instance.tenant_user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;
        let ddns_bindings_used: i32 = counter_row
            .try_get("ddns_bindings_used")
            .map_err(map_sqlx_error)?;
        let ddns_bindings_reserved: i32 = counter_row
            .try_get("ddns_bindings_reserved")
            .map_err(map_sqlx_error)?;

        let active_grant_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM dns_bindings
            WHERE dns_zone_grant_id = $1
              AND deleted_at IS NULL
              AND status <> 'withdrawn'
            "#,
        )
        .bind(grant.id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let active_zone_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM dns_bindings b
            JOIN dns_zone_grants g ON g.id = b.dns_zone_grant_id
            WHERE g.dns_provider_id = $1
              AND lower(g.zone_name) = lower($2)
              AND b.deleted_at IS NULL
              AND b.status <> 'withdrawn'
            "#,
        )
        .bind(zone.provider_id.0)
        .bind(&zone.zone_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        grant_validator(
            &zone,
            &grant,
            i32::try_from(active_grant_count).unwrap_or(i32::MAX),
            i32::try_from(active_zone_count).unwrap_or(i32::MAX),
        )?;

        let max_ddns_opt: Option<i32> = sqlx::query_scalar(
            "SELECT max_ddns_bindings FROM user_quotas WHERE tenant_user_id = $1",
        )
        .bind(instance.tenant_user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if let Some(max_ddns) = max_ddns_opt {
            let user_active: i64 = sqlx::query_scalar(
                r#"
                SELECT COUNT(*)
                FROM dns_bindings
                WHERE tenant_user_id = $1
                  AND deleted_at IS NULL
                  AND status <> 'withdrawn'
                "#,
            )
            .bind(instance.tenant_user_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;
            let active_i32 = i32::try_from(user_active).unwrap_or(i32::MAX);
            let effective_used = ddns_bindings_used.max(active_i32);
            if effective_used
                .saturating_add(ddns_bindings_reserved)
                .saturating_add(1)
                > max_ddns
            {
                return Err(CoreError::new(
                    ErrorCode::QuotaExceeded,
                    format!(
                        "DDNS binding quota exceeded: limit={max_ddns}, used={effective_used}, reserved={ddns_bindings_reserved}"
                    ),
                )
                .with_detail("ddns_records", "QUOTA_EXCEEDED_DDNS"));
            }
        }

        if check_unique_record_conflict_in_tx(
            &mut tx,
            zone.provider_id,
            &zone.zone_name,
            None,
            &input.fqdn,
            None,
        )
        .await?
        .is_some()
        {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("DNS binding for FQDN '{}' already exists", input.fqdn),
            )
            .with_detail("fqdn", "DNS_CONFLICT_DETECTED"));
        }

        let inserted = sqlx::query(
            r#"
            INSERT INTO dns_bindings (
                tenant_user_id, cloud_account_id, instance_id, resource_generation,
                dns_provider_id, dns_zone_grant_id, fqdn, record_mode, ttl,
                dns_group, proxied, naming_template, sync_on_events,
                withdraw_on_stop_or_delete, status
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'active')
            RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                      resource_generation, dns_provider_id, dns_zone_grant_id, fqdn,
                      record_mode, ttl, dns_group, proxied, naming_template,
                      sync_on_events, withdraw_on_stop_or_delete, binding_version,
                      status, last_a_status, last_aaaa_status, last_api_readback_at,
                      last_dns_propagated_at, conflict_diff, last_error,
                      created_at, updated_at
            "#,
        )
        .bind(instance.tenant_user_id.0)
        .bind(instance.cloud_account_id.0)
        .bind(instance.instance_id.0)
        .bind(instance.resource_generation)
        .bind(zone.provider_id.0)
        .bind(grant.id.0)
        .bind(&input.fqdn)
        .bind(record_mode_to_db(input.record_mode))
        .bind(input.ttl)
        .bind(&input.dns_group)
        .bind(input.proxied)
        .bind(&input.naming_template)
        .bind(input.sync_on_events)
        .bind(input.withdraw_on_stop_or_delete)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_dns_binding_insert_error)?;

        sqlx::query(
            r#"
            UPDATE user_quota_counters
            SET ddns_bindings_used = ddns_bindings_used + 1,
                updated_at = now()
            WHERE tenant_user_id = $1
            "#,
        )
        .bind(instance.tenant_user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = decode_binding_row(&inserted, zone.id, zone.zone_name)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    pub async fn list_dns_bindings(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<DnsBindingRecord>, PaginationMeta)> {
        let limit = page.limit.clamp(1, 200);
        let sort_field = match page.sort_by.as_deref() {
            Some("last_synced_at") => DnsBindingSortField::LastSyncedAt,
            _ => DnsBindingSortField::Fqdn,
        };
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Asc);
        let offset = parse_offset_cursor(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let total_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM dns_bindings
            WHERE deleted_at IS NULL
            "#,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let (order_col, order_expr) = match sort_field {
            DnsBindingSortField::Fqdn => ("fqdn", "b.fqdn"),
            DnsBindingSortField::LastSyncedAt => (
                "last_synced_at",
                "COALESCE(b.last_api_readback_at, b.updated_at)",
            ),
        };
        let dir_sql = match sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        let sql = format!(
            r#"
            SELECT b.id, b.external_id, b.tenant_user_id, b.cloud_account_id, b.instance_id,
                   b.resource_generation, b.dns_provider_id, b.dns_zone_grant_id, b.fqdn,
                   b.record_mode, b.ttl, b.dns_group, b.proxied, b.naming_template,
                   b.sync_on_events, b.withdraw_on_stop_or_delete, b.binding_version,
                   b.status, b.last_a_status, b.last_aaaa_status, b.last_api_readback_at,
                   b.last_dns_propagated_at, b.conflict_diff, b.last_error,
                   b.created_at, b.updated_at,
                   g.zone_name, p.config_json
            FROM dns_bindings b
            JOIN dns_zone_grants g ON g.id = b.dns_zone_grant_id
            JOIN dns_providers p ON p.id = b.dns_provider_id
            WHERE b.deleted_at IS NULL
            ORDER BY {order_expr} {dir_sql}, b.id {dir_sql}
            LIMIT $1 OFFSET $2
            "#
        );

        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(i64::from(limit) + 1)
            .bind(offset)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;

        let has_more = rows.len() > limit as usize;
        let take_count = rows.len().min(limit as usize);
        let mut items = Vec::with_capacity(take_count);
        for row in rows.into_iter().take(take_count) {
            let zone_name: String = row.try_get("zone_name").map_err(map_sqlx_error)?;
            let grant_id: Uuid = row.try_get("dns_zone_grant_id").map_err(map_sqlx_error)?;
            let config_json: Value = row.try_get("config_json").map_err(map_sqlx_error)?;
            let zone_id = find_zone_id_for_name(&config_json, &zone_name).unwrap_or(grant_id);
            items.push(decode_binding_row(&row, zone_id, zone_name)?);
        }
        tx.commit().await.map_err(map_sqlx_error)?;

        let next_cursor = if has_more {
            Some((offset + i64::try_from(take_count).unwrap_or(0)).to_string())
        } else {
            None
        };
        Ok((
            items,
            PaginationMeta {
                limit,
                next_cursor,
                has_more,
                total_count: Some(total_count),
                sort_by: order_col.to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn find_binding_detail_by_id(
        &self,
        principal: &AuthPrincipal,
        id: DnsBindingId,
    ) -> CoreResult<Option<DnsBindingRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rec = load_binding_in_tx(&mut tx, id).await?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    pub async fn load_binding_context(
        &self,
        principal: &AuthPrincipal,
        id: DnsBindingId,
    ) -> CoreResult<Option<DnsBindingContextSnapshot>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let Some(binding) = load_binding_in_tx(&mut tx, id).await? else {
            tx.commit().await.map_err(map_sqlx_error)?;
            return Ok(None);
        };
        let zone = resolve_zone_in_tx(&mut tx, principal, binding.zone_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS zone not found"))?;
        let grant_row = sqlx::query(
            r#"
            SELECT id, dns_provider_id, tenant_user_id, zone_name,
                   allowed_subdomain_suffixes, max_records, allowed_operations,
                   status, grant_version, granted_by_user_id, created_at, updated_at
            FROM dns_zone_grants
            WHERE id = $1
            "#,
        )
        .bind(binding.dns_zone_grant_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;
        let grant = decode_zone_grant_row(&grant_row, zone.id)?;
        let instance = load_instance_snapshot_in_tx(&mut tx, binding.instance_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "instance not found"))?;
        let managed_records = list_managed_records_in_tx(&mut tx, binding.id).await?;
        tx.commit().await.map_err(map_sqlx_error)?;

        Ok(Some(DnsBindingContextSnapshot {
            binding,
            zone,
            grant,
            instance,
            managed_records,
        }))
    }

    pub async fn update_binding(
        &self,
        principal: &AuthPrincipal,
        id: DnsBindingId,
        input: UpdateDnsBindingDbInput,
        grant_validator: impl FnOnce(&DnsZoneRecord, &DnsZoneGrantRecord, &str) -> CoreResult<()>,
    ) -> CoreResult<Option<DnsBindingRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let Some(existing) = load_binding_in_tx(&mut tx, id).await? else {
            tx.commit().await.map_err(map_sqlx_error)?;
            return Ok(None);
        };

        if let Some(exp_ver) = input.expected_version {
            if existing.binding_version != exp_ver {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "binding version mismatch: expected {exp_ver}, actual {}",
                        existing.binding_version
                    ),
                )
                .with_detail("version", "VERSION_CONFLICT"));
            }
        }

        let zone = resolve_zone_in_tx(&mut tx, principal, existing.zone_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "DNS zone not found"))?;
        let grant_row = sqlx::query(
            r#"
            SELECT id, dns_provider_id, tenant_user_id, zone_name,
                   allowed_subdomain_suffixes, max_records, allowed_operations,
                   status, grant_version, granted_by_user_id, created_at, updated_at
            FROM dns_zone_grants
            WHERE id = $1
            "#,
        )
        .bind(existing.dns_zone_grant_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;
        let grant = decode_zone_grant_row(&grant_row, zone.id)?;

        let new_fqdn = input.fqdn.unwrap_or_else(|| existing.fqdn.clone());
        grant_validator(&zone, &grant, &new_fqdn)?;

        if !new_fqdn.eq_ignore_ascii_case(&existing.fqdn)
            && check_unique_record_conflict_in_tx(
                &mut tx,
                existing.dns_provider_id,
                &existing.zone_name,
                None,
                &new_fqdn,
                Some(existing.id),
            )
            .await?
            .is_some()
        {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!("DNS binding for FQDN '{new_fqdn}' already exists"),
            )
            .with_detail("fqdn", "DNS_CONFLICT_DETECTED"));
        }

        let new_mode = input.record_mode.unwrap_or(existing.record_mode);
        let new_ttl = input.ttl.unwrap_or(existing.ttl);
        let new_group = input.dns_group.unwrap_or(existing.dns_group);
        let new_proxied = input.proxied.unwrap_or(existing.proxied);
        let new_withdraw = input
            .withdraw_on_stop_or_delete
            .unwrap_or(existing.withdraw_on_stop_or_delete);

        let updated = sqlx::query(
            r#"
            UPDATE dns_bindings
            SET fqdn = $2,
                record_mode = $3,
                ttl = $4,
                dns_group = $5,
                proxied = $6,
                withdraw_on_stop_or_delete = $7,
                binding_version = binding_version + 1,
                updated_at = now()
            WHERE id = $1 AND deleted_at IS NULL
            RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                      resource_generation, dns_provider_id, dns_zone_grant_id, fqdn,
                      record_mode, ttl, dns_group, proxied, naming_template,
                      sync_on_events, withdraw_on_stop_or_delete, binding_version,
                      status, last_a_status, last_aaaa_status, last_api_readback_at,
                      last_dns_propagated_at, conflict_diff, last_error,
                      created_at, updated_at
            "#,
        )
        .bind(id.0)
        .bind(&new_fqdn)
        .bind(record_mode_to_db(new_mode))
        .bind(new_ttl)
        .bind(&new_group)
        .bind(new_proxied)
        .bind(new_withdraw)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_dns_binding_insert_error)?;

        let rec = decode_binding_row(&updated, zone.id, zone.zone_name)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(Some(rec))
    }

    pub async fn update_binding_sync_state(
        &self,
        principal: &AuthPrincipal,
        binding_id: DnsBindingId,
        update: DnsBindingSyncStateUpdate,
    ) -> CoreResult<Option<DnsBindingRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let Some(existing) = load_binding_in_tx(&mut tx, binding_id).await? else {
            tx.commit().await.map_err(map_sqlx_error)?;
            return Ok(None);
        };

        let row = sqlx::query(
            r#"
            UPDATE dns_bindings
            SET status = $2,
                last_a_status = $3,
                last_aaaa_status = $4,
                last_api_readback_at = COALESCE($5, last_api_readback_at),
                last_dns_propagated_at = COALESCE($6, last_dns_propagated_at),
                conflict_diff = $7,
                last_error = $8,
                binding_version = binding_version + 1,
                updated_at = now()
            WHERE id = $1 AND deleted_at IS NULL
            RETURNING id, external_id, tenant_user_id, cloud_account_id, instance_id,
                      resource_generation, dns_provider_id, dns_zone_grant_id, fqdn,
                      record_mode, ttl, dns_group, proxied, naming_template,
                      sync_on_events, withdraw_on_stop_or_delete, binding_version,
                      status, last_a_status, last_aaaa_status, last_api_readback_at,
                      last_dns_propagated_at, conflict_diff, last_error,
                      created_at, updated_at
            "#,
        )
        .bind(binding_id.0)
        .bind(binding_status_to_db(update.status))
        .bind(update.last_a_status.as_deref())
        .bind(update.last_aaaa_status.as_deref())
        .bind(update.last_api_readback_at)
        .bind(update.last_dns_propagated_at)
        .bind(update.conflict_diff)
        .bind(update.last_error.as_deref())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = decode_binding_row(&row, existing.zone_id, existing.zone_name)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(Some(rec))
    }

    pub async fn soft_delete_binding(
        &self,
        principal: &AuthPrincipal,
        binding_id: DnsBindingId,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let existing_row = sqlx::query(
            r#"
            SELECT tenant_user_id, status
            FROM dns_bindings
            WHERE id = $1 AND deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .bind(binding_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let Some(existing_row) = existing_row else {
            tx.commit().await.map_err(map_sqlx_error)?;
            return Ok(false);
        };
        let tenant_user_id: Uuid = existing_row
            .try_get("tenant_user_id")
            .map_err(map_sqlx_error)?;
        let prev_status: String = existing_row.try_get("status").map_err(map_sqlx_error)?;

        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(format!("d10_tenant:{tenant_user_id}"))
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;

        sqlx::query(
            r#"
            UPDATE dns_bindings
            SET deleted_at = now(),
                status = 'withdrawn',
                last_a_status = CASE WHEN last_a_status IS NOT NULL THEN 'withdrawn' ELSE NULL END,
                last_aaaa_status = CASE WHEN last_aaaa_status IS NOT NULL THEN 'withdrawn' ELSE NULL END,
                updated_at = now()
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(binding_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        sqlx::query(
            r#"
            UPDATE dns_managed_records
            SET sync_state = 'withdrawn',
                updated_at = now()
            WHERE dns_binding_id = $1
            "#,
        )
        .bind(binding_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if prev_status != "withdrawn" {
            let counter_exists: Option<i32> = sqlx::query_scalar(
                "SELECT ddns_bindings_used FROM user_quota_counters WHERE tenant_user_id = $1 FOR UPDATE",
            )
            .bind(tenant_user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;

            if counter_exists.is_some() {
                sqlx::query(
                    r#"
                    UPDATE user_quota_counters
                    SET ddns_bindings_used = GREATEST(0, ddns_bindings_used - 1),
                        updated_at = now()
                    WHERE tenant_user_id = $1
                    "#,
                )
                .bind(tenant_user_id)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_error)?;
            }
        }

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(true)
    }

    pub async fn list_managed_records(
        &self,
        principal: &AuthPrincipal,
        binding_id: DnsBindingId,
    ) -> CoreResult<Vec<DnsManagedRecordRow>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rows = list_managed_records_in_tx(&mut tx, binding_id).await?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rows)
    }

    pub async fn upsert_managed_record(
        &self,
        principal: &AuthPrincipal,
        input: UpsertManagedRecordInput,
    ) -> CoreResult<DnsManagedRecordRow> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            INSERT INTO dns_managed_records (
                dns_binding_id, tenant_user_id, record_type, fqdn,
                provider_record_id, member_key, expected_value,
                last_known_value, is_managed, sync_state, last_readback_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            ON CONFLICT (dns_binding_id, record_type, member_key) DO UPDATE
            SET fqdn = EXCLUDED.fqdn,
                provider_record_id = COALESCE(EXCLUDED.provider_record_id, dns_managed_records.provider_record_id),
                expected_value = EXCLUDED.expected_value,
                last_known_value = COALESCE(EXCLUDED.last_known_value, dns_managed_records.last_known_value),
                is_managed = EXCLUDED.is_managed,
                sync_state = EXCLUDED.sync_state,
                last_readback_at = COALESCE(EXCLUDED.last_readback_at, dns_managed_records.last_readback_at),
                updated_at = now()
            RETURNING id, dns_binding_id, tenant_user_id, record_type, fqdn,
                      provider_record_id, member_key,
                      host(expected_value) AS expected_value,
                      host(last_known_value) AS last_known_value,
                      is_managed, sync_state, last_readback_at, updated_at
            "#,
        )
        .bind(input.dns_binding_id.0)
        .bind(input.tenant_user_id.0)
        .bind(record_type_to_db(input.record_type))
        .bind(&input.fqdn)
        .bind(input.provider_record_id.as_deref())
        .bind(&input.member_key)
        .bind(input.expected_value.map(IpNet::from))
        .bind(input.last_known_value.map(IpNet::from))
        .bind(input.is_managed)
        .bind(sync_state_to_db(input.sync_state))
        .bind(input.last_readback_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let rec = decode_managed_record_row(&row)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(rec)
    }

    // -------------------------------------------------------------------------
    // Confirmation Token, Idempotency & Audit Helpers (for isolated route tests)
    // -------------------------------------------------------------------------

    pub async fn consume_confirmation_token(
        &self,
        principal: &AuthPrincipal,
        token_sha256: &[u8],
        expected_action_type: &str,
        expected_target_scope_digest: &[u8],
        expected_params_digest: &[u8],
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let row = sqlx::query(
            r#"
            SELECT id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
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
        let scope_digest: Vec<u8> = row.try_get("target_scope_digest").map_err(map_sqlx_error)?;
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
        if action_type != expected_action_type
            || scope_digest.as_slice() != expected_target_scope_digest
            || params_digest.as_slice() != expected_params_digest
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "confirmation token action, scope, or parameter digest mismatch",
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

    pub async fn check_or_start_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        request_digest: &[u8],
    ) -> CoreResult<DnsIdempotencyOutcome> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let existing = sqlx::query(
            r#"
            SELECT request_digest, status, http_status, response_body, expires_at
            FROM idempotency_keys
            WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
            FOR UPDATE
            "#,
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        if let Some(row) = existing {
            let stored_digest: Vec<u8> = row.try_get("request_digest").map_err(map_sqlx_error)?;
            let status: String = row.try_get("status").map_err(map_sqlx_error)?;
            let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(map_sqlx_error)?;

            if expires_at <= Utc::now() {
                sqlx::query(
                    "DELETE FROM idempotency_keys WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3",
                )
                .bind(principal.user_id.0)
                .bind(action_type)
                .bind(idempotency_key)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx_error)?;
            } else {
                if stored_digest.as_slice() != request_digest {
                    return Err(CoreError::new(
                        ErrorCode::IdempotencyKeyConflict,
                        "Idempotency-Key reused with different request parameters",
                    ));
                }
                if status == "terminal" {
                    let http_status: i32 = row.try_get("http_status").map_err(map_sqlx_error)?;
                    let response_body: Value = row
                        .try_get::<Option<Value>, _>("response_body")
                        .map_err(map_sqlx_error)?
                        .unwrap_or_else(|| json!({}));
                    tx.commit().await.map_err(map_sqlx_error)?;
                    return Ok(DnsIdempotencyOutcome::Replay {
                        http_status,
                        response_body,
                    });
                }
                tx.commit().await.map_err(map_sqlx_error)?;
                return Ok(DnsIdempotencyOutcome::InProgress);
            }
        }

        let expires_at = Utc::now() + ChronoDuration::hours(24);
        sqlx::query(
            r#"
            INSERT INTO idempotency_keys (
                actor_user_id, action_type, idempotency_key, request_digest,
                status, expires_at
            )
            VALUES ($1, $2, $3, $4, 'in_progress', $5)
            "#,
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .bind(request_digest)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(DnsIdempotencyOutcome::ProceedNew)
    }

    pub async fn complete_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
        http_status: i32,
        response_body: &Value,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let now = Utc::now();
        let expires_at = now + ChronoDuration::hours(24);
        sqlx::query(
            r#"
            UPDATE idempotency_keys
            SET status = 'terminal',
                http_status = $4,
                response_body = $5,
                terminal_at = $6,
                expires_at = $7
            WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
            "#,
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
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

    pub async fn abort_in_progress_idempotency(
        &self,
        principal: &AuthPrincipal,
        action_type: &str,
        idempotency_key: &str,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        sqlx::query(
            r#"
            DELETE FROM idempotency_keys
            WHERE actor_user_id = $1
              AND action_type = $2
              AND idempotency_key = $3
              AND status = 'in_progress'
            "#,
        )
        .bind(principal.user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(())
    }

    pub async fn append_audit_entry(
        &self,
        principal: &AuthPrincipal,
        entry: &AuditLogEntry,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        sqlx::query(
            r#"
            INSERT INTO audit_logs (
                occurred_at, actor_user_id, beneficiary_user_id,
                auth_identity_type, source_ip, entry_point,
                cloud_account_id, region, instance_id, resource_generation,
                action, before_state, after_state, request_id,
                aws_request_id, job_id, attempt_count, outcome, error_code
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
            "#,
        )
        .bind(entry.occurred_at)
        .bind(entry.actor_user_id.map(|u| u.0))
        .bind(entry.beneficiary_user_id.map(|u| u.0))
        .bind(auth_identity_to_db(entry.auth_identity_type))
        .bind(entry.source_ip.map(IpNet::from))
        .bind(audit_entry_point_to_db(entry.entry_point))
        .bind(entry.cloud_account_id.map(|a| a.0))
        .bind(entry.region.as_deref())
        .bind(entry.instance_id.map(|i| i.0))
        .bind(entry.resource_generation)
        .bind(&entry.action)
        .bind(&entry.before_state)
        .bind(&entry.after_state)
        .bind(entry.request_id.as_deref())
        .bind(entry.aws_request_id.as_deref())
        .bind(entry.job_id.map(|j| j.0))
        .bind(entry.attempt_count)
        .bind(audit_outcome_to_db(entry.outcome))
        .bind(entry.error_code.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;
        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(())
    }
}

// =============================================================================
// Internal transaction helpers & decoders
// =============================================================================

async fn resolve_zone_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    zone_id: Uuid,
) -> CoreResult<Option<DnsZoneRecord>> {
    let prow_list = sqlx::query(
        r#"
        SELECT id, config_json, status
        FROM dns_providers
        WHERE deleted_at IS NULL
        "#,
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    for prow in &prow_list {
        let pid: Uuid = prow.try_get("id").map_err(map_sqlx_error)?;
        let p_status: String = prow.try_get("status").map_err(map_sqlx_error)?;
        let config_json: Value = prow.try_get("config_json").map_err(map_sqlx_error)?;
        for z in extract_authorized_zones(&config_json) {
            if z.id == zone_id {
                if !principal.role.is_super_admin() {
                    if !z.enabled || p_status != "active" {
                        return Ok(None);
                    }
                    let has_grant: Option<Uuid> = sqlx::query_scalar(
                        r#"
                        SELECT id
                        FROM dns_zone_grants
                        WHERE dns_provider_id = $1
                          AND tenant_user_id = $2
                          AND lower(zone_name) = lower($3)
                          AND status = 'active'
                        "#,
                    )
                    .bind(pid)
                    .bind(principal.user_id.0)
                    .bind(&z.zone_name)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(map_sqlx_error)?;
                    if has_grant.is_none() {
                        return Ok(None);
                    }
                }
                return Ok(Some(DnsZoneRecord {
                    id: z.id,
                    provider_id: DnsProviderId(pid),
                    zone_name: z.zone_name,
                    allowed_suffixes: z.allowed_suffixes,
                    max_records: z.max_records,
                    enabled: z.enabled,
                    created_at: z.created_at,
                    updated_at: z.updated_at,
                }));
            }
        }
    }

    let grow = sqlx::query(
        r#"
        SELECT id, dns_provider_id, zone_name, allowed_subdomain_suffixes,
               max_records, status, created_at, updated_at
        FROM dns_zone_grants
        WHERE id = $1
        "#,
    )
    .bind(zone_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    if let Some(row) = grow {
        let pid: Uuid = row.try_get("dns_provider_id").map_err(map_sqlx_error)?;
        let zone_name: String = row.try_get("zone_name").map_err(map_sqlx_error)?;
        let suffixes: Vec<String> = row
            .try_get("allowed_subdomain_suffixes")
            .map_err(map_sqlx_error)?;
        let max_records: i32 = row.try_get("max_records").map_err(map_sqlx_error)?;
        let status_str: String = row.try_get("status").map_err(map_sqlx_error)?;
        let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_sqlx_error)?;
        let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_sqlx_error)?;
        if !principal.role.is_super_admin() && status_str != "active" {
            return Ok(None);
        }
        return Ok(Some(DnsZoneRecord {
            id: zone_id,
            provider_id: DnsProviderId(pid),
            zone_name,
            allowed_suffixes: suffixes,
            max_records: Some(max_records),
            enabled: status_str == "active",
            created_at,
            updated_at,
        }));
    }

    Ok(None)
}

async fn load_instance_snapshot_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
) -> CoreResult<Option<DnsInstanceIpSnapshot>> {
    let row = sqlx::query(
        r#"
        SELECT id, tenant_user_id, cloud_account_id, resource_generation,
               power_state, lifecycle_state, ip_address_type,
               host(public_ipv4) AS public_ipv4,
               ARRAY(SELECT host(x) FROM unnest(ipv6_addresses) AS x) AS ipv6_addresses,
               is_static_ip
        FROM instances
        WHERE id = $1 AND deleted_at IS NULL
        "#,
    )
    .bind(instance_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let Some(row) = row else {
        return Ok(None);
    };
    let Some(tenant_uuid) = row
        .try_get::<Option<Uuid>, _>("tenant_user_id")
        .map_err(map_sqlx_error)?
    else {
        return Ok(None);
    };

    let pub_v4_str: Option<String> = row.try_get("public_ipv4").map_err(map_sqlx_error)?;
    let public_ipv4 = pub_v4_str.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
    let v6_strs: Vec<String> = row.try_get("ipv6_addresses").map_err(map_sqlx_error)?;
    let ipv6_addresses: Vec<IpAddr> = v6_strs
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect();

    Ok(Some(DnsInstanceIpSnapshot {
        instance_id: InstanceId(row.try_get("id").map_err(map_sqlx_error)?),
        tenant_user_id: UserId(tenant_uuid),
        cloud_account_id: AccountId(row.try_get("cloud_account_id").map_err(map_sqlx_error)?),
        resource_generation: row.try_get("resource_generation").map_err(map_sqlx_error)?,
        power_state: parse_power_state(
            &row.try_get::<String, _>("power_state")
                .map_err(map_sqlx_error)?,
        )?,
        lifecycle_state: parse_lifecycle_state(
            &row.try_get::<String, _>("lifecycle_state")
                .map_err(map_sqlx_error)?,
        )?,
        ip_address_type: parse_ip_address_type(
            &row.try_get::<String, _>("ip_address_type")
                .map_err(map_sqlx_error)?,
        )?,
        public_ipv4,
        ipv6_addresses,
        is_static_ip: row.try_get("is_static_ip").map_err(map_sqlx_error)?,
    }))
}

async fn load_binding_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: DnsBindingId,
) -> CoreResult<Option<DnsBindingRecord>> {
    let row = sqlx::query(
        r#"
        SELECT b.id, b.external_id, b.tenant_user_id, b.cloud_account_id, b.instance_id,
               b.resource_generation, b.dns_provider_id, b.dns_zone_grant_id, b.fqdn,
               b.record_mode, b.ttl, b.dns_group, b.proxied, b.naming_template,
               b.sync_on_events, b.withdraw_on_stop_or_delete, b.binding_version,
               b.status, b.last_a_status, b.last_aaaa_status, b.last_api_readback_at,
               b.last_dns_propagated_at, b.conflict_diff, b.last_error,
               b.created_at, b.updated_at,
               g.zone_name, p.config_json
        FROM dns_bindings b
        JOIN dns_zone_grants g ON g.id = b.dns_zone_grant_id
        JOIN dns_providers p ON p.id = b.dns_provider_id
        WHERE b.id = $1 AND b.deleted_at IS NULL
        "#,
    )
    .bind(id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let Some(row) = row else {
        return Ok(None);
    };
    let zone_name: String = row.try_get("zone_name").map_err(map_sqlx_error)?;
    let grant_id: Uuid = row.try_get("dns_zone_grant_id").map_err(map_sqlx_error)?;
    let config_json: Value = row.try_get("config_json").map_err(map_sqlx_error)?;
    let zone_id = find_zone_id_for_name(&config_json, &zone_name).unwrap_or(grant_id);
    Ok(Some(decode_binding_row(&row, zone_id, zone_name)?))
}

async fn list_managed_records_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    binding_id: DnsBindingId,
) -> CoreResult<Vec<DnsManagedRecordRow>> {
    let rows = sqlx::query(
        r#"
        SELECT id, dns_binding_id, tenant_user_id, record_type, fqdn,
               provider_record_id, member_key,
               host(expected_value) AS expected_value,
               host(last_known_value) AS last_known_value,
               is_managed, sync_state, last_readback_at, updated_at
        FROM dns_managed_records
        WHERE dns_binding_id = $1
        ORDER BY record_type ASC, member_key ASC, id ASC
        "#,
    )
    .bind(binding_id.0)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(decode_managed_record_row(&row)?);
    }
    Ok(out)
}

async fn check_unique_record_conflict_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    provider_id: DnsProviderId,
    zone_name: &str,
    record_type: Option<DnsRecordType>,
    fqdn: &str,
    exclude_binding_id: Option<DnsBindingId>,
) -> CoreResult<Option<DnsBindingId>> {
    let existing: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT b.id
        FROM dns_bindings b
        JOIN dns_zone_grants g ON g.id = b.dns_zone_grant_id
        WHERE b.dns_provider_id = $1
          AND lower(g.zone_name) = lower($2)
          AND lower(b.fqdn) = lower($3)
          AND b.deleted_at IS NULL
          AND b.status <> 'withdrawn'
          AND ($4::uuid IS NULL OR b.id <> $4)
          AND (
              $5::text IS NULL
              OR b.record_mode = 'dualstack'
              OR ($5 = 'A' AND b.record_mode = 'a_only')
              OR ($5 = 'AAAA' AND b.record_mode = 'aaaa_only')
          )
        LIMIT 1
        "#,
    )
    .bind(provider_id.0)
    .bind(zone_name)
    .bind(fqdn)
    .bind(exclude_binding_id.map(|b| b.0))
    .bind(record_type.map(record_type_to_db))
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_error)?;

    if let Some(id) = existing {
        return Ok(Some(DnsBindingId(id)));
    }

    if let Some(rt) = record_type {
        let rec_binding: Option<Uuid> = sqlx::query_scalar(
            r#"
            SELECT r.dns_binding_id
            FROM dns_managed_records r
            JOIN dns_bindings b ON b.id = r.dns_binding_id
            JOIN dns_zone_grants g ON g.id = b.dns_zone_grant_id
            WHERE b.dns_provider_id = $1
              AND lower(g.zone_name) = lower($2)
              AND r.record_type = $3
              AND lower(r.fqdn) = lower($4)
              AND b.deleted_at IS NULL
              AND r.sync_state <> 'withdrawn'
              AND ($5::uuid IS NULL OR b.id <> $5)
            LIMIT 1
            "#,
        )
        .bind(provider_id.0)
        .bind(zone_name)
        .bind(record_type_to_db(rt))
        .bind(fqdn)
        .bind(exclude_binding_id.map(|b| b.0))
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_error)?;
        return Ok(rec_binding.map(DnsBindingId));
    }

    Ok(None)
}

fn build_provider_config_json(
    endpoint_url: Option<&str>,
    masked_config: &BTreeMap<String, String>,
    extra_config: Option<&Value>,
    authorized_zones: &[DnsZoneConfigEntry],
    last_test_ok: Option<bool>,
) -> Value {
    let mut obj = match extra_config {
        Some(Value::Object(map)) => map.clone(),
        _ => serde_json::Map::new(),
    };
    if let Some(url) = endpoint_url {
        obj.insert("endpoint_url".to_string(), json!(url));
    } else {
        obj.remove("endpoint_url");
    }
    obj.insert("masked_config".to_string(), json!(masked_config));
    obj.insert("authorized_zones".to_string(), json!(authorized_zones));
    if let Some(ok) = last_test_ok {
        obj.insert("last_test_ok".to_string(), json!(ok));
    }
    Value::Object(obj)
}

fn extract_authorized_zones(config_json: &Value) -> Vec<DnsZoneConfigEntry> {
    config_json
        .get("authorized_zones")
        .and_then(|v| serde_json::from_value::<Vec<DnsZoneConfigEntry>>(v.clone()).ok())
        .unwrap_or_default()
}

fn set_authorized_zones(config_json: &mut Value, zones: &[DnsZoneConfigEntry]) {
    if let Some(obj) = config_json.as_object_mut() {
        obj.insert("authorized_zones".to_string(), json!(zones));
    } else {
        *config_json = json!({ "authorized_zones": zones });
    }
}

fn find_zone_id_for_name(config_json: &Value, zone_name: &str) -> Option<Uuid> {
    extract_authorized_zones(config_json)
        .into_iter()
        .find(|z| z.zone_name.eq_ignore_ascii_case(zone_name))
        .map(|z| z.id)
}

fn normalize_zone_name(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.contains('*') || !trimmed.contains('.')
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid DNS zone name: '{raw}'"),
        )
        .with_detail("zone_name", "invalid DNS zone name"));
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid DNS zone label in '{raw}'"),
            )
            .with_detail("zone_name", "invalid DNS label"));
        }
    }
    Ok(trimmed)
}

fn normalize_suffix_list(suffixes: &[String]) -> Vec<String> {
    suffixes
        .iter()
        .map(|s| s.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_offset_cursor(cursor: Option<&str>) -> CoreResult<i64> {
    match cursor {
        None => Ok(0),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(0);
            }
            let val = trimmed.parse::<i64>().map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")
                    .with_detail("cursor", "invalid cursor")
            })?;
            if val < 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "invalid pagination cursor",
                )
                .with_detail("cursor", "negative cursor"));
            }
            Ok(val)
        }
    }
}

fn decode_provider_row(row: &sqlx::postgres::PgRow) -> CoreResult<DnsProviderRecord> {
    let config_json: Value = row.try_get("config_json").map_err(map_sqlx_error)?;
    let endpoint_url = config_json
        .get("endpoint_url")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let masked_config = config_json
        .get("masked_config")
        .and_then(|v| serde_json::from_value::<BTreeMap<String, String>>(v.clone()).ok())
        .unwrap_or_default();
    let last_test_ok = config_json.get("last_test_ok").and_then(|v| v.as_bool());

    Ok(DnsProviderRecord {
        id: DnsProviderId(row.try_get("id").map_err(map_sqlx_error)?),
        external_id: row.try_get("external_id").map_err(map_sqlx_error)?,
        owner_user_id: row
            .try_get::<Option<Uuid>, _>("owner_user_id")
            .map_err(map_sqlx_error)?
            .map(UserId),
        is_admin_managed: row.try_get("is_admin_managed").map_err(map_sqlx_error)?,
        provider_type: parse_provider_kind(
            &row.try_get::<String, _>("provider_type")
                .map_err(map_sqlx_error)?,
        )?,
        name: row.try_get("name").map_err(map_sqlx_error)?,
        status: row.try_get("status").map_err(map_sqlx_error)?,
        endpoint_url,
        masked_config,
        config_json,
        last_verified_at: row.try_get("last_verified_at").map_err(map_sqlx_error)?,
        last_test_ok,
        last_error: row.try_get("last_error").map_err(map_sqlx_error)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_error)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_error)?,
    })
}

fn decode_provider_secret_row(row: &sqlx::postgres::PgRow) -> CoreResult<DnsProviderSecretRecord> {
    let provider = decode_provider_row(row)?;
    let encrypted_secrets = EncryptedPayload {
        key_version: row.try_get("key_version").map_err(map_sqlx_error)?,
        nonce: row.try_get("nonce").map_err(map_sqlx_error)?,
        ciphertext: row.try_get("encrypted_secrets").map_err(map_sqlx_error)?,
    };
    Ok(DnsProviderSecretRecord {
        provider,
        encrypted_secrets,
    })
}

fn decode_zone_grant_row(
    row: &sqlx::postgres::PgRow,
    zone_id: Uuid,
) -> CoreResult<DnsZoneGrantRecord> {
    Ok(DnsZoneGrantRecord {
        id: DnsZoneGrantId(row.try_get("id").map_err(map_sqlx_error)?),
        zone_id,
        dns_provider_id: DnsProviderId(row.try_get("dns_provider_id").map_err(map_sqlx_error)?),
        tenant_user_id: UserId(row.try_get("tenant_user_id").map_err(map_sqlx_error)?),
        zone_name: row.try_get("zone_name").map_err(map_sqlx_error)?,
        allowed_subdomain_suffixes: row
            .try_get("allowed_subdomain_suffixes")
            .map_err(map_sqlx_error)?,
        max_records: row.try_get("max_records").map_err(map_sqlx_error)?,
        allowed_operations: row.try_get("allowed_operations").map_err(map_sqlx_error)?,
        status: parse_grant_status(&row.try_get::<String, _>("status").map_err(map_sqlx_error)?)?,
        grant_version: row.try_get("grant_version").map_err(map_sqlx_error)?,
        granted_by_user_id: UserId(row.try_get("granted_by_user_id").map_err(map_sqlx_error)?),
        created_at: row.try_get("created_at").map_err(map_sqlx_error)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_error)?,
    })
}

fn decode_binding_row(
    row: &sqlx::postgres::PgRow,
    zone_id: Uuid,
    zone_name: String,
) -> CoreResult<DnsBindingRecord> {
    let status =
        parse_binding_status(&row.try_get::<String, _>("status").map_err(map_sqlx_error)?)?;
    let last_a_status: Option<String> = row.try_get("last_a_status").map_err(map_sqlx_error)?;
    let last_aaaa_status: Option<String> =
        row.try_get("last_aaaa_status").map_err(map_sqlx_error)?;
    let last_api_readback_at: Option<DateTime<Utc>> = row
        .try_get("last_api_readback_at")
        .map_err(map_sqlx_error)?;
    let last_dns_propagated_at: Option<DateTime<Utc>> = row
        .try_get("last_dns_propagated_at")
        .map_err(map_sqlx_error)?;

    let propagation_status = if last_dns_propagated_at.is_some() {
        DnsPropagationStatus::Verified
    } else if matches!(
        status,
        DnsBindingStatus::Error | DnsBindingStatus::PartialFailure
    ) && last_api_readback_at.is_none()
    {
        DnsPropagationStatus::WriteFailed
    } else if last_api_readback_at.is_some() {
        DnsPropagationStatus::WaitingCache
    } else {
        DnsPropagationStatus::Unknown
    };

    Ok(DnsBindingRecord {
        id: DnsBindingId(row.try_get("id").map_err(map_sqlx_error)?),
        external_id: row.try_get("external_id").map_err(map_sqlx_error)?,
        tenant_user_id: UserId(row.try_get("tenant_user_id").map_err(map_sqlx_error)?),
        cloud_account_id: AccountId(row.try_get("cloud_account_id").map_err(map_sqlx_error)?),
        instance_id: InstanceId(row.try_get("instance_id").map_err(map_sqlx_error)?),
        resource_generation: row.try_get("resource_generation").map_err(map_sqlx_error)?,
        dns_provider_id: DnsProviderId(row.try_get("dns_provider_id").map_err(map_sqlx_error)?),
        dns_zone_grant_id: DnsZoneGrantId(
            row.try_get("dns_zone_grant_id").map_err(map_sqlx_error)?,
        ),
        zone_id,
        zone_name,
        fqdn: row.try_get("fqdn").map_err(map_sqlx_error)?,
        record_mode: parse_record_mode(
            &row.try_get::<String, _>("record_mode")
                .map_err(map_sqlx_error)?,
        )?,
        ttl: row.try_get("ttl").map_err(map_sqlx_error)?,
        dns_group: row.try_get("dns_group").map_err(map_sqlx_error)?,
        proxied: row.try_get("proxied").map_err(map_sqlx_error)?,
        naming_template: row.try_get("naming_template").map_err(map_sqlx_error)?,
        sync_on_events: row.try_get("sync_on_events").map_err(map_sqlx_error)?,
        withdraw_on_stop_or_delete: row
            .try_get("withdraw_on_stop_or_delete")
            .map_err(map_sqlx_error)?,
        binding_version: row.try_get("binding_version").map_err(map_sqlx_error)?,
        status,
        last_a_status,
        last_aaaa_status,
        last_api_readback_at,
        last_dns_propagated_at,
        propagation_status,
        conflict_diff: row.try_get("conflict_diff").map_err(map_sqlx_error)?,
        last_error: row.try_get("last_error").map_err(map_sqlx_error)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_error)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_error)?,
    })
}

fn decode_managed_record_row(row: &sqlx::postgres::PgRow) -> CoreResult<DnsManagedRecordRow> {
    let exp_str: Option<String> = row.try_get("expected_value").map_err(map_sqlx_error)?;
    let last_str: Option<String> = row.try_get("last_known_value").map_err(map_sqlx_error)?;
    Ok(DnsManagedRecordRow {
        id: row.try_get("id").map_err(map_sqlx_error)?,
        dns_binding_id: DnsBindingId(row.try_get("dns_binding_id").map_err(map_sqlx_error)?),
        tenant_user_id: UserId(row.try_get("tenant_user_id").map_err(map_sqlx_error)?),
        record_type: parse_record_type(
            &row.try_get::<String, _>("record_type")
                .map_err(map_sqlx_error)?,
        )?,
        fqdn: row.try_get("fqdn").map_err(map_sqlx_error)?,
        provider_record_id: row.try_get("provider_record_id").map_err(map_sqlx_error)?,
        member_key: row.try_get("member_key").map_err(map_sqlx_error)?,
        expected_value: exp_str.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
        last_known_value: last_str.as_deref().and_then(|s| s.parse::<IpAddr>().ok()),
        is_managed: row.try_get("is_managed").map_err(map_sqlx_error)?,
        sync_state: parse_sync_state(
            &row.try_get::<String, _>("sync_state")
                .map_err(map_sqlx_error)?,
        )?,
        last_readback_at: row.try_get("last_readback_at").map_err(map_sqlx_error)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_error)?,
    })
}

fn provider_kind_to_db(kind: DnsProviderKind) -> &'static str {
    match kind {
        DnsProviderKind::Cloudflare => "cloudflare",
        DnsProviderKind::Route53 => "route53",
        DnsProviderKind::Alidns => "alidns",
        DnsProviderKind::Dnspod => "dnspod",
        DnsProviderKind::CustomWebhook => "custom_webhook",
    }
}

fn parse_provider_kind(raw: &str) -> CoreResult<DnsProviderKind> {
    match raw {
        "cloudflare" => Ok(DnsProviderKind::Cloudflare),
        "route53" => Ok(DnsProviderKind::Route53),
        "alidns" => Ok(DnsProviderKind::Alidns),
        "dnspod" => Ok(DnsProviderKind::Dnspod),
        "custom_webhook" => Ok(DnsProviderKind::CustomWebhook),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown dns provider type: {other}"),
        )),
    }
}

fn grant_status_to_db(status: GrantStatus) -> &'static str {
    match status {
        GrantStatus::Active => "active",
        GrantStatus::Revoked => "revoked",
        GrantStatus::Frozen => "frozen",
    }
}

fn parse_grant_status(raw: &str) -> CoreResult<GrantStatus> {
    match raw {
        "active" => Ok(GrantStatus::Active),
        "revoked" => Ok(GrantStatus::Revoked),
        "frozen" => Ok(GrantStatus::Frozen),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown dns grant status: {other}"),
        )),
    }
}

fn record_mode_to_db(mode: DnsRecordMode) -> &'static str {
    match mode {
        DnsRecordMode::AOnly => "a_only",
        DnsRecordMode::AaaaOnly => "aaaa_only",
        DnsRecordMode::Dualstack => "dualstack",
    }
}

fn parse_record_mode(raw: &str) -> CoreResult<DnsRecordMode> {
    match raw {
        "a_only" => Ok(DnsRecordMode::AOnly),
        "aaaa_only" => Ok(DnsRecordMode::AaaaOnly),
        "dualstack" => Ok(DnsRecordMode::Dualstack),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown dns record mode: {other}"),
        )),
    }
}

fn binding_status_to_db(status: DnsBindingStatus) -> &'static str {
    match status {
        DnsBindingStatus::Active => "active",
        DnsBindingStatus::Synced => "synced",
        DnsBindingStatus::PartialFailure => "partial_failure",
        DnsBindingStatus::Conflict => "conflict",
        DnsBindingStatus::Syncing => "syncing",
        DnsBindingStatus::Withdrawn => "withdrawn",
        DnsBindingStatus::Error => "error",
    }
}

fn parse_binding_status(raw: &str) -> CoreResult<DnsBindingStatus> {
    match raw {
        "active" => Ok(DnsBindingStatus::Active),
        "synced" => Ok(DnsBindingStatus::Synced),
        "partial_failure" => Ok(DnsBindingStatus::PartialFailure),
        "conflict" => Ok(DnsBindingStatus::Conflict),
        "syncing" => Ok(DnsBindingStatus::Syncing),
        "withdrawn" => Ok(DnsBindingStatus::Withdrawn),
        "error" => Ok(DnsBindingStatus::Error),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown dns binding status: {other}"),
        )),
    }
}

fn record_type_to_db(rt: DnsRecordType) -> &'static str {
    match rt {
        DnsRecordType::A => "A",
        DnsRecordType::AAAA => "AAAA",
    }
}

fn parse_record_type(raw: &str) -> CoreResult<DnsRecordType> {
    match raw {
        "A" => Ok(DnsRecordType::A),
        "AAAA" => Ok(DnsRecordType::AAAA),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown dns record type: {other}"),
        )),
    }
}

fn sync_state_to_db(state: DnsSyncState) -> &'static str {
    match state {
        DnsSyncState::Pending => "pending",
        DnsSyncState::Synced => "synced",
        DnsSyncState::ConflictExternal => "conflict_external",
        DnsSyncState::Withdrawn => "withdrawn",
        DnsSyncState::Failed => "failed",
    }
}

fn parse_sync_state(raw: &str) -> CoreResult<DnsSyncState> {
    match raw {
        "pending" => Ok(DnsSyncState::Pending),
        "synced" => Ok(DnsSyncState::Synced),
        "conflict_external" => Ok(DnsSyncState::ConflictExternal),
        "withdrawn" => Ok(DnsSyncState::Withdrawn),
        "failed" => Ok(DnsSyncState::Failed),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown dns sync state: {other}"),
        )),
    }
}

fn parse_power_state(raw: &str) -> CoreResult<InstancePowerState> {
    match raw {
        "pending" => Ok(InstancePowerState::Pending),
        "running" => Ok(InstancePowerState::Running),
        "stopping" => Ok(InstancePowerState::Stopping),
        "stopped" => Ok(InstancePowerState::Stopped),
        "rebooting" => Ok(InstancePowerState::Rebooting),
        "deleting" => Ok(InstancePowerState::Deleting),
        "deleted" => Ok(InstancePowerState::Deleted),
        "unmonitored" => Ok(InstancePowerState::Unmonitored),
        _ => Ok(InstancePowerState::Unknown),
    }
}

fn parse_lifecycle_state(raw: &str) -> CoreResult<InstanceLifecycleState> {
    match raw {
        "creating" => Ok(InstanceLifecycleState::Creating),
        "active" => Ok(InstanceLifecycleState::Active),
        "unmonitored" => Ok(InstanceLifecycleState::Unmonitored),
        "suspected_missing" => Ok(InstanceLifecycleState::SuspectedMissing),
        "deleting" => Ok(InstanceLifecycleState::Deleting),
        "deleted" => Ok(InstanceLifecycleState::Deleted),
        "transferring" => Ok(InstanceLifecycleState::Transferring),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown lifecycle state: {other}"),
        )),
    }
}

fn parse_ip_address_type(raw: &str) -> CoreResult<IpAddressType> {
    match raw {
        "dualstack" => Ok(IpAddressType::Dualstack),
        "ipv4" => Ok(IpAddressType::Ipv4),
        "ipv6" => Ok(IpAddressType::Ipv6),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ip address type: {other}"),
        )),
    }
}

fn auth_identity_to_db(id_type: AuthIdentityType) -> &'static str {
    match id_type {
        AuthIdentityType::Session => "session",
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "system",
    }
}

fn audit_entry_point_to_db(ep: AuditEntryPoint) -> &'static str {
    match ep {
        AuditEntryPoint::Ui => "ui",
        AuditEntryPoint::ApiToken => "api_token",
        AuditEntryPoint::Scheduler => "scheduler",
        AuditEntryPoint::Worker => "worker",
        AuditEntryPoint::Cli => "cli",
    }
}

fn audit_outcome_to_db(outcome: cp_core::AuditOutcome) -> &'static str {
    match outcome {
        cp_core::AuditOutcome::Intent => "intent",
        cp_core::AuditOutcome::Succeeded => "succeeded",
        cp_core::AuditOutcome::Failed => "failed",
        cp_core::AuditOutcome::Denied => "denied",
        cp_core::AuditOutcome::Cancelled => "cancelled",
        cp_core::AuditOutcome::UnknownOutcome => "unknown_outcome",
    }
}

fn map_dns_binding_insert_error(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(db_err) = &err {
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                "active DNS binding already exists for this FQDN on the provider",
            )
            .with_detail("fqdn", "DNS_CONFLICT_DETECTED");
        }
    }
    map_sqlx_error(err)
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
            Some("23503") => {
                return CoreError::new(ErrorCode::NotFound, "referenced resource does not exist");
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
    tracing::error!(error = %err, "D10Repo database error");
    CoreError::new(ErrorCode::DatabaseError, "database operation failed")
}
