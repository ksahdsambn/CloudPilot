//! Task D01: Launch templates CRUD (`Forced RLS`), catalog queries,
//! instance creation pre-reservation batches/plans, and post-create persistence.

use crate::db::{begin_rls_tx, begin_worker_tx, DbContext};
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthPrincipal, AwsAccountId, BatchId, CoreError, CoreResult, Currency, ErrorCode,
    InstanceId, InstanceLifecycleState, InstancePlatform, InstancePowerState, IpAddressType, JobId,
    LightsailBlueprintInfo, LightsailBundleInfo, Money, PageRequest, PaginationMeta,
    QuotaReservationId, SnapshotId, SortDir, UserAccountGrant, UserId, UserQuota, UserQuotaCounter,
};
use ipnet::IpNet;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, QueryBuilder, Row, Transaction};
use std::collections::BTreeMap;
use std::net::IpAddr;
use uuid::Uuid;

fn map_db_err(context: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        let code = db_err.code().unwrap_or_default();
        if code == "42501" {
            return CoreError::new(
                ErrorCode::Forbidden,
                format!("{context}: permission denied by database policy"),
            );
        }
        if code == "23505" {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                format!("{context}: resource conflict ({})", db_err.message()),
            );
        }
        if code == "23503" || code == "23514" {
            return CoreError::new(
                ErrorCode::ValidationError,
                format!("{context}: constraint violation ({})", db_err.message()),
            );
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}

fn platform_to_db(p: InstancePlatform) -> &'static str {
    match p {
        InstancePlatform::Linux => "linux",
        InstancePlatform::Windows => "windows",
    }
}

fn platform_from_db(raw: &str) -> CoreResult<InstancePlatform> {
    match raw {
        "linux" => Ok(InstancePlatform::Linux),
        "windows" => Ok(InstancePlatform::Windows),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown platform in db: {other}"),
        )),
    }
}

fn ip_type_to_db(ip: IpAddressType) -> &'static str {
    match ip {
        IpAddressType::Dualstack => "dualstack",
        IpAddressType::Ipv4 => "ipv4",
        IpAddressType::Ipv6 => "ipv6",
    }
}

fn ip_type_from_db(raw: &str) -> CoreResult<IpAddressType> {
    match raw {
        "dualstack" => Ok(IpAddressType::Dualstack),
        "ipv4" => Ok(IpAddressType::Ipv4),
        "ipv6" => Ok(IpAddressType::Ipv6),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ip_address_type in db: {other}"),
        )),
    }
}

fn power_state_to_db(s: InstancePowerState) -> &'static str {
    match s {
        InstancePowerState::Pending => "pending",
        InstancePowerState::Running => "running",
        InstancePowerState::Stopping => "stopping",
        InstancePowerState::Stopped => "stopped",
        InstancePowerState::Rebooting => "rebooting",
        InstancePowerState::Deleting => "deleting",
        InstancePowerState::Deleted => "deleted",
        InstancePowerState::Unmonitored => "unmonitored",
        InstancePowerState::Unknown => "unknown",
    }
}

fn lifecycle_state_to_db(s: InstanceLifecycleState) -> &'static str {
    match s {
        InstanceLifecycleState::Creating => "creating",
        InstanceLifecycleState::Active => "active",
        InstanceLifecycleState::Unmonitored => "unmonitored",
        InstanceLifecycleState::SuspectedMissing | InstanceLifecycleState::ArchivedMissing => {
            "suspected_missing"
        }
        InstanceLifecycleState::Deleting => "deleting",
        InstanceLifecycleState::Deleted => "deleted",
        InstanceLifecycleState::Transferring => "transferring",
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CatalogBundleRecord {
    pub region: String,
    pub bundle_id: String,
    pub equivalence_group_key: Option<String>,
    pub name: String,
    pub cpu_count: i32,
    pub ram_size_gb: f64,
    pub disk_size_gb: i32,
    pub monthly_transfer_bytes: Option<i64>,
    pub price_amount: Option<Decimal>,
    pub currency: Currency,
    pub price_source: String,
    pub supported_platforms: Vec<InstancePlatform>,
    pub is_active: bool,
    pub fetched_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CatalogBlueprintRecord {
    pub region: String,
    pub blueprint_id: String,
    pub name: String,
    pub platform: InstancePlatform,
    pub blueprint_type: String,
    pub min_power: i32,
    pub is_active: bool,
    pub fetched_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedScriptBlob {
    pub ciphertext: Vec<u8>,
    pub key_version: i32,
    pub nonce: Vec<u8>,
    pub sha256: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchTemplateRecord {
    pub id: Uuid,
    pub external_id: Uuid,
    pub tenant_user_id: UserId,
    pub cloud_account_id: Option<AccountId>,
    pub name: String,
    pub description: String,
    pub is_admin_shared: bool,
    pub region: String,
    pub platform: InstancePlatform,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub network_type: IpAddressType,
    pub config_json: Value,
    pub encrypted_startup_script: Option<Vec<u8>>,
    pub script_key_version: Option<i32>,
    pub script_nonce: Option<Vec<u8>>,
    pub script_sha256: Option<Vec<u8>>,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl LaunchTemplateRecord {
    #[must_use]
    pub fn authorized_user_ids(&self) -> Vec<UserId> {
        self.config_json
            .get("authorized_user_ids")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .filter_map(|s| Uuid::parse_str(s).ok())
                    .map(UserId)
                    .collect()
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub fn firewall_template_id(&self) -> Option<Uuid> {
        self.config_json
            .get("firewall_template_id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
    }

    #[must_use]
    pub fn is_visible_to(&self, principal: &AuthPrincipal) -> bool {
        if principal.role.is_super_admin() || self.tenant_user_id == principal.user_id {
            return true;
        }
        if !self.is_admin_shared {
            return false;
        }
        let authorized = self.authorized_user_ids();
        authorized.is_empty() || authorized.contains(&principal.user_id)
    }
}

#[derive(Clone, Debug)]
pub struct CreateTemplateRepoInput {
    pub id: Uuid,
    pub cloud_account_id: Option<AccountId>,
    pub name: String,
    pub description: String,
    pub is_admin_shared: bool,
    pub region: String,
    pub platform: InstancePlatform,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub network_type: IpAddressType,
    pub config_json: Value,
    pub script: Option<EncryptedScriptBlob>,
}

#[derive(Clone, Debug)]
pub struct UpdateTemplateRepoInput {
    pub cloud_account_id: Option<AccountId>,
    pub name: String,
    pub description: String,
    pub is_admin_shared: Option<bool>,
    pub region: String,
    pub platform: InstancePlatform,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub network_type: IpAddressType,
    pub config_json: Value,
    /// `None` = keep existing script, `Some(None)` = clear script, `Some(Some(blob))` = replace.
    pub script: Option<Option<EncryptedScriptBlob>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceQuotaRecord {
    pub quota_code: String,
    pub quota_name: String,
    pub limit_value: Option<f64>,
    pub used_value: Option<f64>,
    pub is_unknown: bool,
    pub fetched_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct CreatePreflightSnapshot {
    pub account_exists: bool,
    pub account_enabled: bool,
    pub aws_account_id: Option<AwsAccountId>,
    pub account_alias: Option<String>,
    pub active_credential_id: Option<Uuid>,
    pub grant: Option<UserAccountGrant>,
    pub quota: Option<UserQuota>,
    pub counter: Option<UserQuotaCounter>,
    pub availability_zones: Vec<String>,
    pub service_quotas: Vec<ServiceQuotaRecord>,
    pub bundle: Option<CatalogBundleRecord>,
    pub blueprint: Option<CatalogBlueprintRecord>,
    pub traffic_create_blocked: bool,
    pub traffic_block_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshKeyCreateLookup {
    pub id: Uuid,
    pub cloud_key_name: String,
    pub key_name: String,
    pub fingerprint: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallRuleSpec {
    pub protocol: String,
    pub from_port: i32,
    pub to_port: i32,
    pub cidrs: Vec<String>,
    pub cidr_list_aliases: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreationBatchRecord {
    pub id: BatchId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub requested_count: i32,
    pub template_id: Option<Uuid>,
    pub quota_reservation_id: Option<QuotaReservationId>,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreationPlanRecord {
    pub id: Uuid,
    pub batch_id: BatchId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub sequence_no: i32,
    pub cloud_name: String,
    pub display_alias: String,
    pub managed_tags: Value,
    pub instance_id: Option<InstanceId>,
    pub cloud_operation_id: Option<String>,
    pub step_state: String,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreationBatchDetail {
    pub batch: CreationBatchRecord,
    pub plans: Vec<CreationPlanRecord>,
}

#[derive(Clone, Debug)]
pub struct NewCreationPlanInput {
    pub id: Uuid,
    pub sequence_no: i32,
    pub cloud_name: String,
    pub display_alias: String,
    pub managed_tags: Value,
}

#[derive(Clone, Debug)]
pub struct NewCreationBatchInput {
    pub batch_id: BatchId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub requested_count: i32,
    pub template_id: Option<Uuid>,
    pub quota_reservation_id: Option<QuotaReservationId>,
    pub plans: Vec<NewCreationPlanInput>,
}

#[derive(Clone, Debug)]
pub struct PersistCreatedInstanceInput {
    pub plan_id: Uuid,
    pub batch_id: BatchId,
    pub actor_user_id: UserId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub region: String,
    pub availability_zone: String,
    pub cloud_name: String,
    pub display_alias: String,
    pub arn: Option<String>,
    pub cloud_created_at: Option<DateTime<Utc>>,
    pub platform: InstancePlatform,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub equivalence_group_key: Option<String>,
    pub power_state: InstancePowerState,
    pub ip_address_type: IpAddressType,
    pub public_ipv4: Option<IpAddr>,
    pub private_ipv4: Option<IpAddr>,
    pub ipv6_addresses: Vec<IpAddr>,
    pub is_static_ip: bool,
    pub static_ip_name: Option<String>,
    pub destroy_protected: bool,
    pub tags: BTreeMap<String, String>,
    pub cloud_operation_id: Option<String>,
    pub firewall_rules: Vec<FirewallRuleSpec>,
    pub step_state: String,
}

#[derive(Clone, Debug)]
pub struct PersistProvisionedInstanceInput {
    pub actor_user_id: UserId,
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub region: String,
    pub availability_zone: String,
    pub cloud_name: String,
    pub display_alias: String,
    pub arn: Option<String>,
    pub cloud_created_at: Option<DateTime<Utc>>,
    pub platform: InstancePlatform,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub equivalence_group_key: Option<String>,
    pub power_state: InstancePowerState,
    pub ip_address_type: IpAddressType,
    pub public_ipv4: Option<IpAddr>,
    pub private_ipv4: Option<IpAddr>,
    pub ipv6_addresses: Vec<IpAddr>,
    pub is_static_ip: bool,
    pub static_ip_name: Option<String>,
    pub destroy_protected: bool,
    pub tags: BTreeMap<String, String>,
    pub job_id: Option<JobId>,
    pub restored_from_snapshot_id: Option<SnapshotId>,
    pub ownership_reason: String,
}

#[derive(Clone, Debug)]
pub struct D01Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D01Repo {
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

    /// List catalog bundles under the caller's forced-RLS transaction.
    /// When `account_id` is supplied by a non-admin caller, verifies an active account grant
    /// (returning `Forbidden` consistently with C02).
    pub async fn list_catalog_bundles(
        &self,
        principal: &AuthPrincipal,
        account_id: Option<AccountId>,
        region: Option<&str>,
        platform: Option<InstancePlatform>,
    ) -> CoreResult<Vec<CatalogBundleRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let mut region_filter = region.map(str::trim).filter(|s| !s.is_empty());
        let mut allowed_regions: Option<Vec<String>> = None;
        let mut allowed_bundles: Option<Vec<String>> = None;

        if let Some(acc_id) = account_id {
            if !principal.role.is_super_admin() {
                let grant = load_active_grant_in_tx(&mut tx, principal.user_id, acc_id).await?;
                let Some(grant) = grant else {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        "No active account grant for requested cloud account",
                    ));
                };
                allowed_regions = grant.allowed_regions;
                allowed_bundles = grant.allowed_bundles;
            }
        }

        if !principal.role.is_super_admin() {
            if let Some(quota) = load_user_quota_in_tx(&mut tx, principal.user_id).await? {
                allowed_regions = intersect_allowlists(allowed_regions, quota.allowed_regions);
                allowed_bundles = intersect_allowlists(allowed_bundles, quota.allowed_bundles);
            }
        }

        if let (Some(reg), Some(ref allowed)) = (region_filter, &allowed_regions) {
            if !allowed.iter().any(|r| r == "*" || r == reg) {
                region_filter = Some("__unauthorized_region__");
            }
        }

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT region, bundle_id, equivalence_group_key, name, cpu_count, \
                    ram_size_gb::float8 AS ram_size_gb, disk_size_gb, monthly_transfer_bytes, \
                    price_amount, currency::text AS currency_text, price_source, \
                    supported_platforms, is_active, fetched_at \
             FROM lightsail_catalog_bundles \
             WHERE is_active = true",
        );

        if let Some(reg) = region_filter {
            qb.push(" AND region = ").push_bind(reg);
        }
        if let Some(plat) = platform {
            qb.push(" AND ")
                .push_bind(platform_to_db(plat))
                .push(" = ANY(supported_platforms)");
        }
        if let Some(ref regions) = allowed_regions {
            if !regions.iter().any(|r| r == "*") {
                qb.push(" AND region = ANY(").push_bind(regions).push(")");
            }
        }
        if let Some(ref bundles) = allowed_bundles {
            if !bundles.iter().any(|b| b == "*") {
                qb.push(" AND bundle_id = ANY(")
                    .push_bind(bundles)
                    .push(")");
            }
        }
        qb.push(" ORDER BY region ASC, COALESCE(price_amount, 999999999) ASC, bundle_id ASC");

        let rows = qb
            .build()
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list lightsail_catalog_bundles", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            items.push(decode_bundle_row(&row)?);
        }
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_catalog_bundles", e))?;
        Ok(items)
    }

    pub async fn list_catalog_blueprints(
        &self,
        principal: &AuthPrincipal,
        account_id: Option<AccountId>,
        region: Option<&str>,
        platform: Option<InstancePlatform>,
    ) -> CoreResult<Vec<CatalogBlueprintRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let mut allowed_blueprints: Option<Vec<String>> = None;
        if let Some(acc_id) = account_id {
            if !principal.role.is_super_admin() {
                let grant = load_active_grant_in_tx(&mut tx, principal.user_id, acc_id).await?;
                let Some(grant) = grant else {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        "No active account grant for requested cloud account",
                    ));
                };
                allowed_blueprints = grant.allowed_blueprints;
            }
        }

        if !principal.role.is_super_admin() {
            if let Some(quota) = load_user_quota_in_tx(&mut tx, principal.user_id).await? {
                allowed_blueprints =
                    intersect_allowlists(allowed_blueprints, quota.allowed_blueprints);
            }
        }

        let region_clean = region.map(str::trim).filter(|s| !s.is_empty());

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT DISTINCT ON (blueprint_id) \
                    region, blueprint_id, name, platform, blueprint_type, min_power, is_active, fetched_at \
             FROM lightsail_catalog_blueprints \
             WHERE is_active = true",
        );

        if let Some(reg) = region_clean {
            qb.push(" AND region = ").push_bind(reg);
        }
        if let Some(plat) = platform {
            qb.push(" AND platform = ").push_bind(platform_to_db(plat));
        }
        if let Some(ref bps) = allowed_blueprints {
            if !bps.iter().any(|b| b == "*") {
                qb.push(" AND blueprint_id = ANY(").push_bind(bps).push(")");
            }
        }
        qb.push(" ORDER BY blueprint_id ASC, fetched_at DESC");

        let rows = qb
            .build()
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list lightsail_catalog_blueprints", e))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            items.push(decode_blueprint_row(&row)?);
        }
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_catalog_blueprints", e))?;
        Ok(items)
    }

    pub async fn upsert_catalog_from_lightsail(
        &self,
        region: &str,
        bundles: &[LightsailBundleInfo],
        blueprints: &[LightsailBlueprintInfo],
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let Some(sys_pool) = &self.system_pool else {
            return Ok(());
        };
        let mut tx = begin_worker_tx(sys_pool).await?;

        for b in bundles {
            let platforms: Vec<String> = b
                .supported_platforms
                .iter()
                .map(|p| normalize_platform_str(p))
                .collect();
            let transfer_bytes = if b.transfer_per_month_gb >= 0 {
                Some(i64::from(b.transfer_per_month_gb) * 1024 * 1024 * 1024)
            } else {
                None
            };
            let price_dec = Decimal::from_f64_retain(b.price_usd);
            let ram_dec =
                Decimal::from_f64_retain(b.ram_size_gb).unwrap_or_else(|| Decimal::new(1, 0));

            sqlx::query(
                "INSERT INTO lightsail_catalog_bundles (
                    region, bundle_id, name, cpu_count, ram_size_gb, disk_size_gb,
                    monthly_transfer_bytes, price_amount, currency, price_source,
                    supported_platforms, is_active, fetched_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'USD', 'aws_catalog', $9, $10, $11)
                 ON CONFLICT (region, bundle_id) DO UPDATE SET
                    name = EXCLUDED.name,
                    cpu_count = EXCLUDED.cpu_count,
                    ram_size_gb = EXCLUDED.ram_size_gb,
                    disk_size_gb = EXCLUDED.disk_size_gb,
                    monthly_transfer_bytes = EXCLUDED.monthly_transfer_bytes,
                    price_amount = EXCLUDED.price_amount,
                    supported_platforms = EXCLUDED.supported_platforms,
                    is_active = EXCLUDED.is_active,
                    fetched_at = EXCLUDED.fetched_at",
            )
            .bind(region)
            .bind(&b.bundle_id)
            .bind(&b.name)
            .bind(b.cpu_count.max(1))
            .bind(ram_dec)
            .bind(b.disk_size_gb)
            .bind(transfer_bytes)
            .bind(price_dec)
            .bind(&platforms)
            .bind(b.is_active)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("upsert lightsail_catalog_bundles", e))?;
        }

        for bp in blueprints {
            sqlx::query(
                "INSERT INTO lightsail_catalog_blueprints (
                    region, blueprint_id, name, platform, blueprint_type, min_power, is_active, fetched_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (region, blueprint_id) DO UPDATE SET
                    name = EXCLUDED.name,
                    platform = EXCLUDED.platform,
                    blueprint_type = EXCLUDED.blueprint_type,
                    min_power = EXCLUDED.min_power,
                    is_active = EXCLUDED.is_active,
                    fetched_at = EXCLUDED.fetched_at",
            )
            .bind(region)
            .bind(&bp.blueprint_id)
            .bind(&bp.name)
            .bind(platform_to_db(bp.platform))
            .bind(&bp.blueprint_type)
            .bind(bp.min_power)
            .bind(bp.is_active)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("upsert lightsail_catalog_blueprints", e))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit upsert_catalog_from_lightsail", e))?;
        Ok(())
    }

    /// Create a launch template under forced RLS (`tenant_user_id` always bound to `principal.user_id`).
    pub async fn create_template(
        &self,
        principal: &AuthPrincipal,
        input: CreateTemplateRepoInput,
    ) -> CoreResult<LaunchTemplateRecord> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot create launch templates",
            ));
        }
        if input.is_admin_shared && !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Only super_admin can create shared launch templates",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        if let Some(acc_id) = input.cloud_account_id {
            if !principal.role.is_super_admin() {
                let grant = load_active_grant_in_tx(&mut tx, principal.user_id, acc_id).await?;
                if grant.is_none() {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        "No active account grant for template cloud_account_id",
                    ));
                }
            }
        }

        let row = sqlx::query(
            "INSERT INTO instance_templates (
                id, tenant_user_id, cloud_account_id, name, description, is_admin_shared,
                region, platform, blueprint_id, bundle_id, network_type, config_json,
                encrypted_startup_script, script_key_version, script_nonce, script_sha256, version
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11, $12,
                $13, $14, $15, $16, 1
             )
             RETURNING id, external_id, tenant_user_id, cloud_account_id, name, description,
                       is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                       config_json, encrypted_startup_script, script_key_version, script_nonce,
                       script_sha256, version, created_at, updated_at",
        )
        .bind(input.id)
        .bind(principal.user_id.0)
        .bind(input.cloud_account_id.map(|a| a.0))
        .bind(&input.name)
        .bind(&input.description)
        .bind(input.is_admin_shared)
        .bind(&input.region)
        .bind(platform_to_db(input.platform))
        .bind(&input.blueprint_id)
        .bind(&input.bundle_id)
        .bind(ip_type_to_db(input.network_type))
        .bind(&input.config_json)
        .bind(input.script.as_ref().map(|s| s.ciphertext.as_slice()))
        .bind(input.script.as_ref().map(|s| s.key_version))
        .bind(input.script.as_ref().map(|s| s.nonce.as_slice()))
        .bind(input.script.as_ref().map(|s| s.sha256.as_slice()))
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert instance_templates", e))?;

        let rec = decode_template_row(&row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit create_template", e))?;
        Ok(rec)
    }

    pub async fn get_template(
        &self,
        principal: &AuthPrincipal,
        template_id: Uuid,
    ) -> CoreResult<Option<LaunchTemplateRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, name, description,
                    is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                    config_json, encrypted_startup_script, script_key_version, script_nonce,
                    script_sha256, version, created_at, updated_at
             FROM instance_templates
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(template_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get instance_template", e))?;

        let Some(row) = row else {
            tx.commit()
                .await
                .map_err(|e| map_db_err("commit empty get_template", e))?;
            return Ok(None);
        };
        let rec = decode_template_row(&row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_template", e))?;
        if !rec.is_visible_to(principal) {
            return Ok(None);
        }
        Ok(Some(rec))
    }

    pub async fn list_templates(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<LaunchTemplateRecord>, PaginationMeta)> {
        let limit = page.limit.clamp(1, 200);
        let offset = page
            .cursor
            .as_deref()
            .and_then(|c| c.parse::<i64>().ok())
            .unwrap_or(0)
            .max(0);
        let sort_by = match page.sort_by.as_deref() {
            Some("name") => "name",
            _ => "created_at",
        };
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rows = match (sort_by, sort_dir) {
            ("name", SortDir::Asc) => {
                sqlx::query(
                    "SELECT id, external_id, tenant_user_id, cloud_account_id, name, description,
                            is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                            config_json, encrypted_startup_script, script_key_version, script_nonce,
                            script_sha256, version, created_at, updated_at
                     FROM instance_templates
                     WHERE deleted_at IS NULL
                     ORDER BY name ASC, id ASC",
                )
                .fetch_all(&mut *tx)
                .await
            }
            ("name", SortDir::Desc) => {
                sqlx::query(
                    "SELECT id, external_id, tenant_user_id, cloud_account_id, name, description,
                            is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                            config_json, encrypted_startup_script, script_key_version, script_nonce,
                            script_sha256, version, created_at, updated_at
                     FROM instance_templates
                     WHERE deleted_at IS NULL
                     ORDER BY name DESC, id DESC",
                )
                .fetch_all(&mut *tx)
                .await
            }
            (_, SortDir::Asc) => {
                sqlx::query(
                    "SELECT id, external_id, tenant_user_id, cloud_account_id, name, description,
                            is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                            config_json, encrypted_startup_script, script_key_version, script_nonce,
                            script_sha256, version, created_at, updated_at
                     FROM instance_templates
                     WHERE deleted_at IS NULL
                     ORDER BY created_at ASC, id ASC",
                )
                .fetch_all(&mut *tx)
                .await
            }
            (_, SortDir::Desc) => {
                sqlx::query(
                    "SELECT id, external_id, tenant_user_id, cloud_account_id, name, description,
                            is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                            config_json, encrypted_startup_script, script_key_version, script_nonce,
                            script_sha256, version, created_at, updated_at
                     FROM instance_templates
                     WHERE deleted_at IS NULL
                     ORDER BY created_at DESC, id DESC",
                )
                .fetch_all(&mut *tx)
                .await
            }
        }
        .map_err(|e| map_db_err("list instance_templates", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_templates", e))?;

        let mut visible = Vec::new();
        for row in rows {
            let rec = decode_template_row(&row)?;
            if rec.is_visible_to(principal) {
                visible.push(rec);
            }
        }

        let total = visible.len();
        let start = (offset as usize).min(total);
        let end = (start + limit as usize).min(total);
        let has_more = end < total;
        let next_cursor = has_more.then(|| end.to_string());
        let page_items = visible[start..end].to_vec();

        Ok((
            page_items,
            PaginationMeta {
                limit,
                next_cursor,
                has_more,
                total_count: i64::try_from(total).ok(),
                sort_by: sort_by.to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn update_template(
        &self,
        principal: &AuthPrincipal,
        template_id: Uuid,
        input: UpdateTemplateRepoInput,
    ) -> CoreResult<Option<LaunchTemplateRecord>> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot update launch templates",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let existing_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, name, description,
                    is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                    config_json, encrypted_startup_script, script_key_version, script_nonce,
                    script_sha256, version, created_at, updated_at
             FROM instance_templates
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(template_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lock instance_template for update", e))?;

        let Some(existing_row) = existing_row else {
            tx.commit()
                .await
                .map_err(|e| map_db_err("commit missing update_template", e))?;
            return Ok(None);
        };
        let existing = decode_template_row(&existing_row)?;
        if !existing.is_visible_to(principal) {
            return Ok(None);
        }
        if !principal.role.is_super_admin() && existing.tenant_user_id != principal.user_id {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Cannot modify a shared launch template owned by another user",
            ));
        }
        if let Some(acc_id) = input.cloud_account_id {
            if !principal.role.is_super_admin() {
                let grant = load_active_grant_in_tx(&mut tx, principal.user_id, acc_id).await?;
                if grant.is_none() {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        "No active account grant for template cloud_account_id",
                    ));
                }
            }
        }

        let next_shared = match input.is_admin_shared {
            Some(v) if v && !principal.role.is_super_admin() => {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Only super_admin can share launch templates",
                ));
            }
            Some(v) => v,
            None => existing.is_admin_shared,
        };

        let (enc_script, key_ver, nonce, sha) = match input.script {
            None => (
                existing.encrypted_startup_script,
                existing.script_key_version,
                existing.script_nonce,
                existing.script_sha256,
            ),
            Some(None) => (None, None, None, None),
            Some(Some(blob)) => (
                Some(blob.ciphertext),
                Some(blob.key_version),
                Some(blob.nonce),
                Some(blob.sha256),
            ),
        };

        let updated_row = sqlx::query(
            "UPDATE instance_templates
             SET cloud_account_id = $2,
                 name = $3,
                 description = $4,
                 is_admin_shared = $5,
                 region = $6,
                 platform = $7,
                 blueprint_id = $8,
                 bundle_id = $9,
                 network_type = $10,
                 config_json = $11,
                 encrypted_startup_script = $12,
                 script_key_version = $13,
                 script_nonce = $14,
                 script_sha256 = $15,
                 version = version + 1
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id, external_id, tenant_user_id, cloud_account_id, name, description,
                       is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                       config_json, encrypted_startup_script, script_key_version, script_nonce,
                       script_sha256, version, created_at, updated_at",
        )
        .bind(template_id)
        .bind(input.cloud_account_id.map(|a| a.0))
        .bind(&input.name)
        .bind(&input.description)
        .bind(next_shared)
        .bind(&input.region)
        .bind(platform_to_db(input.platform))
        .bind(&input.blueprint_id)
        .bind(&input.bundle_id)
        .bind(ip_type_to_db(input.network_type))
        .bind(&input.config_json)
        .bind(enc_script)
        .bind(key_ver)
        .bind(nonce)
        .bind(sha)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("update instance_templates", e))?;

        let rec = decode_template_row(&updated_row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_template", e))?;
        Ok(Some(rec))
    }

    pub async fn delete_template(
        &self,
        principal: &AuthPrincipal,
        template_id: Uuid,
    ) -> CoreResult<bool> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot delete launch templates",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let existing_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, name, description,
                    is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                    config_json, encrypted_startup_script, script_key_version, script_nonce,
                    script_sha256, version, created_at, updated_at
             FROM instance_templates
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(template_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lock instance_template for delete", e))?;

        let Some(existing_row) = existing_row else {
            tx.commit()
                .await
                .map_err(|e| map_db_err("commit missing delete_template", e))?;
            return Ok(false);
        };
        let existing = decode_template_row(&existing_row)?;
        if !existing.is_visible_to(principal) {
            return Ok(false);
        }
        if !principal.role.is_super_admin() && existing.tenant_user_id != principal.user_id {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Cannot delete a shared launch template owned by another user",
            ));
        }

        sqlx::query(
            "UPDATE instance_templates SET deleted_at = now() WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(template_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("soft delete instance_template", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit delete_template", e))?;
        Ok(true)
    }

    pub async fn clone_template(
        &self,
        principal: &AuthPrincipal,
        source_id: Uuid,
        new_id: Uuid,
        cloned_name: String,
        reencrypted_script: Option<EncryptedScriptBlob>,
    ) -> CoreResult<Option<LaunchTemplateRecord>> {
        if principal.role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot clone launch templates",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let src_row = sqlx::query(
            "SELECT id, external_id, tenant_user_id, cloud_account_id, name, description,
                    is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                    config_json, encrypted_startup_script, script_key_version, script_nonce,
                    script_sha256, version, created_at, updated_at
             FROM instance_templates
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(source_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("load source template for clone", e))?;

        let Some(src_row) = src_row else {
            tx.commit()
                .await
                .map_err(|e| map_db_err("commit missing clone_template", e))?;
            return Ok(None);
        };
        let src = decode_template_row(&src_row)?;
        if !src.is_visible_to(principal) {
            return Ok(None);
        }

        let mut cloned_cfg = src.config_json.clone();
        if let Some(obj) = cloned_cfg.as_object_mut() {
            obj.remove("authorized_user_ids");
        }

        let (enc_script, key_ver, nonce, sha) = match reencrypted_script {
            Some(blob) => (
                Some(blob.ciphertext),
                Some(blob.key_version),
                Some(blob.nonce),
                Some(blob.sha256),
            ),
            None => (
                src.encrypted_startup_script,
                src.script_key_version,
                src.script_nonce,
                src.script_sha256,
            ),
        };

        let inserted = sqlx::query(
            "INSERT INTO instance_templates (
                id, tenant_user_id, cloud_account_id, name, description, is_admin_shared,
                region, platform, blueprint_id, bundle_id, network_type, config_json,
                encrypted_startup_script, script_key_version, script_nonce, script_sha256, version
             ) VALUES (
                $1, $2, $3, $4, $5, false,
                $6, $7, $8, $9, $10, $11,
                $12, $13, $14, $15, 1
             )
             RETURNING id, external_id, tenant_user_id, cloud_account_id, name, description,
                       is_admin_shared, region, platform, blueprint_id, bundle_id, network_type,
                       config_json, encrypted_startup_script, script_key_version, script_nonce,
                       script_sha256, version, created_at, updated_at",
        )
        .bind(new_id)
        .bind(principal.user_id.0)
        .bind(src.cloud_account_id.map(|a| a.0))
        .bind(&cloned_name)
        .bind(&src.description)
        .bind(&src.region)
        .bind(platform_to_db(src.platform))
        .bind(&src.blueprint_id)
        .bind(&src.bundle_id)
        .bind(ip_type_to_db(src.network_type))
        .bind(&cloned_cfg)
        .bind(enc_script)
        .bind(key_ver)
        .bind(nonce)
        .bind(sha)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert cloned instance_template", e))?;

        let rec = decode_template_row(&inserted)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit clone_template", e))?;
        Ok(Some(rec))
    }

    /// Load account, active grant, user quota/counters, region AZs, service quotas,
    /// catalog items, and traffic rule blocks in one forced-RLS transaction.
    pub async fn load_create_preflight_snapshot(
        &self,
        principal: &AuthPrincipal,
        effective_owner: UserId,
        account_id: AccountId,
        region: &str,
        bundle_id: &str,
        blueprint_id: &str,
    ) -> CoreResult<CreatePreflightSnapshot> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let grant = load_active_grant_in_tx(&mut tx, effective_owner, account_id).await?;

        // Non-admins without an active grant fail closed before exposing account details.
        if !principal.role.is_super_admin() && grant.is_none() {
            tx.commit()
                .await
                .map_err(|e| map_db_err("commit ungranted preflight", e))?;
            return Ok(CreatePreflightSnapshot {
                account_exists: false,
                account_enabled: false,
                aws_account_id: None,
                account_alias: None,
                active_credential_id: None,
                grant: None,
                quota: None,
                counter: None,
                availability_zones: Vec::new(),
                service_quotas: Vec::new(),
                bundle: None,
                blueprint: None,
                traffic_create_blocked: false,
                traffic_block_reason: None,
            });
        }

        let acc_row = sqlx::query(
            "SELECT aws_account_id, alias, is_enabled, deleted_at
             FROM cloud_accounts
             WHERE id = $1",
        )
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("query cloud_accounts preflight", e))?;

        let (account_exists, account_enabled, aws_account_id, account_alias) = match acc_row {
            Some(row) => {
                let deleted_at: Option<DateTime<Utc>> = row.try_get("deleted_at").unwrap_or(None);
                let is_enabled: bool = row.try_get("is_enabled").unwrap_or(false);
                let aws_raw: String = row
                    .try_get("aws_account_id")
                    .map_err(|e| map_db_err("aws_account_id", e))?;
                let alias: String = row.try_get("alias").map_err(|e| map_db_err("alias", e))?;
                (
                    deleted_at.is_none(),
                    deleted_at.is_none() && is_enabled,
                    Some(
                        AwsAccountId::parse(&aws_raw)
                            .map_err(|e| CoreError::new(ErrorCode::DatabaseError, e))?,
                    ),
                    Some(alias),
                )
            }
            None => (false, false, None, None),
        };

        // Check active credential binding (uses system_pool when available because
        // `cloud_credential_bindings` RLS hides credentials from non-admin `cp_app` sessions).
        let active_credential_id = if let Some(ref sys_pool) = self.system_pool {
            let mut sys_tx = begin_worker_tx(sys_pool).await?;
            let cred_id: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM cloud_credential_bindings
                 WHERE cloud_account_id = $1 AND status = 'active' AND deleted_at IS NULL
                 ORDER BY credential_version DESC, created_at DESC
                 LIMIT 1",
            )
            .bind(account_id.0)
            .fetch_optional(&mut *sys_tx)
            .await
            .map_err(|e| map_db_err("query active credential binding", e))?;
            sys_tx
                .commit()
                .await
                .map_err(|e| map_db_err("commit active credential lookup", e))?;
            cred_id
        } else {
            None
        };

        let quota = load_user_quota_in_tx(&mut tx, effective_owner).await?;
        let counter = load_user_quota_counter_in_tx(&mut tx, effective_owner).await?;

        let az_row = sqlx::query(
            "SELECT availability_zones
             FROM cloud_region_sync_states
             WHERE cloud_account_id = $1 AND region = $2",
        )
        .bind(account_id.0)
        .bind(region)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("query cloud_region_sync_states", e))?;
        let availability_zones: Vec<String> = az_row
            .and_then(|r| r.try_get("availability_zones").ok())
            .unwrap_or_default();

        let sq_rows = sqlx::query(
            "SELECT quota_code, quota_name, limit_value::float8 AS limit_value,
                    used_value::float8 AS used_value, is_unknown, fetched_at
             FROM cloud_service_quotas
             WHERE cloud_account_id = $1 AND region = $2",
        )
        .bind(account_id.0)
        .bind(region)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("query cloud_service_quotas", e))?;
        let mut service_quotas = Vec::with_capacity(sq_rows.len());
        for r in sq_rows {
            service_quotas.push(ServiceQuotaRecord {
                quota_code: r
                    .try_get("quota_code")
                    .map_err(|e| map_db_err("quota_code", e))?,
                quota_name: r
                    .try_get("quota_name")
                    .map_err(|e| map_db_err("quota_name", e))?,
                limit_value: r.try_get("limit_value").unwrap_or(None),
                used_value: r.try_get("used_value").unwrap_or(None),
                is_unknown: r.try_get("is_unknown").unwrap_or(false),
                fetched_at: r
                    .try_get("fetched_at")
                    .map_err(|e| map_db_err("fetched_at", e))?,
            });
        }

        let bundle_row = sqlx::query(
            "SELECT region, bundle_id, equivalence_group_key, name, cpu_count,
                    ram_size_gb::float8 AS ram_size_gb, disk_size_gb, monthly_transfer_bytes,
                    price_amount, currency::text AS currency_text, price_source,
                    supported_platforms, is_active, fetched_at
             FROM lightsail_catalog_bundles
             WHERE region = $1 AND bundle_id = $2",
        )
        .bind(region)
        .bind(bundle_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("query lightsail_catalog_bundles single", e))?;
        let bundle = bundle_row.as_ref().map(decode_bundle_row).transpose()?;

        let bp_row = sqlx::query(
            "SELECT region, blueprint_id, name, platform, blueprint_type, min_power, is_active, fetched_at
             FROM lightsail_catalog_blueprints
             WHERE region = $1 AND blueprint_id = $2",
        )
        .bind(region)
        .bind(blueprint_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("query lightsail_catalog_blueprints single", e))?;
        let blueprint = bp_row.as_ref().map(decode_blueprint_row).transpose()?;

        let breaker_active: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1
                FROM traffic_rules tr
                JOIN circuit_breaker_locks cbl
                  ON cbl.cloud_account_id = $1
                 AND (cbl.tenant_user_id = $2 OR cbl.scope_type = 'shared_pool')
                 AND cbl.lock_status IN ('active', 're_stopping')
                WHERE tr.enabled = true
                  AND tr.block_create_on_exceed = true
                  AND (tr.tenant_user_id = $2 OR tr.cloud_account_id = $1)
             )",
        )
        .bind(account_id.0)
        .bind(effective_owner.0)
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(false);

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit load_create_preflight_snapshot", e))?;

        Ok(CreatePreflightSnapshot {
            account_exists,
            account_enabled,
            aws_account_id,
            account_alias,
            active_credential_id,
            grant,
            quota,
            counter,
            availability_zones,
            service_quotas,
            bundle,
            blueprint,
            traffic_create_blocked: breaker_active,
            traffic_block_reason: breaker_active
                .then(|| "traffic_rule_block_create_on_exceed".to_string()),
        })
    }

    /// Look up a user-owned SSH key in `(account_id, region)` under forced RLS.
    /// Never falls back to any shared or region default key.
    pub async fn find_ssh_key_for_create(
        &self,
        principal: &AuthPrincipal,
        owner_user_id: UserId,
        account_id: AccountId,
        region: &str,
        ssh_key_id: Uuid,
    ) -> CoreResult<Option<SshKeyCreateLookup>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, cloud_key_name, key_name, fingerprint
             FROM ssh_keys
             WHERE id = $1
               AND tenant_user_id = $2
               AND cloud_account_id = $3
               AND region = $4
               AND deleted_at IS NULL",
        )
        .bind(ssh_key_id)
        .bind(owner_user_id.0)
        .bind(account_id.0)
        .bind(region)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("find ssh_key for create", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit find_ssh_key_for_create", e))?;

        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(SshKeyCreateLookup {
            id: row.try_get("id").map_err(|e| map_db_err("ssh id", e))?,
            cloud_key_name: row
                .try_get("cloud_key_name")
                .map_err(|e| map_db_err("cloud_key_name", e))?,
            key_name: row
                .try_get("key_name")
                .map_err(|e| map_db_err("key_name", e))?,
            fingerprint: row
                .try_get("fingerprint")
                .map_err(|e| map_db_err("fingerprint", e))?,
        }))
    }

    pub async fn find_firewall_template_rules(
        &self,
        principal: &AuthPrincipal,
        firewall_template_id: Uuid,
    ) -> CoreResult<Option<Vec<FirewallRuleSpec>>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT rules_json
             FROM firewall_templates
             WHERE id = $1",
        )
        .bind(firewall_template_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("query firewall_templates", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit find_firewall_template_rules", e))?;

        let Some(row) = row else {
            return Ok(None);
        };
        let rules_json: Value = row
            .try_get("rules_json")
            .map_err(|e| map_db_err("rules_json", e))?;
        let rules: Vec<FirewallRuleSpec> = serde_json::from_value(rules_json).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid firewall_templates.rules_json: {e}"),
            )
        })?;
        Ok(Some(rules))
    }

    pub async fn create_batch_and_plans(
        &self,
        ctx: impl Into<DbContext>,
        input: &NewCreationBatchInput,
    ) -> CoreResult<CreationBatchDetail> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let detail = Self::create_batch_and_plans_in_tx(&mut tx, input).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit create_batch_and_plans", e))?;
        Ok(detail)
    }

    pub async fn create_batch_and_plans_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        input: &NewCreationBatchInput,
    ) -> CoreResult<CreationBatchDetail> {
        if input.plans.is_empty()
            || i32::try_from(input.plans.len()).ok() != Some(input.requested_count)
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "creation plans length must match requested_count",
            ));
        }

        let batch_row = sqlx::query(
            "INSERT INTO instance_creation_batches (
                id, tenant_user_id, cloud_account_id, region, requested_count,
                template_id, quota_reservation_id, status
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'queued')
             RETURNING id, tenant_user_id, cloud_account_id, region, requested_count,
                       template_id, quota_reservation_id, status, created_at, updated_at",
        )
        .bind(input.batch_id.0)
        .bind(input.tenant_user_id.0)
        .bind(input.cloud_account_id.0)
        .bind(&input.region)
        .bind(input.requested_count)
        .bind(input.template_id)
        .bind(input.quota_reservation_id.map(|q| q.0))
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_db_err("insert instance_creation_batches", e))?;
        let batch = decode_batch_row(&batch_row)?;

        let mut plans = Vec::with_capacity(input.plans.len());
        for p in &input.plans {
            let plan_row = sqlx::query(
                "INSERT INTO instance_creation_plans (
                    id, batch_id, tenant_user_id, cloud_account_id, sequence_no,
                    cloud_name, display_alias, managed_tags, step_state
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'planned')
                 RETURNING id, batch_id, tenant_user_id, cloud_account_id, sequence_no,
                           cloud_name, display_alias, managed_tags, instance_id,
                           cloud_operation_id, step_state, last_error, created_at, updated_at",
            )
            .bind(p.id)
            .bind(input.batch_id.0)
            .bind(input.tenant_user_id.0)
            .bind(input.cloud_account_id.0)
            .bind(p.sequence_no)
            .bind(&p.cloud_name)
            .bind(&p.display_alias)
            .bind(&p.managed_tags)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| map_db_err("insert instance_creation_plans", e))?;
            plans.push(decode_plan_row(&plan_row)?);
        }

        Ok(CreationBatchDetail { batch, plans })
    }

    pub async fn get_creation_batch(
        &self,
        principal: &AuthPrincipal,
        batch_id: BatchId,
    ) -> CoreResult<Option<CreationBatchDetail>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let batch_row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, region, requested_count,
                    template_id, quota_reservation_id, status, created_at, updated_at
             FROM instance_creation_batches
             WHERE id = $1",
        )
        .bind(batch_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get instance_creation_batch", e))?;

        let Some(batch_row) = batch_row else {
            tx.commit()
                .await
                .map_err(|e| map_db_err("commit missing batch", e))?;
            return Ok(None);
        };
        let batch = decode_batch_row(&batch_row)?;

        let plan_rows = sqlx::query(
            "SELECT id, batch_id, tenant_user_id, cloud_account_id, sequence_no,
                    cloud_name, display_alias, managed_tags, instance_id,
                    cloud_operation_id, step_state, last_error, created_at, updated_at
             FROM instance_creation_plans
             WHERE batch_id = $1
             ORDER BY sequence_no ASC",
        )
        .bind(batch_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_db_err("list instance_creation_plans", e))?;

        let mut plans = Vec::with_capacity(plan_rows.len());
        for r in plan_rows {
            plans.push(decode_plan_row(&r)?);
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_creation_batch", e))?;
        Ok(Some(CreationBatchDetail { batch, plans }))
    }

    pub async fn find_batch_by_quota_reservation(
        &self,
        principal: &AuthPrincipal,
        quota_reservation_id: QuotaReservationId,
    ) -> CoreResult<Option<CreationBatchRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, tenant_user_id, cloud_account_id, region, requested_count,
                    template_id, quota_reservation_id, status, created_at, updated_at
             FROM instance_creation_batches
             WHERE quota_reservation_id = $1
             ORDER BY created_at DESC
             LIMIT 1",
        )
        .bind(quota_reservation_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("find batch by quota_reservation_id", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit find_batch_by_quota_reservation", e))?;
        row.as_ref().map(decode_batch_row).transpose()
    }

    pub async fn mark_plan_cloud_creating(
        &self,
        ctx: impl Into<DbContext>,
        batch_id: BatchId,
        plan_id: Uuid,
        cloud_name: Option<&str>,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        if let Some(name) = cloud_name {
            sqlx::query(
                "UPDATE instance_creation_plans
                 SET step_state = 'cloud_creating', cloud_name = $2, last_error = NULL
                 WHERE id = $1",
            )
            .bind(plan_id)
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("mark plan cloud_creating with rename", e))?;
        } else {
            sqlx::query(
                "UPDATE instance_creation_plans
                 SET step_state = 'cloud_creating', last_error = NULL
                 WHERE id = $1",
            )
            .bind(plan_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("mark plan cloud_creating", e))?;
        }

        sqlx::query(
            "UPDATE instance_creation_batches
             SET status = 'in_progress'
             WHERE id = $1 AND status = 'queued'",
        )
        .bind(batch_id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("mark batch in_progress", e))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit mark_plan_cloud_creating", e))?;
        Ok(())
    }

    pub async fn persist_created_instance_and_complete_plan(
        &self,
        ctx: impl Into<DbContext>,
        input: PersistCreatedInstanceInput,
        now: DateTime<Utc>,
    ) -> CoreResult<InstanceId> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let mut auth_tags = input.tags.clone();
        auth_tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
        auth_tags.insert("OwnerID".to_string(), input.tenant_user_id.0.to_string());
        auth_tags.insert(
            "AccountID".to_string(),
            input.cloud_account_id.0.to_string(),
        );
        auth_tags.insert("BatchID".to_string(), input.batch_id.0.to_string());
        auth_tags.insert("PlanID".to_string(), input.plan_id.to_string());

        let tags_json = serde_json::to_value(&auth_tags).unwrap_or_else(|_| json!({}));
        let pub_v4 = input.public_ipv4.map(IpNet::from);
        let priv_v4 = input.private_ipv4.map(IpNet::from);
        let ipv6s: Vec<IpNet> = input
            .ipv6_addresses
            .iter()
            .copied()
            .map(IpNet::from)
            .collect();

        let instance_uuid: Uuid = sqlx::query_scalar(
            "INSERT INTO instances (
                cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, cloud_created_at,
                platform, blueprint_id, bundle_id, equivalence_group_key,
                power_state, lifecycle_state, ownership_status, ip_address_type,
                public_ipv4, private_ipv4, ipv6_addresses, is_static_ip, static_ip_name,
                destroy_protected, monitoring_excluded, auto_destroy_authorized, tags, last_synced_at
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, 1, $9,
                $10, $11, $12, $13,
                $14, $15, $16, $17,
                $18, $19, $20, $21, $22,
                $23, false, false, $24, $25
             )
             RETURNING id",
        )
        .bind(input.cloud_account_id.0)
        .bind(input.tenant_user_id.0)
        .bind(&input.aws_account_id.0)
        .bind(&input.region)
        .bind(&input.availability_zone)
        .bind(&input.cloud_name)
        .bind(&input.display_alias)
        .bind(&input.arn)
        .bind(input.cloud_created_at)
        .bind(platform_to_db(input.platform))
        .bind(&input.blueprint_id)
        .bind(&input.bundle_id)
        .bind(&input.equivalence_group_key)
        .bind(power_state_to_db(input.power_state))
        .bind(lifecycle_state_to_db(InstanceLifecycleState::Active))
        .bind("assigned")
        .bind(ip_type_to_db(input.ip_address_type))
        .bind(pub_v4)
        .bind(priv_v4)
        .bind(&ipv6s)
        .bind(input.is_static_ip)
        .bind(&input.static_ip_name)
        .bind(input.destroy_protected)
        .bind(&tags_json)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert created instance", e))?;

        let instance_id = InstanceId(instance_uuid);

        // Update authoritative ResourceID tag on the persisted instance row.
        auth_tags.insert("ResourceID".to_string(), instance_id.0.to_string());
        let final_tags_json = serde_json::to_value(&auth_tags).unwrap_or_else(|_| json!({}));
        sqlx::query("UPDATE instances SET tags = $2 WHERE id = $1")
            .bind(instance_id.0)
            .bind(&final_tags_json)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("update instance ResourceID tag", e))?;

        // Record initial ownership transition.
        sqlx::query(
            "INSERT INTO instance_ownership_history (
                instance_id, cloud_account_id, resource_generation, from_user_id, to_user_id,
                transition_type, isolation_verified, actor_user_id, reason, valid_from
             ) VALUES ($1, $2, 1, NULL, $3, 'created', true, $4, 'created via D01', $5)",
        )
        .bind(instance_id.0)
        .bind(input.cloud_account_id.0)
        .bind(input.tenant_user_id.0)
        .bind(input.actor_user_id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("insert instance_ownership_history", e))?;

        for fw in &input.firewall_rules {
            sqlx::query(
                "INSERT INTO firewall_rules (
                    instance_id, tenant_user_id, cloud_account_id, protocol,
                    from_port, to_port, cidrs, cidr_list_aliases, rule_source, sync_state
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'panel_managed', 'synced')",
            )
            .bind(instance_id.0)
            .bind(input.tenant_user_id.0)
            .bind(input.cloud_account_id.0)
            .bind(&fw.protocol)
            .bind(fw.from_port)
            .bind(fw.to_port)
            .bind(&fw.cidrs)
            .bind(&fw.cidr_list_aliases)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("insert firewall_rules for created instance", e))?;
        }

        sqlx::query(
            "UPDATE instance_creation_plans
             SET instance_id = $2,
                 cloud_operation_id = $3,
                 step_state = $4,
                 last_error = NULL
             WHERE id = $1",
        )
        .bind(input.plan_id)
        .bind(instance_id.0)
        .bind(&input.cloud_operation_id)
        .bind(&input.step_state)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("update plan with created instance", e))?;

        Self::recompute_batch_status_in_tx(&mut tx, input.batch_id).await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit persist_created_instance_and_complete_plan", e))?;
        Ok(instance_id)
    }

    pub async fn update_plan_state(
        &self,
        ctx: impl Into<DbContext>,
        batch_id: BatchId,
        plan_id: Uuid,
        step_state: &str,
        last_error: Option<&str>,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        sqlx::query(
            "UPDATE instance_creation_plans
             SET step_state = $2, last_error = $3
             WHERE id = $1",
        )
        .bind(plan_id)
        .bind(step_state)
        .bind(last_error)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("update instance_creation_plans state", e))?;

        Self::recompute_batch_status_in_tx(&mut tx, batch_id).await?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_plan_state", e))?;
        Ok(())
    }

    pub async fn recompute_batch_status_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        batch_id: BatchId,
    ) -> CoreResult<String> {
        let states: Vec<String> = sqlx::query_scalar(
            "SELECT step_state FROM instance_creation_plans WHERE batch_id = $1",
        )
        .bind(batch_id.0)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_db_err("query plan states for batch", e))?;

        let total = states.len();
        let completed = states
            .iter()
            .filter(|s| {
                matches!(
                    s.as_str(),
                    "completed"
                        | "cloud_created"
                        | "network_verified"
                        | "ssh_verified"
                        | "dns_verified"
                        | "monitoring_bound"
                )
            })
            .count();
        let failed = states.iter().filter(|s| s.as_str() == "failed").count();
        let unknown = states
            .iter()
            .filter(|s| s.as_str() == "unknown_outcome")
            .count();
        let active = total.saturating_sub(completed + failed + unknown);

        let batch_status = if unknown > 0 {
            "reconciling_unknown"
        } else if active > 0 {
            "in_progress"
        } else if total > 0 && completed == total {
            "succeeded"
        } else if total > 0 && failed == total {
            "failed"
        } else if completed > 0 && failed > 0 {
            "partial_success"
        } else {
            "queued"
        };

        sqlx::query("UPDATE instance_creation_batches SET status = $2 WHERE id = $1")
            .bind(batch_id.0)
            .bind(batch_status)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_db_err("update instance_creation_batches status", e))?;

        Ok(batch_status.to_string())
    }

    pub async fn lookup_bundle_catalog_for_restore(
        &self,
        ctx: impl Into<DbContext>,
        region: &str,
        bundle_id: &str,
    ) -> CoreResult<Option<(Option<String>, Option<Money>)>> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let row = sqlx::query(
            "SELECT equivalence_group_key, price_amount, currency::text AS currency_text
             FROM lightsail_catalog_bundles
             WHERE region = $1 AND bundle_id = $2
             LIMIT 1",
        )
        .bind(region.trim())
        .bind(bundle_id.trim())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("lookup bundle catalog for restore", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit lookup_bundle_catalog_for_restore", e))?;

        let Some(r) = row else {
            return Ok(None);
        };
        let eq_key: Option<String> = r.try_get("equivalence_group_key").unwrap_or(None);
        let price_dec: Option<Decimal> = r.try_get("price_amount").unwrap_or(None);
        let cur_raw: String = r
            .try_get("currency_text")
            .unwrap_or_else(|_| "USD".to_string());
        let currency = Currency::parse(cur_raw.trim()).unwrap_or(Currency::USD);
        let price = price_dec
            .map(|d| Money::from_decimal(d, currency))
            .transpose()?;
        Ok(Some((eq_key, price)))
    }

    pub async fn persist_provisioned_instance(
        &self,
        ctx: impl Into<DbContext>,
        input: PersistProvisionedInstanceInput,
        now: DateTime<Utc>,
    ) -> CoreResult<InstanceId> {
        let mut tx = if let Some(ref sys_pool) = self.system_pool {
            begin_worker_tx(sys_pool).await?
        } else {
            begin_rls_tx(&self.pool, ctx).await?
        };

        let eq_group_key = match input.equivalence_group_key.clone() {
            Some(k) if !k.trim().is_empty() => Some(k),
            _ => sqlx::query_scalar::<_, Option<String>>(
                "SELECT equivalence_group_key
                 FROM lightsail_catalog_bundles
                 WHERE region = $1 AND bundle_id = $2
                 LIMIT 1",
            )
            .bind(&input.region)
            .bind(&input.bundle_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("lookup equivalence_group_key for provisioned instance", e))?
            .flatten(),
        };

        let mut auth_tags = input.tags.clone();
        auth_tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
        auth_tags.insert("OwnerID".to_string(), input.tenant_user_id.0.to_string());
        auth_tags.insert(
            "AccountID".to_string(),
            input.cloud_account_id.0.to_string(),
        );
        if let Some(job_id) = input.job_id {
            auth_tags.insert("JobID".to_string(), job_id.0.to_string());
        }
        if let Some(snap_id) = input.restored_from_snapshot_id {
            auth_tags.insert("RestoredFromSnapshot".to_string(), snap_id.0.to_string());
        }

        let pub_v4 = input.public_ipv4.map(IpNet::from);
        let priv_v4 = input.private_ipv4.map(IpNet::from);
        let ipv6s: Vec<IpNet> = input
            .ipv6_addresses
            .iter()
            .copied()
            .map(IpNet::from)
            .collect();

        let tags_json = serde_json::to_value(&auth_tags).unwrap_or_else(|_| json!({}));
        let upserted_uuid: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO instances (
                cloud_account_id, tenant_user_id, aws_account_id, region, availability_zone,
                cloud_name, display_alias, arn, resource_generation, cloud_created_at,
                platform, blueprint_id, bundle_id, equivalence_group_key,
                power_state, lifecycle_state, ownership_status, ip_address_type,
                public_ipv4, private_ipv4, ipv6_addresses, is_static_ip, static_ip_name,
                destroy_protected, monitoring_excluded, auto_destroy_authorized, tags, last_synced_at
             ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, 1, $9,
                $10, $11, $12, $13,
                $14, $15, $16, $17,
                $18, $19, $20, $21, $22,
                $23, false, false, $24, $25
             )
             ON CONFLICT (cloud_account_id, region, cloud_name) WHERE deleted_at IS NULL
             DO UPDATE SET
                tenant_user_id = CASE
                    WHEN instances.tenant_user_id IS NULL OR instances.ownership_status = 'unassigned'
                        THEN EXCLUDED.tenant_user_id
                    ELSE instances.tenant_user_id
                END,
                ownership_status = CASE
                    WHEN instances.tenant_user_id IS NULL OR instances.ownership_status = 'unassigned'
                        THEN 'assigned'
                    ELSE instances.ownership_status
                END,
                lifecycle_state = CASE
                    WHEN instances.tenant_user_id IS NULL OR instances.ownership_status = 'unassigned'
                        THEN 'active'
                    ELSE instances.lifecycle_state
                END,
                display_alias = CASE
                    WHEN instances.tenant_user_id IS NULL OR instances.ownership_status = 'unassigned'
                        THEN EXCLUDED.display_alias
                    ELSE instances.display_alias
                END,
                destroy_protected = CASE
                    WHEN instances.tenant_user_id IS NULL OR instances.ownership_status = 'unassigned'
                        THEN EXCLUDED.destroy_protected
                    ELSE instances.destroy_protected
                END,
                availability_zone = COALESCE(NULLIF(EXCLUDED.availability_zone, ''), instances.availability_zone),
                arn = COALESCE(NULLIF(EXCLUDED.arn, ''), instances.arn),
                cloud_created_at = COALESCE(EXCLUDED.cloud_created_at, instances.cloud_created_at),
                equivalence_group_key = COALESCE(instances.equivalence_group_key, EXCLUDED.equivalence_group_key),
                power_state = EXCLUDED.power_state,
                ip_address_type = EXCLUDED.ip_address_type,
                public_ipv4 = COALESCE(EXCLUDED.public_ipv4, instances.public_ipv4),
                private_ipv4 = COALESCE(EXCLUDED.private_ipv4, instances.private_ipv4),
                ipv6_addresses = CASE
                    WHEN cardinality(EXCLUDED.ipv6_addresses) > 0 THEN EXCLUDED.ipv6_addresses
                    ELSE instances.ipv6_addresses
                END,
                is_static_ip = EXCLUDED.is_static_ip,
                tags = instances.tags || EXCLUDED.tags,
                last_synced_at = EXCLUDED.last_synced_at
             WHERE instances.tenant_user_id IS NULL
                OR instances.ownership_status = 'unassigned'
                OR instances.tenant_user_id = EXCLUDED.tenant_user_id
             RETURNING id",
        )
        .bind(input.cloud_account_id.0)
        .bind(input.tenant_user_id.0)
        .bind(&input.aws_account_id.0)
        .bind(&input.region)
        .bind(&input.availability_zone)
        .bind(&input.cloud_name)
        .bind(&input.display_alias)
        .bind(&input.arn)
        .bind(input.cloud_created_at)
        .bind(platform_to_db(input.platform))
        .bind(&input.blueprint_id)
        .bind(&input.bundle_id)
        .bind(&eq_group_key)
        .bind(power_state_to_db(input.power_state))
        .bind(lifecycle_state_to_db(InstanceLifecycleState::Active))
        .bind("assigned")
        .bind(ip_type_to_db(input.ip_address_type))
        .bind(pub_v4)
        .bind(priv_v4)
        .bind(&ipv6s)
        .bind(input.is_static_ip)
        .bind(&input.static_ip_name)
        .bind(input.destroy_protected)
        .bind(&tags_json)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("upsert provisioned instance", e))?;

        let Some(instance_uuid) = upserted_uuid else {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "active instance with same cloud_name is already owned by another tenant",
            ));
        };
        let instance_id = InstanceId(instance_uuid);

        auth_tags.insert("ResourceID".to_string(), instance_id.0.to_string());
        let final_tags_json = serde_json::to_value(&auth_tags).unwrap_or_else(|_| json!({}));
        sqlx::query("UPDATE instances SET tags = tags || $2::jsonb WHERE id = $1")
            .bind(instance_id.0)
            .bind(&final_tags_json)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("update provisioned instance ResourceID tag", e))?;

        sqlx::query(
            "INSERT INTO instance_ownership_history (
                instance_id, cloud_account_id, resource_generation, from_user_id, to_user_id,
                transition_type, isolation_verified, actor_user_id, reason, valid_from
             )
             SELECT $1, $2, 1, NULL, $3, 'created', true, $4, $5, $6
             WHERE NOT EXISTS (
                 SELECT 1
                 FROM instance_ownership_history h
                 WHERE h.instance_id = $1
                   AND h.resource_generation = 1
                   AND h.to_user_id = $3
                   AND h.valid_to IS NULL
             )",
        )
        .bind(instance_id.0)
        .bind(input.cloud_account_id.0)
        .bind(input.tenant_user_id.0)
        .bind(input.actor_user_id.0)
        .bind(&input.ownership_reason)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            map_db_err(
                "insert instance_ownership_history for provisioned instance",
                e,
            )
        })?;

        if let Some(job_id) = input.job_id {
            sqlx::query(
                "UPDATE jobs
                 SET instance_id = $2,
                     target_resource_generation = COALESCE(target_resource_generation, 1)
                 WHERE id = $1 AND instance_id IS NULL",
            )
            .bind(job_id.0)
            .bind(instance_id.0)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err("link job instance_id", e))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit persist_provisioned_instance", e))?;
        Ok(instance_id)
    }
}

async fn load_active_grant_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_user_id: UserId,
    account_id: AccountId,
) -> CoreResult<Option<UserAccountGrant>> {
    let row = sqlx::query(
        "SELECT id, tenant_user_id, cloud_account_id, allowed_actions, allowed_regions,
                allowed_bundles, allowed_blueprints, status, grant_version, expires_at
         FROM user_account_grants
         WHERE tenant_user_id = $1 AND cloud_account_id = $2",
    )
    .bind(tenant_user_id.0)
    .bind(account_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load user_account_grants", e))?;

    let Some(row) = row else {
        return Ok(None);
    };

    let status_str: String = row
        .try_get("status")
        .map_err(|e| map_db_err("grant status", e))?;
    let status = match status_str.as_str() {
        "active" => cp_core::GrantStatus::Active,
        "revoked" => cp_core::GrantStatus::Revoked,
        _ => cp_core::GrantStatus::Frozen,
    };

    Ok(Some(UserAccountGrant {
        id: cp_core::GrantId(row.try_get("id").map_err(|e| map_db_err("grant id", e))?),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("grant tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("grant cloud_account_id", e))?,
        ),
        allowed_actions: row.try_get("allowed_actions").unwrap_or_default(),
        allowed_regions: row.try_get("allowed_regions").unwrap_or(None),
        allowed_bundles: row.try_get("allowed_bundles").unwrap_or(None),
        allowed_blueprints: row.try_get("allowed_blueprints").unwrap_or(None),
        status,
        grant_version: row.try_get("grant_version").unwrap_or(1),
        expires_at: row.try_get("expires_at").unwrap_or(None),
    }))
}

async fn load_user_quota_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_user_id: UserId,
) -> CoreResult<Option<UserQuota>> {
    let row = sqlx::query(
        "SELECT tenant_user_id, allowed_regions, allowed_bundles, allowed_blueprints,
                max_instances, max_daily_creates, monthly_traffic_bytes,
                monthly_cost_limit, cost_currency::text AS cost_currency_text,
                max_bundle_price, max_daily_ip_rotations, max_ddns_bindings,
                can_destroy, can_auto_destroy, valid_until, version
         FROM user_quotas
         WHERE tenant_user_id = $1",
    )
    .bind(tenant_user_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load user_quotas", e))?;

    let Some(row) = row else {
        return Ok(None);
    };
    let cur_raw: String = row
        .try_get("cost_currency_text")
        .unwrap_or_else(|_| "USD".to_string());
    let currency = Currency::parse(cur_raw.trim()).unwrap_or(Currency::USD);
    let monthly_cost_dec: Option<Decimal> = row.try_get("monthly_cost_limit").unwrap_or(None);
    let max_bundle_dec: Option<Decimal> = row.try_get("max_bundle_price").unwrap_or(None);

    Ok(Some(UserQuota {
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("quota tenant_user_id", e))?,
        ),
        allowed_regions: row.try_get("allowed_regions").unwrap_or(None),
        allowed_bundles: row.try_get("allowed_bundles").unwrap_or(None),
        allowed_blueprints: row.try_get("allowed_blueprints").unwrap_or(None),
        max_instances: row.try_get("max_instances").unwrap_or(0),
        max_daily_creates: row.try_get("max_daily_creates").unwrap_or(0),
        monthly_traffic_bytes: row.try_get("monthly_traffic_bytes").unwrap_or(None),
        monthly_cost_limit: monthly_cost_dec
            .map(|d| Money::from_decimal(d, currency))
            .transpose()?,
        max_bundle_price: max_bundle_dec
            .map(|d| Money::from_decimal(d, currency))
            .transpose()?,
        max_daily_ip_rotations: row.try_get("max_daily_ip_rotations").unwrap_or(0),
        max_ddns_bindings: row.try_get("max_ddns_bindings").unwrap_or(0),
        can_destroy: row.try_get("can_destroy").unwrap_or(false),
        can_auto_destroy: row.try_get("can_auto_destroy").unwrap_or(false),
        valid_until: row.try_get("valid_until").unwrap_or(None),
        version: row.try_get("version").unwrap_or(1),
    }))
}

async fn load_user_quota_counter_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    tenant_user_id: UserId,
) -> CoreResult<Option<UserQuotaCounter>> {
    let row = sqlx::query(
        "SELECT tenant_user_id, active_instances_count, reserved_instances_count,
                daily_create_utc_date, daily_creates_used, daily_creates_reserved,
                daily_ip_rot_utc_date, daily_ip_rotations_used, daily_ip_rotations_reserved,
                ddns_bindings_used, ddns_bindings_reserved,
                budget_month, budget_currency::text AS budget_currency_text,
                monthly_cost_committed, monthly_cost_reserved
         FROM user_quota_counters
         WHERE tenant_user_id = $1",
    )
    .bind(tenant_user_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_db_err("load user_quota_counters", e))?;

    let Some(row) = row else {
        return Ok(None);
    };
    let cur_raw: String = row
        .try_get("budget_currency_text")
        .unwrap_or_else(|_| "USD".to_string());
    let cur = Currency::parse(cur_raw.trim()).unwrap_or(Currency::USD);
    let committed_dec: Decimal = row
        .try_get("monthly_cost_committed")
        .unwrap_or(Decimal::ZERO);
    let reserved_dec: Decimal = row
        .try_get("monthly_cost_reserved")
        .unwrap_or(Decimal::ZERO);

    Ok(Some(UserQuotaCounter {
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("counter tenant_user_id", e))?,
        ),
        active_instances_count: row.try_get("active_instances_count").unwrap_or(0),
        reserved_instances_count: row.try_get("reserved_instances_count").unwrap_or(0),
        daily_create_utc_date: row
            .try_get("daily_create_utc_date")
            .map_err(|e| map_db_err("daily_create_utc_date", e))?,
        daily_creates_used: row.try_get("daily_creates_used").unwrap_or(0),
        daily_creates_reserved: row.try_get("daily_creates_reserved").unwrap_or(0),
        daily_ip_rot_utc_date: row
            .try_get("daily_ip_rot_utc_date")
            .map_err(|e| map_db_err("daily_ip_rot_utc_date", e))?,
        daily_ip_rotations_used: row.try_get("daily_ip_rotations_used").unwrap_or(0),
        daily_ip_rotations_reserved: row.try_get("daily_ip_rotations_reserved").unwrap_or(0),
        ddns_bindings_used: row.try_get("ddns_bindings_used").unwrap_or(0),
        ddns_bindings_reserved: row.try_get("ddns_bindings_reserved").unwrap_or(0),
        budget_month: row
            .try_get("budget_month")
            .map_err(|e| map_db_err("budget_month", e))?,
        budget_currency: cur,
        monthly_cost_committed: Money::from_decimal(committed_dec, cur)?,
        monthly_cost_reserved: Money::from_decimal(reserved_dec, cur)?,
    }))
}

fn intersect_allowlists(a: Option<Vec<String>>, b: Option<Vec<String>>) -> Option<Vec<String>> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(va), Some(vb)) => {
            if va.iter().any(|s| s == "*") {
                return Some(vb);
            }
            if vb.iter().any(|s| s == "*") {
                return Some(va);
            }
            Some(va.into_iter().filter(|x| vb.contains(x)).collect())
        }
    }
}

fn normalize_platform_str(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("win") {
        "windows".to_string()
    } else {
        "linux".to_string()
    }
}

fn decode_bundle_row(row: &PgRow) -> CoreResult<CatalogBundleRecord> {
    let cur_raw: String = row
        .try_get("currency_text")
        .unwrap_or_else(|_| "USD".to_string());
    let currency = Currency::parse(cur_raw.trim()).unwrap_or(Currency::USD);
    let raw_platforms: Vec<String> = row.try_get("supported_platforms").unwrap_or_default();
    let mut supported_platforms = Vec::with_capacity(raw_platforms.len());
    for p in raw_platforms {
        if let Ok(parsed) = platform_from_db(&normalize_platform_str(&p)) {
            if !supported_platforms.contains(&parsed) {
                supported_platforms.push(parsed);
            }
        }
    }

    Ok(CatalogBundleRecord {
        region: row.try_get("region").map_err(|e| map_db_err("region", e))?,
        bundle_id: row
            .try_get("bundle_id")
            .map_err(|e| map_db_err("bundle_id", e))?,
        equivalence_group_key: row.try_get("equivalence_group_key").unwrap_or(None),
        name: row.try_get("name").map_err(|e| map_db_err("name", e))?,
        cpu_count: row.try_get("cpu_count").unwrap_or(1),
        ram_size_gb: row.try_get("ram_size_gb").unwrap_or(0.5),
        disk_size_gb: row.try_get("disk_size_gb").unwrap_or(20),
        monthly_transfer_bytes: row.try_get("monthly_transfer_bytes").unwrap_or(None),
        price_amount: row.try_get("price_amount").unwrap_or(None),
        currency,
        price_source: row
            .try_get("price_source")
            .unwrap_or_else(|_| "aws_catalog".to_string()),
        supported_platforms,
        is_active: row.try_get("is_active").unwrap_or(true),
        fetched_at: row
            .try_get("fetched_at")
            .map_err(|e| map_db_err("fetched_at", e))?,
    })
}

fn decode_blueprint_row(row: &PgRow) -> CoreResult<CatalogBlueprintRecord> {
    let plat_raw: String = row
        .try_get("platform")
        .map_err(|e| map_db_err("platform", e))?;
    Ok(CatalogBlueprintRecord {
        region: row.try_get("region").map_err(|e| map_db_err("region", e))?,
        blueprint_id: row
            .try_get("blueprint_id")
            .map_err(|e| map_db_err("blueprint_id", e))?,
        name: row.try_get("name").map_err(|e| map_db_err("name", e))?,
        platform: platform_from_db(&plat_raw)?,
        blueprint_type: row
            .try_get("blueprint_type")
            .unwrap_or_else(|_| "os".to_string()),
        min_power: row.try_get("min_power").unwrap_or(0),
        is_active: row.try_get("is_active").unwrap_or(true),
        fetched_at: row
            .try_get("fetched_at")
            .map_err(|e| map_db_err("fetched_at", e))?,
    })
}

fn decode_template_row(row: &PgRow) -> CoreResult<LaunchTemplateRecord> {
    let plat_raw: String = row
        .try_get("platform")
        .map_err(|e| map_db_err("platform", e))?;
    let net_raw: String = row
        .try_get("network_type")
        .map_err(|e| map_db_err("network_type", e))?;
    Ok(LaunchTemplateRecord {
        id: row.try_get("id").map_err(|e| map_db_err("id", e))?,
        external_id: row
            .try_get("external_id")
            .map_err(|e| map_db_err("external_id", e))?,
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("tenant_user_id", e))?,
        ),
        cloud_account_id: row
            .try_get::<Option<Uuid>, _>("cloud_account_id")
            .unwrap_or(None)
            .map(AccountId),
        name: row.try_get("name").map_err(|e| map_db_err("name", e))?,
        description: row.try_get("description").unwrap_or_default(),
        is_admin_shared: row.try_get("is_admin_shared").unwrap_or(false),
        region: row.try_get("region").map_err(|e| map_db_err("region", e))?,
        platform: platform_from_db(&plat_raw)?,
        blueprint_id: row
            .try_get("blueprint_id")
            .map_err(|e| map_db_err("blueprint_id", e))?,
        bundle_id: row
            .try_get("bundle_id")
            .map_err(|e| map_db_err("bundle_id", e))?,
        network_type: ip_type_from_db(&net_raw)?,
        config_json: row.try_get("config_json").unwrap_or_else(|_| json!({})),
        encrypted_startup_script: row.try_get("encrypted_startup_script").unwrap_or(None),
        script_key_version: row.try_get("script_key_version").unwrap_or(None),
        script_nonce: row.try_get("script_nonce").unwrap_or(None),
        script_sha256: row.try_get("script_sha256").unwrap_or(None),
        version: row.try_get("version").unwrap_or(1),
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("created_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("updated_at", e))?,
    })
}

fn decode_batch_row(row: &PgRow) -> CoreResult<CreationBatchRecord> {
    Ok(CreationBatchRecord {
        id: BatchId(row.try_get("id").map_err(|e| map_db_err("batch id", e))?),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("batch tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("batch cloud_account_id", e))?,
        ),
        region: row.try_get("region").map_err(|e| map_db_err("region", e))?,
        requested_count: row.try_get("requested_count").unwrap_or(1),
        template_id: row.try_get("template_id").unwrap_or(None),
        quota_reservation_id: row
            .try_get::<Option<Uuid>, _>("quota_reservation_id")
            .unwrap_or(None)
            .map(QuotaReservationId),
        status: row
            .try_get("status")
            .unwrap_or_else(|_| "queued".to_string()),
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("created_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("updated_at", e))?,
    })
}

fn decode_plan_row(row: &PgRow) -> CoreResult<CreationPlanRecord> {
    Ok(CreationPlanRecord {
        id: row.try_get("id").map_err(|e| map_db_err("plan id", e))?,
        batch_id: BatchId(
            row.try_get("batch_id")
                .map_err(|e| map_db_err("plan batch_id", e))?,
        ),
        tenant_user_id: UserId(
            row.try_get("tenant_user_id")
                .map_err(|e| map_db_err("plan tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("plan cloud_account_id", e))?,
        ),
        sequence_no: row.try_get("sequence_no").unwrap_or(1),
        cloud_name: row
            .try_get("cloud_name")
            .map_err(|e| map_db_err("cloud_name", e))?,
        display_alias: row
            .try_get("display_alias")
            .map_err(|e| map_db_err("display_alias", e))?,
        managed_tags: row.try_get("managed_tags").unwrap_or_else(|_| json!({})),
        instance_id: row
            .try_get::<Option<Uuid>, _>("instance_id")
            .unwrap_or(None)
            .map(InstanceId),
        cloud_operation_id: row.try_get("cloud_operation_id").unwrap_or(None),
        step_state: row
            .try_get("step_state")
            .unwrap_or_else(|_| "planned".to_string()),
        last_error: row.try_get("last_error").unwrap_or(None),
        created_at: row
            .try_get("created_at")
            .map_err(|e| map_db_err("created_at", e))?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|e| map_db_err("updated_at", e))?,
    })
}
