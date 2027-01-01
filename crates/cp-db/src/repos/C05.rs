//! Task C05: Inventory discovery, service quotas, regions, unassigned resources, and forced-RLS search repository.

use crate::db::{begin_rls_tx, begin_scanner_tx, DbContext};
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuditEntryPoint, AuthIdentityType, CoreError, CoreResult, ErrorCode, InstanceId,
    InstancePlatform, InstancePowerState, JobId, LightsailBlueprintInfo, LightsailBundleInfo,
    LightsailInstanceInfo, Role, SortDir, UserId,
};
use ipnet::IpNet;
use rust_decimal::prelude::{FromPrimitive, ToPrimitive};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StaticIpSyncItem {
    pub name: String,
    pub arn: String,
    pub region: String,
    pub ip_address: IpAddr,
    pub attached_to: Option<String>,
    pub is_attached: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskSyncItem {
    pub name: String,
    pub arn: String,
    pub region: String,
    pub size_gb: i32,
    pub iops: Option<i32>,
    pub state: String,
    pub attached_to: Option<String>,
    pub is_auto_snapshot: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotSyncItem {
    pub name: String,
    pub arn: String,
    pub region: String,
    pub from_instance_name: Option<String>,
    pub size_gb: Option<i32>,
    pub state: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ServiceQuotaSyncItem {
    pub quota_code: String,
    pub quota_name: String,
    pub limit_value: Option<f64>,
    pub used_value: Option<f64>,
    pub is_unknown: bool,
    pub fetched_at: DateTime<Utc>,
}

/// Input describing a single region's sweep outcome to be reconciled into PostgreSQL.
#[derive(Clone, Debug)]
pub struct RegionSyncInput {
    pub region: String,
    pub availability_zones: Vec<String>,
    /// `'idle' | 'syncing' | 'succeeded' | 'partial' | 'failed'`
    pub sync_status: String,
    pub attempt_at: DateTime<Utc>,
    pub succeeded_at: Option<DateTime<Utc>>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub bundles: Vec<LightsailBundleInfo>,
    pub bundles_complete: bool,
    pub blueprints: Vec<LightsailBlueprintInfo>,
    pub blueprints_complete: bool,
    pub instances: Vec<LightsailInstanceInfo>,
    /// Must be true ONLY when full `GetInstances` pagination succeeded without error/throttle.
    pub instances_complete: bool,
    pub static_ips: Vec<StaticIpSyncItem>,
    pub static_ips_complete: bool,
    pub disks: Vec<DiskSyncItem>,
    pub disks_complete: bool,
    pub snapshots: Vec<SnapshotSyncItem>,
    pub snapshots_complete: bool,
    pub service_quotas: Vec<ServiceQuotaSyncItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SuspectedMissingInstance {
    pub instance_id: InstanceId,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub region: String,
}

#[derive(Clone, Debug)]
pub enum InstanceVerificationOutcome {
    Exists(Box<LightsailInstanceInfo>),
    ConfirmedNotFound,
    VerificationFailed { error_code: String, message: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegionReconciliationSummary {
    pub region: String,
    pub upserted_instances: usize,
    pub suspected_missing: Vec<SuspectedMissingInstance>,
    pub archived_instances: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountRegionRecord {
    pub region: String,
    pub display_name: String,
    pub availability_zones: Vec<String>,
    pub instance_count: i64,
    pub instance_quota: Option<i64>,
    pub static_ip_count: i64,
    pub static_ip_quota: Option<i64>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub sync_status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountServiceQuotaRecord {
    pub region: String,
    pub quota_code: String,
    pub quota_name: String,
    pub limit_value: Option<f64>,
    pub used_value: Option<f64>,
    pub is_unknown: bool,
    pub fetched_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegionSyncProgressRecord {
    pub region: String,
    pub status: String,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_error_code: Option<String>,
    pub failure_reason: Option<String>,
    pub retryable: bool,
    pub suspected_missing_count: i32,
    pub discovered_instances: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountSyncStatusRecord {
    pub account_id: AccountId,
    pub overall_status: String,
    pub last_full_sync_at: Option<DateTime<Utc>>,
    pub regions: Vec<RegionSyncProgressRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnassignedResourceRecord {
    pub id: Uuid,
    pub account_id: AccountId,
    pub account_alias: String,
    pub region: String,
    pub resource_type: String,
    pub cloud_name: String,
    pub cloud_arn: String,
    pub bundle_id: Option<String>,
    pub state: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub tags: BTreeMap<String, String>,
    pub discovered_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimedInstanceRecord {
    pub id: InstanceId,
    pub external_id: Uuid,
    pub resource_generation: i64,
    pub cloud_account_id: AccountId,
    pub account_alias: String,
    pub tenant_user_id: UserId,
    pub owner_username: String,
    pub region: String,
    pub availability_zone: String,
    pub cloud_name: String,
    pub cloud_arn: String,
    pub display_alias: String,
    pub platform: String,
    pub bundle_id: String,
    pub blueprint_id: String,
    pub power_state: String,
    pub lifecycle_state: String,
    pub ownership_status: String,
    pub ip_address_type: String,
    pub is_static_ip: bool,
    pub destroy_protected: bool,
    pub auto_destroy_authorized: bool,
    pub monitoring_excluded: bool,
    pub public_ipv4: Option<String>,
    pub private_ipv4: Option<String>,
    pub ipv6_addresses: Vec<String>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnqueuedSyncJob {
    pub job_id: JobId,
    pub status: String,
    pub coalesced: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchItemRecord {
    pub kind: String,
    pub id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub route: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ownership_status: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GlobalSearchResultRecord {
    pub query: String,
    pub results: Vec<SearchItemRecord>,
    pub unassigned_resources: Vec<UnassignedResourceRecord>,
}

#[derive(Clone, Debug)]
pub struct C05Repo {
    pool: PgPool,
    scanner_pool: Option<PgPool>,
}

impl C05Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            scanner_pool: None,
        }
    }

    #[must_use]
    pub fn with_scanner_pool(app_pool: PgPool, scanner_pool: PgPool) -> Self {
        Self {
            pool: app_pool,
            scanner_pool: Some(scanner_pool),
        }
    }

    #[must_use]
    pub fn app_pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn scanner_pool(&self) -> &PgPool {
        self.scanner_pool.as_ref().unwrap_or(&self.pool)
    }

    /// Reconcile a region sync outcome using the `cp_scanner` pool (with `app.system_scope = 'scanner'`).
    pub async fn reconcile_region_as_scanner(
        &self,
        account_id: AccountId,
        aws_account_id: &str,
        input: &RegionSyncInput,
    ) -> CoreResult<RegionReconciliationSummary> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let summary =
            Self::reconcile_region_in_tx(&mut tx, account_id, aws_account_id, input).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(summary)
    }

    /// Reconcile a region sync outcome inside a caller-scoped RLS transaction (e.g., `super_admin`).
    pub async fn reconcile_region_as_ctx(
        &self,
        ctx: &DbContext,
        account_id: AccountId,
        aws_account_id: &str,
        input: &RegionSyncInput,
    ) -> CoreResult<RegionReconciliationSummary> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let summary =
            Self::reconcile_region_in_tx(&mut tx, account_id, aws_account_id, input).await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(summary)
    }

    /// Apply region discovery & Phase-1 suspected-missing detection inside an open transaction.
    ///
    /// Guarantees:
    /// - Partial/failed `GetInstances` (`instances_complete == false`) NEVER marks missing or deletes.
    /// - Existing `tenant_user_id` and `ownership_status` are NEVER changed by cloud tags.
    /// - `monitoring_excluded = true` (`unmonitored`) is preserved across syncs.
    pub async fn reconcile_region_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        account_id: AccountId,
        aws_account_id: &str,
        input: &RegionSyncInput,
    ) -> CoreResult<RegionReconciliationSummary> {
        sqlx::query(
            r#"
            INSERT INTO cloud_region_sync_states (
                cloud_account_id,
                region,
                availability_zones,
                sync_status,
                last_attempt_at,
                last_success_at,
                last_error_code,
                last_error_message,
                suspected_missing_count
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0)
            ON CONFLICT (cloud_account_id, region) DO UPDATE SET
                availability_zones = CASE
                    WHEN cardinality(EXCLUDED.availability_zones) > 0 THEN EXCLUDED.availability_zones
                    ELSE cloud_region_sync_states.availability_zones
                END,
                sync_status = EXCLUDED.sync_status,
                last_attempt_at = EXCLUDED.last_attempt_at,
                last_success_at = COALESCE(EXCLUDED.last_success_at, cloud_region_sync_states.last_success_at),
                last_error_code = EXCLUDED.last_error_code,
                last_error_message = EXCLUDED.last_error_message
            "#,
        )
        .bind(account_id.0)
        .bind(&input.region)
        .bind(&input.availability_zones)
        .bind(&input.sync_status)
        .bind(input.attempt_at)
        .bind(input.succeeded_at)
        .bind(&input.error_code)
        .bind(&input.error_message)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        if input.bundles_complete {
            for b in &input.bundles {
                let eq_key = b.bundle_id.replace("_ipv6_", "_");
                let ram_mb = ((b.ram_size_gb * 1024.0).round() as i32).max(128);
                let base_transfer_bytes = i64::from(b.transfer_per_month_gb.max(0)) * 1_000_000_000;
                sqlx::query(
                    r#"
                    INSERT INTO bundle_equivalence_groups (
                        group_key, description, vcpu_count, ram_mb, disk_gb, base_transfer_bytes
                    )
                    VALUES ($1, $2, $3, $4, $5, $6)
                    ON CONFLICT (group_key) DO UPDATE SET
                        vcpu_count = EXCLUDED.vcpu_count,
                        ram_mb = EXCLUDED.ram_mb,
                        disk_gb = EXCLUDED.disk_gb,
                        base_transfer_bytes = EXCLUDED.base_transfer_bytes
                    "#,
                )
                .bind(&eq_key)
                .bind(&b.name)
                .bind(b.cpu_count.max(1))
                .bind(ram_mb)
                .bind(b.disk_size_gb.max(1))
                .bind(base_transfer_bytes)
                .execute(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;

                let ram_dec = Decimal::from_f64(b.ram_size_gb)
                    .unwrap_or_else(|| Decimal::new(5, 1))
                    .round_dp(3);
                let price_dec = Decimal::from_f64(b.price_usd).map(|d| d.round_dp(6));
                let platforms: Vec<String> = if b.supported_platforms.is_empty() {
                    vec!["linux".to_string()]
                } else {
                    b.supported_platforms
                        .iter()
                        .map(|p| {
                            if p.to_ascii_lowercase().contains("win") {
                                "windows".to_string()
                            } else {
                                "linux".to_string()
                            }
                        })
                        .collect()
                };

                sqlx::query(
                    r#"
                    INSERT INTO lightsail_catalog_bundles (
                        region, bundle_id, equivalence_group_key, name, cpu_count, ram_size_gb,
                        disk_size_gb, monthly_transfer_bytes, regional_multiplier_bps, price_amount,
                        currency, price_source, supported_platforms, is_active, fetched_at
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 10000, $9, 'USD', 'aws_get_bundles', $10, $11, $12)
                    ON CONFLICT (region, bundle_id) DO UPDATE SET
                        equivalence_group_key = EXCLUDED.equivalence_group_key,
                        name = EXCLUDED.name,
                        cpu_count = EXCLUDED.cpu_count,
                        ram_size_gb = EXCLUDED.ram_size_gb,
                        disk_size_gb = EXCLUDED.disk_size_gb,
                        monthly_transfer_bytes = EXCLUDED.monthly_transfer_bytes,
                        regional_multiplier_bps = 10000,
                        price_amount = EXCLUDED.price_amount,
                        price_source = 'aws_get_bundles',
                        supported_platforms = EXCLUDED.supported_platforms,
                        is_active = EXCLUDED.is_active,
                        fetched_at = EXCLUDED.fetched_at
                    "#,
                )
                .bind(&input.region)
                .bind(&b.bundle_id)
                .bind(&eq_key)
                .bind(&b.name)
                .bind(b.cpu_count.max(1))
                .bind(ram_dec)
                .bind(b.disk_size_gb.max(1))
                .bind(base_transfer_bytes)
                .bind(price_dec)
                .bind(&platforms)
                .bind(b.is_active)
                .bind(input.attempt_at)
                .execute(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;
            }
        }

        if input.blueprints_complete {
            for bp in &input.blueprints {
                let plat_str = match bp.platform {
                    InstancePlatform::Windows => "windows",
                    InstancePlatform::Linux => "linux",
                };
                sqlx::query(
                    r#"
                    INSERT INTO lightsail_catalog_blueprints (
                        region, blueprint_id, name, platform, blueprint_type, min_power, is_active, fetched_at
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                    ON CONFLICT (region, blueprint_id) DO UPDATE SET
                        name = EXCLUDED.name,
                        platform = EXCLUDED.platform,
                        blueprint_type = EXCLUDED.blueprint_type,
                        min_power = EXCLUDED.min_power,
                        is_active = EXCLUDED.is_active,
                        fetched_at = EXCLUDED.fetched_at
                    "#,
                )
                .bind(&input.region)
                .bind(&bp.blueprint_id)
                .bind(&bp.name)
                .bind(plat_str)
                .bind(&bp.blueprint_type)
                .bind(bp.min_power)
                .bind(bp.is_active)
                .bind(input.attempt_at)
                .execute(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;
            }
        }

        for q in &input.service_quotas {
            let limit_dec = if q.is_unknown {
                None
            } else {
                q.limit_value
                    .and_then(Decimal::from_f64)
                    .map(|d| d.round_dp(4))
            };
            let used_dec = q
                .used_value
                .and_then(Decimal::from_f64)
                .map(|d| d.round_dp(4));

            sqlx::query(
                r#"
                INSERT INTO cloud_service_quotas (
                    cloud_account_id, region, quota_code, quota_name,
                    limit_value, used_value, is_unknown, fetched_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                ON CONFLICT (cloud_account_id, region, quota_code) DO UPDATE SET
                    quota_name = EXCLUDED.quota_name,
                    limit_value = EXCLUDED.limit_value,
                    used_value = EXCLUDED.used_value,
                    is_unknown = EXCLUDED.is_unknown,
                    fetched_at = EXCLUDED.fetched_at
                "#,
            )
            .bind(account_id.0)
            .bind(&input.region)
            .bind(&q.quota_code)
            .bind(&q.quota_name)
            .bind(limit_dec)
            .bind(used_dec)
            .bind(q.is_unknown || limit_dec.is_none())
            .bind(q.fetched_at)
            .execute(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
        }

        let mut upserted_instances = 0usize;
        let mut suspected_missing = Vec::new();
        let mut instance_owner_map: BTreeMap<String, (Uuid, Option<Uuid>)> = BTreeMap::new();

        if input.instances_complete {
            let mut seen_names = BTreeSet::new();

            for inst in &input.instances {
                seen_names.insert(inst.name.clone());
                let eq_key = inst.bundle_id.replace("_ipv6_", "_");
                let eq_group_exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM bundle_equivalence_groups WHERE group_key = $1)",
                )
                .bind(&eq_key)
                .fetch_one(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;
                let eq_group_opt = if eq_group_exists { Some(eq_key) } else { None };

                let existing = sqlx::query(
                    r#"
                    SELECT id, tenant_user_id, arn, monitoring_excluded, lifecycle_state, power_state
                    FROM instances
                    WHERE cloud_account_id = $1 AND region = $2 AND cloud_name = $3 AND deleted_at IS NULL
                    FOR UPDATE
                    "#,
                )
                .bind(account_id.0)
                .bind(&input.region)
                .bind(&inst.name)
                .fetch_optional(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;

                let power_str = inst_power_state_str(inst.state);
                let ip_type_str = match inst.ip_address_type {
                    cp_core::IpAddressType::Dualstack => "dualstack",
                    cp_core::IpAddressType::Ipv4 => "ipv4",
                    cp_core::IpAddressType::Ipv6 => "ipv6",
                };
                let pub_v4 = inst.public_ipv4.map(IpNet::from);
                let priv_v4 = inst.private_ipv4.map(IpNet::from);
                let ipv6s: Vec<IpNet> = inst
                    .ipv6_addresses
                    .iter()
                    .copied()
                    .map(IpNet::from)
                    .collect();
                let tags_json =
                    serde_json::to_value(&inst.tags).unwrap_or_else(|_| serde_json::json!({}));

                if let Some(row) = existing {
                    let id: Uuid = row.get("id");
                    let tenant_user_id: Option<Uuid> = row.get("tenant_user_id");
                    let monitoring_excluded: bool = row.get("monitoring_excluded");
                    let cur_lifecycle: String = row.get("lifecycle_state");

                    // Preserve `unmonitored` exclusion state across syncs (`AWS-02` / `VM-03`).
                    // Never alter `tenant_user_id` or `ownership_status` regardless of AWS tags.
                    let (next_lifecycle, next_power) = if monitoring_excluded {
                        ("unmonitored".to_string(), "unmonitored".to_string())
                    } else if cur_lifecycle == "suspected_missing" || cur_lifecycle == "creating" {
                        ("active".to_string(), power_str.to_string())
                    } else {
                        (cur_lifecycle, power_str.to_string())
                    };

                    sqlx::query(
                        r#"
                        UPDATE instances
                        SET availability_zone = $2,
                            arn = CASE WHEN $3 <> '' THEN $3 ELSE arn END,
                            cloud_created_at = COALESCE(cloud_created_at, $4),
                            blueprint_id = $5,
                            bundle_id = $6,
                            equivalence_group_key = COALESCE($7, equivalence_group_key),
                            power_state = $8,
                            lifecycle_state = $9,
                            ip_address_type = $10,
                            public_ipv4 = $11,
                            private_ipv4 = $12,
                            ipv6_addresses = $13,
                            is_static_ip = $14,
                            tags = $15,
                            suspected_missing_since = NULL,
                            last_synced_at = $16
                        WHERE id = $1
                        "#,
                    )
                    .bind(id)
                    .bind(&inst.availability_zone)
                    .bind(&inst.arn)
                    .bind(inst.created_at)
                    .bind(&inst.blueprint_id)
                    .bind(&inst.bundle_id)
                    .bind(&eq_group_opt)
                    .bind(&next_power)
                    .bind(&next_lifecycle)
                    .bind(ip_type_str)
                    .bind(pub_v4)
                    .bind(priv_v4)
                    .bind(&ipv6s)
                    .bind(inst.is_static_ip)
                    .bind(&tags_json)
                    .bind(input.attempt_at)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_sqlx_err)?;

                    instance_owner_map.insert(inst.name.clone(), (id, tenant_user_id));
                    upserted_instances += 1;
                } else {
                    let platform_str =
                        infer_platform(tx, &input.region, &inst.blueprint_id, &inst.bundle_id)
                            .await?;
                    // Newly discovered pre-existing AWS instance enters admin's unassigned pool (`tenant_user_id = NULL`).
                    let inserted_id: Uuid = sqlx::query_scalar(
                        r#"
                        INSERT INTO instances (
                            cloud_account_id, tenant_user_id, aws_account_id, region,
                            availability_zone, cloud_name, display_alias, arn,
                            resource_generation, cloud_created_at, platform, blueprint_id,
                            bundle_id, equivalence_group_key, power_state, lifecycle_state,
                            ownership_status, ip_address_type, public_ipv4, private_ipv4,
                            ipv6_addresses, is_static_ip, destroy_protected, monitoring_excluded,
                            tags, last_synced_at
                        )
                        VALUES (
                            $1, NULL, $2, $3,
                            $4, $5, $5, NULLIF($6, ''),
                            1, $7, $8, $9,
                            $10, $11, $12, 'active',
                            'unassigned', $13, $14, $15,
                            $16, $17, true, false,
                            $18, $19
                        )
                        RETURNING id
                        "#,
                    )
                    .bind(account_id.0)
                    .bind(aws_account_id)
                    .bind(&input.region)
                    .bind(&inst.availability_zone)
                    .bind(&inst.name)
                    .bind(&inst.arn)
                    .bind(inst.created_at)
                    .bind(platform_str)
                    .bind(&inst.blueprint_id)
                    .bind(&inst.bundle_id)
                    .bind(&eq_group_opt)
                    .bind(power_str)
                    .bind(ip_type_str)
                    .bind(pub_v4)
                    .bind(priv_v4)
                    .bind(&ipv6s)
                    .bind(inst.is_static_ip)
                    .bind(&tags_json)
                    .bind(input.attempt_at)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(map_sqlx_err)?;

                    instance_owner_map.insert(inst.name.clone(), (inserted_id, None));
                    upserted_instances += 1;
                }
            }

            // Phase 1 Missing-Item Protocol: Mark absent instances `suspected_missing` without deleting.
            let db_rows = sqlx::query(
                r#"
                SELECT id, cloud_name, arn, lifecycle_state
                FROM instances
                WHERE cloud_account_id = $1
                  AND region = $2
                  AND deleted_at IS NULL
                  AND lifecycle_state NOT IN ('creating', 'deleting', 'deleted')
                FOR UPDATE
                "#,
            )
            .bind(account_id.0)
            .bind(&input.region)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;

            for row in db_rows {
                let cloud_name: String = row.get("cloud_name");
                if !seen_names.contains(&cloud_name) {
                    let id: Uuid = row.get("id");
                    let arn: Option<String> = row.get("arn");
                    sqlx::query(
                        r#"
                        UPDATE instances
                        SET lifecycle_state = 'suspected_missing',
                            suspected_missing_since = COALESCE(suspected_missing_since, $2)
                        WHERE id = $1
                        "#,
                    )
                    .bind(id)
                    .bind(input.attempt_at)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_sqlx_err)?;

                    suspected_missing.push(SuspectedMissingInstance {
                        instance_id: InstanceId::from_uuid(id),
                        cloud_name,
                        arn,
                        region: input.region.clone(),
                    });
                }
            }
        } else {
            // Partial/failed region scan: load existing instance map for companion FK resolution without altering instances.
            let existing_rows = sqlx::query(
                "SELECT id, cloud_name, tenant_user_id FROM instances WHERE cloud_account_id = $1 AND region = $2 AND deleted_at IS NULL",
            )
            .bind(account_id.0)
            .bind(&input.region)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
            for row in existing_rows {
                instance_owner_map.insert(
                    row.get("cloud_name"),
                    (row.get("id"), row.get("tenant_user_id")),
                );
            }
        }

        if input.static_ips_complete {
            let mut seen_sips = BTreeSet::new();
            for sip in &input.static_ips {
                seen_sips.insert(sip.name.clone());
                let (attached_inst_id, owner_id) = sip
                    .attached_to
                    .as_ref()
                    .and_then(|name| instance_owner_map.get(name).copied())
                    .map(|(id, owner)| (Some(id), owner))
                    .unwrap_or((None, None));
                let ip_net = IpNet::from(sip.ip_address);
                let is_idle = !sip.is_attached;

                sqlx::query(
                    r#"
                    INSERT INTO static_ips (
                        tenant_user_id, cloud_account_id, region, cloud_name, arn,
                        ip_address, attached_instance_id, is_idle, lifecycle_state, last_synced_at
                    )
                    VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6, $7, $8, 'active', $9)
                    ON CONFLICT (cloud_account_id, region, cloud_name) WHERE deleted_at IS NULL DO UPDATE SET
                        arn = COALESCE(NULLIF(EXCLUDED.arn, ''), static_ips.arn),
                        ip_address = EXCLUDED.ip_address,
                        attached_instance_id = EXCLUDED.attached_instance_id,
                        tenant_user_id = COALESCE(EXCLUDED.tenant_user_id, static_ips.tenant_user_id),
                        is_idle = EXCLUDED.is_idle,
                        last_synced_at = EXCLUDED.last_synced_at
                    "#,
                )
                .bind(owner_id)
                .bind(account_id.0)
                .bind(&input.region)
                .bind(&sip.name)
                .bind(&sip.arn)
                .bind(ip_net)
                .bind(attached_inst_id)
                .bind(is_idle)
                .bind(input.attempt_at)
                .execute(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;
            }

            let existing_sips = sqlx::query(
                "SELECT id, cloud_name FROM static_ips WHERE cloud_account_id = $1 AND region = $2 AND deleted_at IS NULL",
            )
            .bind(account_id.0)
            .bind(&input.region)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
            for row in existing_sips {
                let name: String = row.get("cloud_name");
                if !seen_sips.contains(&name) {
                    let id: Uuid = row.get("id");
                    sqlx::query(
                        "UPDATE static_ips SET lifecycle_state = 'released', deleted_at = $2 WHERE id = $1",
                    )
                    .bind(id)
                    .bind(input.attempt_at)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_sqlx_err)?;
                }
            }
        }

        if input.disks_complete {
            let mut seen_disks = BTreeSet::new();
            for disk in &input.disks {
                seen_disks.insert(disk.name.clone());
                let (attached_inst_id, owner_id) = disk
                    .attached_to
                    .as_ref()
                    .and_then(|name| instance_owner_map.get(name).copied())
                    .map(|(id, owner)| (Some(id), owner))
                    .unwrap_or((None, None));
                let state = normalize_disk_state(&disk.state);

                sqlx::query(
                    r#"
                    INSERT INTO attached_disks (
                        tenant_user_id, cloud_account_id, region, attached_instance_id,
                        cloud_name, arn, size_gb, iops, state, is_auto_snapshot, last_synced_at
                    )
                    VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8, $9, $10, $11)
                    ON CONFLICT (cloud_account_id, region, cloud_name) WHERE deleted_at IS NULL DO UPDATE SET
                        arn = COALESCE(NULLIF(EXCLUDED.arn, ''), attached_disks.arn),
                        attached_instance_id = EXCLUDED.attached_instance_id,
                        tenant_user_id = COALESCE(EXCLUDED.tenant_user_id, attached_disks.tenant_user_id),
                        size_gb = EXCLUDED.size_gb,
                        iops = EXCLUDED.iops,
                        state = EXCLUDED.state,
                        is_auto_snapshot = EXCLUDED.is_auto_snapshot,
                        last_synced_at = EXCLUDED.last_synced_at
                    "#,
                )
                .bind(owner_id)
                .bind(account_id.0)
                .bind(&input.region)
                .bind(attached_inst_id)
                .bind(&disk.name)
                .bind(&disk.arn)
                .bind(disk.size_gb.max(1))
                .bind(disk.iops)
                .bind(state)
                .bind(disk.is_auto_snapshot)
                .bind(input.attempt_at)
                .execute(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;
            }

            let existing_disks = sqlx::query(
                "SELECT id, cloud_name FROM attached_disks WHERE cloud_account_id = $1 AND region = $2 AND deleted_at IS NULL",
            )
            .bind(account_id.0)
            .bind(&input.region)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
            for row in existing_disks {
                let name: String = row.get("cloud_name");
                if !seen_disks.contains(&name) {
                    let id: Uuid = row.get("id");
                    sqlx::query(
                        "UPDATE attached_disks SET state = 'deleted', deleted_at = $2 WHERE id = $1",
                    )
                    .bind(id)
                    .bind(input.attempt_at)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_sqlx_err)?;
                }
            }
        }

        if input.snapshots_complete {
            let mut seen_snaps = BTreeSet::new();
            for snap in &input.snapshots {
                seen_snaps.insert(snap.name.clone());
                let (source_inst_id, owner_id) = snap
                    .from_instance_name
                    .as_ref()
                    .and_then(|name| instance_owner_map.get(name).copied())
                    .map(|(id, owner)| (Some(id), owner))
                    .unwrap_or((None, None));
                let state = normalize_snapshot_state(&snap.state);

                sqlx::query(
                    r#"
                    INSERT INTO snapshots (
                        tenant_user_id, cloud_account_id, region, source_instance_id,
                        cloud_name, arn, size_gb, state, last_synced_at, created_at
                    )
                    VALUES ($1, $2, $3, $4, $5, NULLIF($6, ''), $7, $8, $9, $10)
                    ON CONFLICT (cloud_account_id, region, cloud_name) WHERE deleted_at IS NULL DO UPDATE SET
                        arn = COALESCE(NULLIF(EXCLUDED.arn, ''), snapshots.arn),
                        source_instance_id = COALESCE(EXCLUDED.source_instance_id, snapshots.source_instance_id),
                        tenant_user_id = COALESCE(EXCLUDED.tenant_user_id, snapshots.tenant_user_id),
                        size_gb = COALESCE(EXCLUDED.size_gb, snapshots.size_gb),
                        state = EXCLUDED.state,
                        last_synced_at = EXCLUDED.last_synced_at
                    "#,
                )
                .bind(owner_id)
                .bind(account_id.0)
                .bind(&input.region)
                .bind(source_inst_id)
                .bind(&snap.name)
                .bind(&snap.arn)
                .bind(snap.size_gb)
                .bind(state)
                .bind(input.attempt_at)
                .bind(snap.created_at)
                .execute(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;
            }

            let existing_snaps = sqlx::query(
                "SELECT id, cloud_name FROM snapshots WHERE cloud_account_id = $1 AND region = $2 AND deleted_at IS NULL",
            )
            .bind(account_id.0)
            .bind(&input.region)
            .fetch_all(&mut **tx)
            .await
            .map_err(map_sqlx_err)?;
            for row in existing_snaps {
                let name: String = row.get("cloud_name");
                if !seen_snaps.contains(&name) {
                    let id: Uuid = row.get("id");
                    sqlx::query(
                        "UPDATE snapshots SET state = 'deleted', deleted_at = $2 WHERE id = $1",
                    )
                    .bind(id)
                    .bind(input.attempt_at)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_sqlx_err)?;
                }
            }
        }

        // Refresh suspected_missing_count for the region.
        sqlx::query(
            r#"
            UPDATE cloud_region_sync_states
            SET suspected_missing_count = (
                SELECT COUNT(*)::int
                FROM instances
                WHERE cloud_account_id = $1
                  AND region = $2
                  AND deleted_at IS NULL
                  AND lifecycle_state = 'suspected_missing'
            )
            WHERE cloud_account_id = $1 AND region = $2
            "#,
        )
        .bind(account_id.0)
        .bind(&input.region)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        Ok(RegionReconciliationSummary {
            region: input.region.clone(),
            upserted_instances,
            suspected_missing,
            archived_instances: 0,
        })
    }

    /// Phase 2 Missing-Item Protocol: Apply single-instance `GetInstance` verification outcome.
    ///
    /// - `Exists`: Restores `suspected_missing` instance back to `active` (or `unmonitored`).
    /// - `ConfirmedNotFound`: Archives/tombstones ONLY after single-instance verification confirms absence.
    /// - `VerificationFailed`: Preserves `suspected_missing` state intact.
    pub async fn apply_suspected_missing_verification(
        &self,
        account_id: AccountId,
        region: &str,
        instance_id: InstanceId,
        outcome: &InstanceVerificationOutcome,
        now: DateTime<Utc>,
    ) -> CoreResult<bool> {
        let mut tx = begin_scanner_tx(self.scanner_pool()).await?;
        let archived = Self::apply_suspected_missing_verification_in_tx(
            &mut tx,
            account_id,
            region,
            instance_id,
            outcome,
            now,
        )
        .await?;
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(archived)
    }

    pub async fn apply_suspected_missing_verification_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        account_id: AccountId,
        region: &str,
        instance_id: InstanceId,
        outcome: &InstanceVerificationOutcome,
        now: DateTime<Utc>,
    ) -> CoreResult<bool> {
        let row = sqlx::query(
            r#"
            SELECT monitoring_excluded, lifecycle_state
            FROM instances
            WHERE id = $1 AND cloud_account_id = $2 AND region = $3 AND deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .bind(instance_id.0)
        .bind(account_id.0)
        .bind(region)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(row) = row else {
            return Ok(false);
        };
        let monitoring_excluded: bool = row.get("monitoring_excluded");
        let lifecycle_state: String = row.get("lifecycle_state");
        if lifecycle_state != "suspected_missing" {
            return Ok(false);
        }

        let archived = match outcome {
            InstanceVerificationOutcome::Exists(info) => {
                let (next_lifecycle, next_power) = if monitoring_excluded {
                    ("unmonitored", "unmonitored")
                } else {
                    ("active", inst_power_state_str(info.state))
                };
                sqlx::query(
                    r#"
                    UPDATE instances
                    SET lifecycle_state = $2,
                        power_state = $3,
                        suspected_missing_since = NULL,
                        last_synced_at = $4
                    WHERE id = $1
                    "#,
                )
                .bind(instance_id.0)
                .bind(next_lifecycle)
                .bind(next_power)
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;
                false
            }
            InstanceVerificationOutcome::ConfirmedNotFound => {
                sqlx::query(
                    r#"
                    UPDATE instances
                    SET lifecycle_state = 'deleted',
                        power_state = 'deleted',
                        deleted_at = $2,
                        tombstone_reason = 'missing_verified_by_get_instance',
                        suspected_missing_since = NULL
                    WHERE id = $1
                    "#,
                )
                .bind(instance_id.0)
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(map_sqlx_err)?;
                true
            }
            InstanceVerificationOutcome::VerificationFailed { .. } => false,
        };

        sqlx::query(
            r#"
            UPDATE cloud_region_sync_states
            SET suspected_missing_count = (
                SELECT COUNT(*)::int
                FROM instances
                WHERE cloud_account_id = $1
                  AND region = $2
                  AND deleted_at IS NULL
                  AND lifecycle_state = 'suspected_missing'
            )
            WHERE cloud_account_id = $1 AND region = $2
            "#,
        )
        .bind(account_id.0)
        .bind(region)
        .execute(&mut **tx)
        .await
        .map_err(map_sqlx_err)?;

        Ok(archived)
    }

    /// Enqueue a coalesced account sync job (`POST /api/v1/accounts/{id}/sync` or region retry).
    pub async fn enqueue_account_sync_job(
        &self,
        ctx: &DbContext,
        account_id: AccountId,
        actor_user_id: UserId,
        regions: &[String],
        full_reconcile: bool,
        request_id: &str,
    ) -> CoreResult<EnqueuedSyncJob> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if !exists {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("cloud account {} not found", account_id.0),
            ));
        }

        let mut sorted_regions = regions.to_vec();
        sorted_regions.sort();
        sorted_regions.dedup();
        let scope_key = if sorted_regions.is_empty() {
            if full_reconcile {
                "all:full".to_string()
            } else {
                "all".to_string()
            }
        } else {
            format!("regions:{}", sorted_regions.join(","))
        };
        let dedupe_key = format!("account_sync:{}:{scope_key}", account_id.0);
        let input_ref = serde_json::json!({
            "regions": sorted_regions,
            "full_reconcile": full_reconcile,
        });

        let inserted_id: Option<Uuid> = sqlx::query_scalar(
            r#"
            INSERT INTO jobs (
                tenant_user_id, actor_user_id, cloud_account_id, action_type,
                trigger_source, dedupe_key, status, priority_lane, priority,
                input_ref, request_id
            )
            VALUES ($1, $1, $2, 'account_sync', 'api', $3, 'queued', 1, 100, $4, $5)
            ON CONFLICT (dedupe_key)
                WHERE dedupe_key IS NOT NULL
                  AND status IN ('queued', 'running', 'waiting_cloud', 'waiting_verification', 'retrying')
            DO NOTHING
            RETURNING id
            "#,
        )
        .bind(actor_user_id.0)
        .bind(account_id.0)
        .bind(&dedupe_key)
        .bind(&input_ref)
        .bind(request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let result = if let Some(job_id) = inserted_id {
            EnqueuedSyncJob {
                job_id: JobId::from_uuid(job_id),
                status: "queued".to_string(),
                coalesced: false,
            }
        } else {
            let row = sqlx::query(
                r#"
                SELECT id, status
                FROM jobs
                WHERE dedupe_key = $1
                  AND status IN ('queued', 'running', 'waiting_cloud', 'waiting_verification', 'retrying')
                LIMIT 1
                "#,
            )
            .bind(&dedupe_key)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            EnqueuedSyncJob {
                job_id: JobId::from_uuid(row.get("id")),
                status: row.get("status"),
                coalesced: true,
            }
        };

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(result)
    }

    /// List regions and quotas for an account within caller's forced-RLS scope.
    pub async fn list_account_regions(
        &self,
        ctx: &DbContext,
        account_id: AccountId,
    ) -> CoreResult<Vec<AccountRegionRecord>> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let acc_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if !acc_exists {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("cloud account {} not found", account_id.0),
            ));
        }

        // For member/readonly, respect allowed_regions on active grant if configured.
        let allowed_regions: Option<Vec<String>> = if ctx.role != Some(Role::SuperAdmin) {
            if let Some(uid) = ctx.user_id {
                sqlx::query_scalar::<_, Option<Vec<String>>>(
                    r#"
                    SELECT allowed_regions
                    FROM user_account_grants
                    WHERE cloud_account_id = $1
                      AND tenant_user_id = $2
                      AND status = 'active'
                      AND (expires_at IS NULL OR expires_at > now())
                    "#,
                )
                .bind(account_id.0)
                .bind(uid.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx_err)?
                .flatten()
            } else {
                None
            }
        } else {
            None
        };

        let region_rows = sqlx::query(
            r#"
            SELECT region, availability_zones, sync_status, last_success_at
            FROM cloud_region_sync_states
            WHERE cloud_account_id = $1
            ORDER BY region ASC
            "#,
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let inst_counts = sqlx::query(
            r#"
            SELECT region, COUNT(*)::bigint AS cnt
            FROM instances
            WHERE cloud_account_id = $1 AND deleted_at IS NULL
            GROUP BY region
            "#,
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let mut inst_count_map = BTreeMap::new();
        for r in inst_counts {
            inst_count_map.insert(r.get::<String, _>("region"), r.get::<i64, _>("cnt"));
        }

        let sip_counts = sqlx::query(
            r#"
            SELECT region, COUNT(*)::bigint AS cnt
            FROM static_ips
            WHERE cloud_account_id = $1 AND deleted_at IS NULL
            GROUP BY region
            "#,
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let mut sip_count_map = BTreeMap::new();
        for r in sip_counts {
            sip_count_map.insert(r.get::<String, _>("region"), r.get::<i64, _>("cnt"));
        }

        let quota_rows = sqlx::query(
            r#"
            SELECT region, quota_code, limit_value, is_unknown
            FROM cloud_service_quotas
            WHERE cloud_account_id = $1
            "#,
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let mut quota_map: BTreeMap<(String, String), Option<i64>> = BTreeMap::new();
        for r in quota_rows {
            let reg: String = r.get("region");
            let code: String = r.get("quota_code");
            let is_unknown: bool = r.get("is_unknown");
            let limit_dec: Option<Decimal> = r.get("limit_value");
            let val = if is_unknown {
                None
            } else {
                limit_dec.and_then(|d| d.to_i64())
            };
            quota_map.insert((reg, code), val);
        }

        let mut out = Vec::new();
        for r in region_rows {
            let region: String = r.get("region");
            if let Some(ref allow) = allowed_regions {
                if !allow.iter().any(|x| x == &region) {
                    continue;
                }
            }
            let azs: Vec<String> = r.get("availability_zones");
            let sync_status: String = r.get("sync_status");
            let last_synced_at: Option<DateTime<Utc>> = r.get("last_success_at");
            let instance_quota = quota_map
                .get(&(region.clone(), "L-4259AF9B".to_string()))
                .copied()
                .flatten()
                .or_else(|| {
                    quota_map
                        .get(&(region.clone(), "L-D8F9C32A".to_string()))
                        .copied()
                        .flatten()
                });
            let static_ip_quota = quota_map
                .get(&(region.clone(), "L-BBF0F260".to_string()))
                .copied()
                .flatten();

            out.push(AccountRegionRecord {
                display_name: region.clone(),
                availability_zones: azs,
                instance_count: inst_count_map.get(&region).copied().unwrap_or(0),
                instance_quota,
                static_ip_count: sip_count_map.get(&region).copied().unwrap_or(0),
                static_ip_quota,
                last_synced_at,
                sync_status,
                region,
            });
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(out)
    }

    /// List service quotas (`cloud_service_quotas`) for an account within caller's forced-RLS scope.
    pub async fn list_account_quotas(
        &self,
        ctx: &DbContext,
        account_id: AccountId,
        region_filter: Option<&str>,
    ) -> CoreResult<Vec<AccountServiceQuotaRecord>> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let acc_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if !acc_exists {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("cloud account {} not found", account_id.0),
            ));
        }

        let rows = sqlx::query(
            r#"
            SELECT region, quota_code, quota_name, limit_value, used_value, is_unknown, fetched_at
            FROM cloud_service_quotas
            WHERE cloud_account_id = $1
              AND ($2::text IS NULL OR region = $2)
            ORDER BY region ASC, quota_code ASC
            "#,
        )
        .bind(account_id.0)
        .bind(region_filter)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let is_unknown: bool = r.get("is_unknown");
            let limit_dec: Option<Decimal> = r.get("limit_value");
            let used_dec: Option<Decimal> = r.get("used_value");
            out.push(AccountServiceQuotaRecord {
                region: r.get("region"),
                quota_code: r.get("quota_code"),
                quota_name: r.get("quota_name"),
                limit_value: if is_unknown {
                    None
                } else {
                    limit_dec.and_then(|d| d.to_f64())
                },
                used_value: used_dec.and_then(|d| d.to_f64()),
                is_unknown,
                fetched_at: r.get("fetched_at"),
            });
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(out)
    }

    /// Fetch per-region sync status (`super_admin` only).
    pub async fn get_account_sync_status(
        &self,
        ctx: &DbContext,
        account_id: AccountId,
    ) -> CoreResult<AccountSyncStatusRecord> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let acc_row = sqlx::query(
            "SELECT last_full_verify_at FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let Some(acc_row) = acc_row else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("cloud account {} not found", account_id.0),
            ));
        };
        let last_full_sync_at: Option<DateTime<Utc>> = acc_row.get("last_full_verify_at");

        let rows = sqlx::query(
            r#"
            SELECT
                s.region,
                s.sync_status,
                s.last_attempt_at,
                s.last_success_at,
                s.last_error_code,
                s.last_error_message,
                s.suspected_missing_count,
                COALESCE((
                    SELECT COUNT(*) FROM instances i
                    WHERE i.cloud_account_id = s.cloud_account_id
                      AND i.region = s.region
                      AND i.deleted_at IS NULL
                ), 0)::bigint AS discovered_instances
            FROM cloud_region_sync_states s
            WHERE s.cloud_account_id = $1
            ORDER BY s.region ASC
            "#,
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let mut any_syncing = false;
        let mut any_failed = false;
        let mut any_succeeded = false;
        let mut regions = Vec::with_capacity(rows.len());

        for r in rows {
            let db_status: String = r.get("sync_status");
            let err_code: Option<String> = r.get("last_error_code");
            let err_msg: Option<String> = r.get("last_error_message");
            let api_status = match db_status.as_str() {
                "syncing" => {
                    any_syncing = true;
                    "running"
                }
                "succeeded" => {
                    any_succeeded = true;
                    "succeeded"
                }
                "partial" => {
                    any_failed = true;
                    any_succeeded = true;
                    "failed"
                }
                "failed" => {
                    any_failed = true;
                    "failed"
                }
                _ => "pending",
            };
            let retryable = err_code
                .as_deref()
                .map(is_error_code_retryable_db)
                .unwrap_or(true);

            regions.push(RegionSyncProgressRecord {
                region: r.get("region"),
                status: api_status.to_string(),
                last_attempt_at: r.get("last_attempt_at"),
                last_success_at: r.get("last_success_at"),
                last_error_code: err_code,
                failure_reason: err_msg,
                retryable,
                suspected_missing_count: r.get("suspected_missing_count"),
                discovered_instances: r.get("discovered_instances"),
            });
        }

        let overall_status = if any_syncing {
            "syncing"
        } else if any_failed && any_succeeded {
            "partial_error"
        } else if any_failed {
            "error"
        } else {
            "idle"
        };

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(AccountSyncStatusRecord {
            account_id,
            overall_status: overall_status.to_string(),
            last_full_sync_at,
            regions,
        })
    }

    /// List unassigned discovered resources within caller's forced-RLS scope.
    /// Under PostgreSQL Forced RLS, non-admin users physically observe 0 rows (`tenant_user_id IS NULL`).
    pub async fn list_unassigned_resources(
        &self,
        ctx: &DbContext,
        account_id: Option<AccountId>,
        region: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> CoreResult<Vec<UnassignedResourceRecord>> {
        self.list_unassigned_resources_sorted(
            ctx,
            account_id,
            region,
            limit,
            offset,
            "discovered_at",
            SortDir::Desc,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn list_unassigned_resources_sorted(
        &self,
        ctx: &DbContext,
        account_id: Option<AccountId>,
        region: Option<&str>,
        limit: i64,
        offset: i64,
        sort_by: &str,
        sort_dir: SortDir,
    ) -> CoreResult<Vec<UnassignedResourceRecord>> {
        let order_clause = match (sort_by, sort_dir) {
            ("region", SortDir::Asc) => "ORDER BY region ASC, id ASC",
            ("region", SortDir::Desc) => "ORDER BY region DESC, id DESC",
            ("cloud_name", SortDir::Asc) => "ORDER BY cloud_name ASC, id ASC",
            ("cloud_name", SortDir::Desc) => "ORDER BY cloud_name DESC, id DESC",
            ("discovered_at", SortDir::Asc) => "ORDER BY discovered_at ASC, id ASC",
            _ => "ORDER BY discovered_at DESC, id DESC",
        };
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let sql = format!(
            r#"
            SELECT id, cloud_account_id, account_alias, region, resource_type, cloud_name,
                   cloud_arn, bundle_id, state, ipv4, ipv6, tags, discovered_at
            FROM (
                SELECT i.id,
                       i.cloud_account_id,
                       COALESCE(ca.alias, '') AS account_alias,
                       i.region,
                       'instance'::text AS resource_type,
                       i.cloud_name,
                       COALESCE(i.arn, '') AS cloud_arn,
                       i.bundle_id::text AS bundle_id,
                       i.power_state AS state,
                       host(i.public_ipv4) AS ipv4,
                       CASE WHEN cardinality(i.ipv6_addresses) > 0 THEN host(i.ipv6_addresses[1]) ELSE NULL END AS ipv6,
                       i.tags,
                       i.created_at AS discovered_at
                FROM instances i
                LEFT JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
                WHERE i.ownership_status = 'unassigned'
                  AND i.deleted_at IS NULL
                  AND ($1::uuid IS NULL OR i.cloud_account_id = $1)
                  AND ($2::text IS NULL OR i.region = $2)

                UNION ALL

                SELECT s.id,
                       s.cloud_account_id,
                       COALESCE(ca.alias, '') AS account_alias,
                       s.region,
                       'static_ip'::text AS resource_type,
                       s.cloud_name,
                       COALESCE(s.arn, '') AS cloud_arn,
                       NULL::text AS bundle_id,
                       s.lifecycle_state AS state,
                       host(s.ip_address) AS ipv4,
                       NULL::text AS ipv6,
                       '{{}}'::jsonb AS tags,
                       s.created_at AS discovered_at
                FROM static_ips s
                LEFT JOIN cloud_accounts ca ON ca.id = s.cloud_account_id
                WHERE s.tenant_user_id IS NULL
                  AND s.deleted_at IS NULL
                  AND ($1::uuid IS NULL OR s.cloud_account_id = $1)
                  AND ($2::text IS NULL OR s.region = $2)

                UNION ALL

                SELECT d.id,
                       d.cloud_account_id,
                       COALESCE(ca.alias, '') AS account_alias,
                       d.region,
                       'disk'::text AS resource_type,
                       d.cloud_name,
                       COALESCE(d.arn, '') AS cloud_arn,
                       NULL::text AS bundle_id,
                       d.state AS state,
                       NULL::text AS ipv4,
                       NULL::text AS ipv6,
                       '{{}}'::jsonb AS tags,
                       d.created_at AS discovered_at
                FROM attached_disks d
                LEFT JOIN cloud_accounts ca ON ca.id = d.cloud_account_id
                WHERE d.tenant_user_id IS NULL
                  AND d.deleted_at IS NULL
                  AND ($1::uuid IS NULL OR d.cloud_account_id = $1)
                  AND ($2::text IS NULL OR d.region = $2)

                UNION ALL

                SELECT sn.id,
                       sn.cloud_account_id,
                       COALESCE(ca.alias, '') AS account_alias,
                       sn.region,
                       'snapshot'::text AS resource_type,
                       sn.cloud_name,
                       COALESCE(sn.arn, '') AS cloud_arn,
                       NULL::text AS bundle_id,
                       sn.state AS state,
                       NULL::text AS ipv4,
                       NULL::text AS ipv6,
                       '{{}}'::jsonb AS tags,
                       sn.created_at AS discovered_at
                FROM snapshots sn
                LEFT JOIN cloud_accounts ca ON ca.id = sn.cloud_account_id
                WHERE sn.tenant_user_id IS NULL
                  AND sn.deleted_at IS NULL
                  AND ($1::uuid IS NULL OR sn.cloud_account_id = $1)
                  AND ($2::text IS NULL OR sn.region = $2)
            ) u
            {order_clause}
            LIMIT $3 OFFSET $4
            "#,
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(account_id.map(|a| a.0))
            .bind(region)
            .bind(limit.clamp(1, 200))
            .bind(offset.max(0))
            .fetch_all(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let tags_val: serde_json::Value = r.get("tags");
            let tags: BTreeMap<String, String> =
                serde_json::from_value(tags_val).unwrap_or_default();
            out.push(UnassignedResourceRecord {
                id: r.get("id"),
                account_id: AccountId::from_uuid(r.get("cloud_account_id")),
                account_alias: r.get("account_alias"),
                region: r.get("region"),
                resource_type: r.get("resource_type"),
                cloud_name: r.get("cloud_name"),
                cloud_arn: r.get("cloud_arn"),
                bundle_id: r.get("bundle_id"),
                state: r.get("state"),
                ipv4: r.get("ipv4"),
                ipv6: r.get("ipv6"),
                tags,
                discovered_at: r.get("discovered_at"),
            });
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(out)
    }

    /// Claim an unassigned discovered instance and assign ownership to `owner_user_id` (`super_admin` only).
    /// Enables `destroy_protected = true` by default (`VM-03`).
    #[allow(clippy::too_many_arguments)]
    pub async fn claim_unassigned_resource(
        &self,
        ctx: &DbContext,
        resource_id: Uuid,
        owner_user_id: UserId,
        alias: Option<&str>,
        protection_locked: bool,
        actor_user_id: UserId,
        request_id: &str,
    ) -> CoreResult<ClaimedInstanceRecord> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let inst_row = sqlx::query(
            r#"
            SELECT i.id, i.external_id, i.cloud_account_id, COALESCE(ca.alias, '') AS account_alias,
                   i.region, i.availability_zone, i.cloud_name, COALESCE(i.arn, '') AS cloud_arn,
                   i.display_alias, i.resource_generation, i.platform, i.bundle_id, i.blueprint_id,
                   i.power_state, i.lifecycle_state, i.ownership_status, i.ip_address_type,
                   i.is_static_ip, i.auto_destroy_authorized, i.monitoring_excluded,
                   host(i.public_ipv4) AS public_ipv4,
                   host(i.private_ipv4) AS private_ipv4,
                   ARRAY(SELECT host(x) FROM unnest(i.ipv6_addresses) AS x) AS ipv6_addresses,
                   i.last_synced_at, i.created_at
            FROM instances i
            LEFT JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
            WHERE i.id = $1 AND i.deleted_at IS NULL
            FOR UPDATE OF i
            "#,
        )
        .bind(resource_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let Some(inst_row) = inst_row else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("unassigned resource {resource_id} not found"),
            ));
        };

        let ownership_status: String = inst_row.get("ownership_status");
        if ownership_status != "unassigned" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "resource is already assigned",
            ));
        }
        let account_id: Uuid = inst_row.get("cloud_account_id");
        let region: String = inst_row.get("region");
        let resource_generation: i64 = inst_row.get("resource_generation");

        // Verify target user exists & is active.
        let user_row =
            sqlx::query("SELECT username, status FROM users WHERE id = $1 AND deleted_at IS NULL")
                .bind(owner_user_id.0)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx_err)?;
        let Some(user_row) = user_row else {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "target owner user does not exist or is not active",
            ));
        };
        let user_status: String = user_row.get("status");
        if user_status != "active" {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "target owner user does not exist or is not active",
            ));
        }
        let owner_username: String = user_row.get("username");

        // Ensure target user has an active account grant (satisfying `fk_instances_owner_grant`).
        let has_grant: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM user_account_grants
                WHERE tenant_user_id = $1
                  AND cloud_account_id = $2
                  AND status = 'active'
                  AND (expires_at IS NULL OR expires_at > now())
            )
            "#,
        )
        .bind(owner_user_id.0)
        .bind(account_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        if !has_grant {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "target user does not have an active grant for this cloud account",
            ));
        }

        let current_alias: String = inst_row.get("display_alias");
        let next_alias = alias
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(current_alias.as_str())
            .to_string();

        sqlx::query(
            r#"
            UPDATE instances
            SET tenant_user_id = $2,
                ownership_status = 'assigned',
                display_alias = $3,
                destroy_protected = $4,
                version = version + 1
            WHERE id = $1
            "#,
        )
        .bind(resource_id)
        .bind(owner_user_id.0)
        .bind(&next_alias)
        .bind(protection_locked)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        // Propagate ownership to attached companion resources belonging to this instance.
        sqlx::query(
            "UPDATE static_ips SET tenant_user_id = $2 WHERE attached_instance_id = $1 AND tenant_user_id IS NULL AND deleted_at IS NULL",
        )
        .bind(resource_id)
        .bind(owner_user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        sqlx::query(
            "UPDATE attached_disks SET tenant_user_id = $2 WHERE attached_instance_id = $1 AND tenant_user_id IS NULL AND deleted_at IS NULL",
        )
        .bind(resource_id)
        .bind(owner_user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        sqlx::query(
            "UPDATE snapshots SET tenant_user_id = $2 WHERE source_instance_id = $1 AND tenant_user_id IS NULL AND deleted_at IS NULL",
        )
        .bind(resource_id)
        .bind(owner_user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        sqlx::query(
            r#"
            INSERT INTO instance_ownership_history (
                instance_id, cloud_account_id, resource_generation,
                from_user_id, to_user_id, transition_type, isolation_verified,
                actor_user_id, reason
            )
            VALUES ($1, $2, $3, NULL, $4, 'claimed', true, $5, 'claimed from unassigned pool')
            "#,
        )
        .bind(resource_id)
        .bind(account_id)
        .bind(resource_generation)
        .bind(owner_user_id.0)
        .bind(actor_user_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let after_state = serde_json::json!({
            "ownership_status": "assigned",
            "tenant_user_id": owner_user_id.0,
            "destroy_protected": protection_locked,
            "display_alias": next_alias,
        });
        sqlx::query(
            r#"
            INSERT INTO audit_logs (
                actor_user_id, beneficiary_user_id, auth_identity_type, entry_point,
                cloud_account_id, region, instance_id, resource_generation,
                action, after_state, request_id, attempt_count, outcome
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'unassigned_resource.claim', $9, $10, 1, 'succeeded')
            "#,
        )
        .bind(actor_user_id.0)
        .bind(owner_user_id.0)
        .bind(match AuthIdentityType::Session {
            AuthIdentityType::Session => "session",
            AuthIdentityType::ApiToken => "api_token",
            AuthIdentityType::Cli => "cli",
            AuthIdentityType::Scheduler => "scheduler",
            AuthIdentityType::System => "system",
        })
        .bind(match AuditEntryPoint::Ui {
            AuditEntryPoint::Ui => "ui",
            AuditEntryPoint::ApiToken => "api_token",
            AuditEntryPoint::Scheduler => "scheduler",
            AuditEntryPoint::Worker => "worker",
            AuditEntryPoint::Cli => "cli",
        })
        .bind(account_id)
        .bind(&region)
        .bind(resource_id)
        .bind(resource_generation)
        .bind(&after_state)
        .bind(request_id)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;

        Ok(ClaimedInstanceRecord {
            id: InstanceId::from_uuid(resource_id),
            external_id: inst_row.get("external_id"),
            resource_generation,
            cloud_account_id: AccountId::from_uuid(account_id),
            account_alias: inst_row.get("account_alias"),
            tenant_user_id: owner_user_id,
            owner_username,
            region,
            availability_zone: inst_row.get("availability_zone"),
            cloud_name: inst_row.get("cloud_name"),
            cloud_arn: inst_row.get("cloud_arn"),
            display_alias: next_alias,
            platform: inst_row.get("platform"),
            bundle_id: inst_row.get("bundle_id"),
            blueprint_id: inst_row.get("blueprint_id"),
            power_state: inst_row.get("power_state"),
            lifecycle_state: inst_row.get("lifecycle_state"),
            ownership_status: "assigned".to_string(),
            ip_address_type: inst_row.get("ip_address_type"),
            is_static_ip: inst_row.get("is_static_ip"),
            destroy_protected: protection_locked,
            auto_destroy_authorized: inst_row.get("auto_destroy_authorized"),
            monitoring_excluded: inst_row.get("monitoring_excluded"),
            public_ipv4: inst_row.get("public_ipv4"),
            private_ipv4: inst_row.get("private_ipv4"),
            ipv6_addresses: inst_row.get("ipv6_addresses"),
            last_synced_at: inst_row.get("last_synced_at"),
            created_at: inst_row.get("created_at"),
        })
    }

    /// Cross-object search strictly guarded by PostgreSQL Forced RLS.
    ///
    /// - `super_admin` sees all accounts, instances, unassigned resources, dns_bindings, jobs, and users.
    /// - `member`/`readonly` see ONLY their own instances/dns/jobs and explicitly granted accounts (with masked AWS ID), and 0 unassigned resources.
    pub async fn search_global(
        &self,
        ctx: &DbContext,
        raw_query: &str,
        limit: i64,
    ) -> CoreResult<GlobalSearchResultRecord> {
        let trimmed = raw_query.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "search query must be between 1 and 128 characters",
            ));
        }

        let escaped = trimmed
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("%{escaped}%");
        let lim = limit.clamp(1, 50);
        let is_admin = ctx.role == Some(Role::SuperAdmin);

        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let mut results = Vec::new();
        let mut unassigned_resources = Vec::new();

        // 1. Instances (Forced RLS isolates assigned instances per tenant and hides unassigned from non-admin).
        let inst_rows = sqlx::query(
            r#"
            SELECT i.id, i.cloud_account_id, COALESCE(ca.alias, '') AS account_alias,
                   i.region, i.cloud_name, i.display_alias, i.bundle_id, i.power_state,
                   i.ownership_status, COALESCE(i.arn, '') AS arn,
                   host(i.public_ipv4) AS ipv4,
                   CASE WHEN cardinality(i.ipv6_addresses) > 0 THEN host(i.ipv6_addresses[1]) ELSE NULL END AS ipv6,
                   i.tags, i.created_at
            FROM instances i
            LEFT JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
            WHERE i.deleted_at IS NULL
              AND (
                  i.display_alias ILIKE $1 ESCAPE '\'
                  OR i.cloud_name ILIKE $1 ESCAPE '\'
                  OR i.region ILIKE $1 ESCAPE '\'
                  OR COALESCE(host(i.public_ipv4), '') ILIKE $1 ESCAPE '\'
                  OR COALESCE(host(i.private_ipv4), '') ILIKE $1 ESCAPE '\'
                  OR COALESCE(i.arn, '') ILIKE $1 ESCAPE '\'
              )
            ORDER BY i.created_at DESC, i.id DESC
            LIMIT $2
            "#,
        )
        .bind(&pattern)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for r in inst_rows {
            let id: Uuid = r.get("id");
            let ownership_status: String = r.get("ownership_status");
            let region: String = r.get("region");
            let display_alias: String = r.get("display_alias");
            let cloud_name: String = r.get("cloud_name");
            let power_state: String = r.get("power_state");
            let ipv4: Option<String> = r.get("ipv4");
            let subtitle = Some(format!(
                "{region} · {power_state}{}",
                ipv4.as_deref()
                    .map(|ip| format!(" · {ip}"))
                    .unwrap_or_default()
            ));

            if ownership_status == "unassigned" {
                let tags_val: serde_json::Value = r.get("tags");
                let tags: BTreeMap<String, String> =
                    serde_json::from_value(tags_val).unwrap_or_default();
                unassigned_resources.push(UnassignedResourceRecord {
                    id,
                    account_id: AccountId::from_uuid(r.get("cloud_account_id")),
                    account_alias: r.get("account_alias"),
                    region: region.clone(),
                    resource_type: "instance".to_string(),
                    cloud_name: cloud_name.clone(),
                    cloud_arn: r.get("arn"),
                    bundle_id: r.get("bundle_id"),
                    state: power_state,
                    ipv4,
                    ipv6: r.get("ipv6"),
                    tags,
                    discovered_at: r.get("created_at"),
                });
                results.push(SearchItemRecord {
                    kind: "instance".to_string(),
                    id: id.to_string(),
                    title: cloud_name,
                    subtitle,
                    route: "/accounts/unassigned".to_string(),
                    ownership_status: Some("unassigned".to_string()),
                });
            } else {
                results.push(SearchItemRecord {
                    kind: "instance".to_string(),
                    id: id.to_string(),
                    title: display_alias,
                    subtitle,
                    route: format!("/instances/{id}"),
                    ownership_status: Some(ownership_status),
                });
            }
        }

        // 2. Cloud accounts (Forced RLS returns only granted active accounts for non-admin).
        let acc_rows = sqlx::query(
            r#"
            SELECT id, alias, aws_account_id, account_group
            FROM cloud_accounts
            WHERE deleted_at IS NULL
              AND (
                  alias ILIKE $1 ESCAPE '\'
                  OR account_group ILIKE $1 ESCAPE '\'
                  OR ($2 AND aws_account_id ILIKE $1 ESCAPE '\')
              )
            ORDER BY created_at DESC, id DESC
            LIMIT $3
            "#,
        )
        .bind(&pattern)
        .bind(is_admin)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for r in acc_rows {
            let id: Uuid = r.get("id");
            let alias: String = r.get("alias");
            let aws_account_id: String = r.get("aws_account_id");
            let group: String = r.get("account_group");
            let subtitle = if is_admin {
                if group.is_empty() {
                    Some(aws_account_id)
                } else {
                    Some(format!("{group} · {aws_account_id}"))
                }
            } else if group.is_empty() {
                None
            } else {
                Some(group)
            };
            results.push(SearchItemRecord {
                kind: "account".to_string(),
                id: id.to_string(),
                title: alias,
                subtitle,
                route: format!("/accounts/{id}"),
                ownership_status: None,
            });
        }

        // 3. DNS bindings (Forced RLS).
        let dns_rows = sqlx::query(
            r#"
            SELECT id, fqdn, status
            FROM dns_bindings
            WHERE deleted_at IS NULL
              AND (fqdn ILIKE $1 ESCAPE '\' OR dns_group ILIKE $1 ESCAPE '\')
            ORDER BY created_at DESC, id DESC
            LIMIT $2
            "#,
        )
        .bind(&pattern)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for r in dns_rows {
            let id: Uuid = r.get("id");
            results.push(SearchItemRecord {
                kind: "dns_binding".to_string(),
                id: id.to_string(),
                title: r.get("fqdn"),
                subtitle: Some(r.get("status")),
                route: format!("/dns/bindings/{id}"),
                ownership_status: None,
            });
        }

        // 4. Jobs (Forced RLS).
        let job_rows = sqlx::query(
            r#"
            SELECT id, action_type, status
            FROM jobs
            WHERE action_type ILIKE $1 ESCAPE '\'
               OR status ILIKE $1 ESCAPE '\'
               OR id::text ILIKE $1 ESCAPE '\'
            ORDER BY created_at DESC, id DESC
            LIMIT $2
            "#,
        )
        .bind(&pattern)
        .bind(lim)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        for r in job_rows {
            let id: Uuid = r.get("id");
            results.push(SearchItemRecord {
                kind: "job".to_string(),
                id: id.to_string(),
                title: r.get("action_type"),
                subtitle: Some(r.get("status")),
                route: format!("/automation/jobs/{id}"),
                ownership_status: None,
            });
        }

        // 5. Users (super_admin only).
        if is_admin {
            let user_rows = sqlx::query(
                r#"
                SELECT id, username, role, status
                FROM users
                WHERE deleted_at IS NULL
                  AND (
                      username ILIKE $1 ESCAPE '\'
                      OR display_name ILIKE $1 ESCAPE '\'
                      OR email ILIKE $1 ESCAPE '\'
                  )
                ORDER BY created_at DESC, id DESC
                LIMIT $2
                "#,
            )
            .bind(&pattern)
            .bind(lim)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

            for r in user_rows {
                let id: Uuid = r.get("id");
                let role: String = r.get("role");
                let status: String = r.get("status");
                results.push(SearchItemRecord {
                    kind: "user".to_string(),
                    id: id.to_string(),
                    title: r.get("username"),
                    subtitle: Some(format!("{role} · {status}")),
                    route: format!("/users/{id}"),
                    ownership_status: None,
                });
            }
        }

        if results.len() > lim as usize {
            results.truncate(lim as usize);
        }

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(GlobalSearchResultRecord {
            query: trimmed.to_string(),
            results,
            unassigned_resources,
        })
    }
}

async fn infer_platform(
    tx: &mut Transaction<'_, Postgres>,
    region: &str,
    blueprint_id: &str,
    bundle_id: &str,
) -> CoreResult<&'static str> {
    let catalog_plat: Option<String> = sqlx::query_scalar(
        "SELECT platform FROM lightsail_catalog_blueprints WHERE region = $1 AND blueprint_id = $2",
    )
    .bind(region)
    .bind(blueprint_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx_err)?;

    if let Some(p) = catalog_plat {
        return Ok(if p == "windows" { "windows" } else { "linux" });
    }
    let bp_lower = blueprint_id.to_ascii_lowercase();
    let bun_lower = bundle_id.to_ascii_lowercase();
    if bp_lower.contains("win") || bun_lower.contains("_win_") {
        Ok("windows")
    } else {
        Ok("linux")
    }
}

fn inst_power_state_str(state: InstancePowerState) -> &'static str {
    match state {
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

fn normalize_disk_state(raw: &str) -> &'static str {
    match raw.to_ascii_lowercase().as_str() {
        "pending" => "pending",
        "in_use" | "in-use" => "in_use",
        "error" => "error",
        "deleted" => "deleted",
        _ => "available",
    }
}

fn normalize_snapshot_state(raw: &str) -> &'static str {
    match raw.to_ascii_lowercase().as_str() {
        "pending" => "pending",
        "error" => "error",
        "deleting" => "deleting",
        "deleted" => "deleted",
        _ => "available",
    }
}

fn is_error_code_retryable_db(code: &str) -> bool {
    let upper = code.to_ascii_uppercase();
    !(upper.contains("ACCESSDENIED")
        || upper.contains("ACCESS_DENIED")
        || upper.contains("UNAUTHORIZED")
        || upper.contains("UNAUTHENTICATED")
        || upper.contains("INVALIDCLIENTTOKEN")
        || upper.contains("SIGNATUREDOESNOTMATCH"))
}

fn map_sqlx_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(db_err) = &err {
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(ErrorCode::Forbidden, "database RLS policy denied access");
        }
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                format!("database uniqueness conflict: {}", db_err.message()),
            );
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("database error: {err}"))
}
