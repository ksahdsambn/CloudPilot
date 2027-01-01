//! Task D05: Compute networking repository (`CF-05` / `VM-04`).
//!
//! PostgreSQL 17 repository operating under Forced RLS (`begin_rls_tx` with `DbContext::for_principal`)
//! for static IPv4s (`static_ips`), persistent additional disks (`attached_disks`),
//! instance dual-stack / attachment state (`instances`), and DNS binding dependency hints (`dns_bindings`).

use crate::db::{begin_rls_tx, DbContext};
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthPrincipal, CoreError, CoreResult, DiskId, DnsBindingId, ErrorCode, GrantStatus,
    InstanceId, InstanceLifecycleState, InstancePowerState, IpAddressType, OwnershipStatus,
    PageRequest, PaginationMeta, SortDir, StaticIpId, UserAccountGrant, UserId,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, QueryBuilder, Row, Transaction};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleInput {
    pub protocol: String,
    pub from_port: i32,
    pub to_port: i32,
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub ipv6_cidrs: Vec<String>,
    #[serde(default)]
    pub cidr_list_aliases: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleRecord {
    pub id: Uuid,
    pub instance_id: InstanceId,
    pub protocol: String,
    pub from_port: i32,
    pub to_port: i32,
    pub cidrs: Vec<String>,
    pub ipv6_cidrs: Vec<String>,
    pub cidr_list_aliases: Vec<String>,
    pub rule_source: String,
    pub sync_state: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallTemplateRecord {
    pub id: Uuid,
    pub tenant_user_id: Option<UserId>,
    pub name: String,
    pub is_system_preset: bool,
    pub is_host_firewall_template: bool,
    pub rules: Vec<FirewallRuleInput>,
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct CreateFirewallTemplateInput {
    pub tenant_user_id: Option<UserId>,
    pub name: String,
    pub is_system_preset: bool,
    pub is_host_firewall_template: bool,
    pub rules: Vec<FirewallRuleInput>,
    pub description: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FirewallTemplateSortField {
    CreatedAt,
    Name,
}

impl FirewallTemplateSortField {
    pub fn parse(raw: Option<&str>) -> CoreResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("created_at") => Ok(Self::CreatedAt),
            Some("name") => Ok(Self::Name),
            Some(other) => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported firewall template sort_by: {other}"),
            )
            .with_detail("sort_by", "must be created_at or name")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::Name => "name",
        }
    }

    #[must_use]
    const fn sql_col(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::Name => "name",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBindingHint {
    pub binding_id: DnsBindingId,
    pub instance_id: InstanceId,
    pub fqdn: String,
    pub record_mode: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StaticIpRecord {
    pub id: StaticIpId,
    pub external_id: Uuid,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub aws_account_id: String,
    pub region: String,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub ip_address: IpAddr,
    pub attached_instance_id: Option<InstanceId>,
    pub attached_instance_cloud_name: Option<String>,
    pub is_idle: bool,
    pub lifecycle_state: String,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub dns_binding_hints: Vec<DnsBindingHint>,
}

#[derive(Clone, Debug)]
pub struct InsertStaticIpInput {
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub ip_address: IpAddr,
    pub attached_instance_id: Option<InstanceId>,
    pub synced_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiskRecord {
    pub id: DiskId,
    pub external_id: Uuid,
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: AccountId,
    pub aws_account_id: String,
    pub region: String,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub size_gb: i32,
    pub iops: Option<i32>,
    pub state: String,
    pub attached_instance_id: Option<InstanceId>,
    pub attached_instance_cloud_name: Option<String>,
    pub is_system_disk: bool,
    pub is_auto_snapshot: bool,
    pub orphan_cost_warning: bool,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct InsertDiskInput {
    pub tenant_user_id: UserId,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub size_gb: i32,
    pub iops: Option<i32>,
    pub is_auto_snapshot: bool,
    pub attached_instance_id: Option<InstanceId>,
    pub synced_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct InstanceNetworkTarget {
    pub id: InstanceId,
    pub cloud_account_id: AccountId,
    pub aws_account_id: String,
    pub tenant_user_id: Option<UserId>,
    pub region: String,
    pub availability_zone: String,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub resource_generation: i64,
    pub bundle_id: String,
    pub blueprint_id: String,
    pub power_state: InstancePowerState,
    pub lifecycle_state: InstanceLifecycleState,
    pub ownership_status: OwnershipStatus,
    pub ip_address_type: IpAddressType,
    pub public_ipv4: Option<IpAddr>,
    pub ipv6_addresses: Vec<IpAddr>,
    pub is_static_ip: bool,
    pub static_ip_name: Option<String>,
    pub destroy_protected: bool,
    pub manual_lock: bool,
    pub circuit_breaker_locked: bool,
    pub monitoring_excluded: bool,
    pub version: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StaticIpSortField {
    CreatedAt,
    Name,
    Region,
}

impl StaticIpSortField {
    pub fn parse(raw: Option<&str>) -> CoreResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("created_at") => Ok(Self::CreatedAt),
            Some("name") => Ok(Self::Name),
            Some("region") => Ok(Self::Region),
            Some(other) => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported static IP sort_by: {other}"),
            )
            .with_detail("sort_by", "must be created_at, name, or region")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::Name => "name",
            Self::Region => "region",
        }
    }

    #[must_use]
    const fn sql_col(self) -> &'static str {
        match self {
            Self::CreatedAt => "s.created_at",
            Self::Name => "s.cloud_name",
            Self::Region => "s.region",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DiskSortField {
    Id,
    Name,
    SizeGb,
}

impl DiskSortField {
    pub fn parse(raw: Option<&str>) -> CoreResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("id") => Ok(Self::Id),
            Some("name") => Ok(Self::Name),
            Some("size_gb") => Ok(Self::SizeGb),
            Some(other) => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported disk sort_by: {other}"),
            )
            .with_detail("sort_by", "must be id, name, or size_gb")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::Name => "name",
            Self::SizeGb => "size_gb",
        }
    }

    #[must_use]
    const fn sql_col(self) -> &'static str {
        match self {
            Self::Id => "d.id",
            Self::Name => "d.cloud_name",
            Self::SizeGb => "d.size_gb",
        }
    }
}

#[derive(Clone, Debug)]
pub struct D05Repo {
    pool: PgPool,
}

impl D05Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn list_static_ips(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
        account_id: Option<AccountId>,
        region: Option<&str>,
    ) -> CoreResult<(Vec<StaticIpRecord>, PaginationMeta)> {
        let sort_field = StaticIpSortField::parse(page.sort_by.as_deref())?;
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let limit = page.limit.clamp(1, 200);
        let offset = decode_offset_cursor(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let mut count_qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT COUNT(*) FROM static_ips s WHERE s.deleted_at IS NULL AND s.lifecycle_state <> 'released'",
        );
        if let Some(acc) = account_id {
            count_qb.push(" AND s.cloud_account_id = ").push_bind(acc.0);
        }
        if let Some(reg) = region.map(str::trim).filter(|s| !s.is_empty()) {
            count_qb.push(" AND s.region = ").push_bind(reg);
        }
        let total_count: i64 = count_qb
            .build_query_scalar()
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            r#"
            SELECT s.id, s.external_id, s.tenant_user_id, s.cloud_account_id,
                   ca.aws_account_id, s.region, s.cloud_name, s.arn,
                   s.ip_address, s.attached_instance_id,
                   i.cloud_name AS attached_instance_cloud_name,
                   s.is_idle, s.lifecycle_state, s.last_synced_at,
                   s.deleted_at, s.created_at, s.updated_at
            FROM static_ips s
            JOIN cloud_accounts ca ON ca.id = s.cloud_account_id
            LEFT JOIN instances i ON i.id = s.attached_instance_id AND i.deleted_at IS NULL
            WHERE s.deleted_at IS NULL AND s.lifecycle_state <> 'released'
            "#,
        );
        if let Some(acc) = account_id {
            qb.push(" AND s.cloud_account_id = ").push_bind(acc.0);
        }
        if let Some(reg) = region.map(str::trim).filter(|s| !s.is_empty()) {
            qb.push(" AND s.region = ").push_bind(reg);
        }

        let dir_sql = match sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        qb.push(" ORDER BY ")
            .push(sort_field.sql_col())
            .push(" ")
            .push(dir_sql)
            .push(", s.id ")
            .push(dir_sql)
            .push(" LIMIT ")
            .push_bind(i64::from(limit) + 1)
            .push(" OFFSET ")
            .push_bind(i64::try_from(offset).unwrap_or(i64::MAX));

        let rows = qb.build().fetch_all(&mut *tx).await.map_err(map_db_err)?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        for row in rows.into_iter().take(limit as usize) {
            let mut rec = row_to_static_ip(&row)?;
            if let Some(inst_id) = rec.attached_instance_id {
                rec.dns_binding_hints = fetch_dns_hints_tx(&mut tx, inst_id).await?;
            }
            items.push(rec);
        }

        tx.commit().await.map_err(map_db_err)?;

        let next_cursor = if has_more {
            Some(encode_offset_cursor(offset + u64::from(limit)))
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
                sort_by: sort_field.as_str().to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn get_static_ip(
        &self,
        principal: &AuthPrincipal,
        id: StaticIpId,
    ) -> CoreResult<Option<StaticIpRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let Some(mut rec) = fetch_static_ip_by_id_tx(&mut tx, id, false).await? else {
            tx.rollback().await.ok();
            return Ok(None);
        };
        if let Some(inst_id) = rec.attached_instance_id {
            rec.dns_binding_hints = fetch_dns_hints_tx(&mut tx, inst_id).await?;
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(Some(rec))
    }

    pub async fn get_static_ip_by_name(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        region: &str,
        cloud_name: &str,
    ) -> CoreResult<Option<StaticIpRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT s.id, s.external_id, s.tenant_user_id, s.cloud_account_id,
                   ca.aws_account_id, s.region, s.cloud_name, s.arn,
                   s.ip_address, s.attached_instance_id,
                   i.cloud_name AS attached_instance_cloud_name,
                   s.is_idle, s.lifecycle_state, s.last_synced_at,
                   s.deleted_at, s.created_at, s.updated_at
            FROM static_ips s
            JOIN cloud_accounts ca ON ca.id = s.cloud_account_id
            LEFT JOIN instances i ON i.id = s.attached_instance_id AND i.deleted_at IS NULL
            WHERE s.cloud_account_id = $1
              AND s.region = $2
              AND s.cloud_name = $3
              AND s.deleted_at IS NULL
            "#,
        )
        .bind(account_id.0)
        .bind(region)
        .bind(cloud_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(row) = row else {
            tx.rollback().await.ok();
            return Ok(None);
        };
        let mut rec = row_to_static_ip(&row)?;
        if let Some(inst_id) = rec.attached_instance_id {
            rec.dns_binding_hints = fetch_dns_hints_tx(&mut tx, inst_id).await?;
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(Some(rec))
    }

    pub async fn insert_static_ip(
        &self,
        principal: &AuthPrincipal,
        input: InsertStaticIpInput,
    ) -> CoreResult<StaticIpRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let ip_net = IpNet::from(input.ip_address);
        let is_idle = input.attached_instance_id.is_none();

        let id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO static_ips (
                tenant_user_id, cloud_account_id, region, cloud_name, arn,
                ip_address, attached_instance_id, is_idle, lifecycle_state, last_synced_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', $9)
            RETURNING id
            "#,
        )
        .bind(input.tenant_user_id.0)
        .bind(input.cloud_account_id.0)
        .bind(&input.region)
        .bind(&input.cloud_name)
        .bind(input.arn.as_deref())
        .bind(ip_net)
        .bind(input.attached_instance_id.map(|i| i.0))
        .bind(is_idle)
        .bind(input.synced_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if let Some(inst_id) = input.attached_instance_id {
            sqlx::query(
                r#"
                UPDATE instances
                SET is_static_ip = true,
                    static_ip_name = $2,
                    public_ipv4 = $3,
                    last_synced_at = $4
                WHERE id = $1 AND deleted_at IS NULL
                "#,
            )
            .bind(inst_id.0)
            .bind(&input.cloud_name)
            .bind(ip_net)
            .bind(input.synced_at)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        }

        let mut rec = fetch_static_ip_by_id_tx(&mut tx, StaticIpId(id), false)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "inserted static IP not visible"))?;
        if let Some(inst_id) = rec.attached_instance_id {
            rec.dns_binding_hints = fetch_dns_hints_tx(&mut tx, inst_id).await?;
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn mark_static_ip_migrating(
        &self,
        principal: &AuthPrincipal,
        id: StaticIpId,
        now: DateTime<Utc>,
    ) -> CoreResult<StaticIpRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let updated = sqlx::query(
            r#"
            UPDATE static_ips
            SET lifecycle_state = 'migrating',
                last_synced_at = $2
            WHERE id = $1 AND deleted_at IS NULL AND lifecycle_state <> 'released'
            "#,
        )
        .bind(id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;
        if updated.rows_affected() == 0 {
            return Err(CoreError::new(ErrorCode::NotFound, "static IP not found"));
        }
        let mut rec = fetch_static_ip_by_id_tx(&mut tx, id, false)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "static IP not found"))?;
        if let Some(inst_id) = rec.attached_instance_id {
            rec.dns_binding_hints = fetch_dns_hints_tx(&mut tx, inst_id).await?;
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn mark_static_ip_attached(
        &self,
        principal: &AuthPrincipal,
        id: StaticIpId,
        instance_id: InstanceId,
        ip_address: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<StaticIpRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let Some(existing) = fetch_static_ip_by_id_tx(&mut tx, id, false).await? else {
            return Err(CoreError::new(ErrorCode::NotFound, "static IP not found"));
        };
        if existing.lifecycle_state == "released" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "static IP has already been released",
            ));
        }

        let effective_ip = ip_address.unwrap_or(existing.ip_address);
        let ip_net = IpNet::from(effective_ip);

        if let Some(prev_inst_id) = existing.attached_instance_id {
            if prev_inst_id != instance_id {
                sqlx::query(
                    r#"
                    UPDATE instances
                    SET is_static_ip = false,
                        static_ip_name = NULL,
                        last_synced_at = $2
                    WHERE id = $1 AND deleted_at IS NULL
                    "#,
                )
                .bind(prev_inst_id.0)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;
            }
        }

        sqlx::query(
            r#"
            UPDATE static_ips
            SET attached_instance_id = $2,
                ip_address = $3,
                is_idle = false,
                lifecycle_state = 'active',
                last_synced_at = $4
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.0)
        .bind(instance_id.0)
        .bind(ip_net)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        sqlx::query(
            r#"
            UPDATE instances
            SET is_static_ip = true,
                static_ip_name = $2,
                public_ipv4 = $3,
                last_synced_at = $4
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(instance_id.0)
        .bind(&existing.cloud_name)
        .bind(ip_net)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let mut rec = fetch_static_ip_by_id_tx(&mut tx, id, false)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "static IP not found"))?;
        rec.dns_binding_hints = fetch_dns_hints_tx(&mut tx, instance_id).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn mark_static_ip_detached(
        &self,
        principal: &AuthPrincipal,
        id: StaticIpId,
        lifecycle_state: &str,
        new_instance_dynamic_ipv4: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> CoreResult<StaticIpRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let Some(existing) = fetch_static_ip_by_id_tx(&mut tx, id, false).await? else {
            return Err(CoreError::new(ErrorCode::NotFound, "static IP not found"));
        };
        let prev_inst_id = existing.attached_instance_id;
        let dns_hints = if let Some(inst_id) = prev_inst_id {
            let hints = fetch_dns_hints_tx(&mut tx, inst_id).await?;
            let dyn_net = new_instance_dynamic_ipv4.map(IpNet::from);
            sqlx::query(
                r#"
                UPDATE instances
                SET is_static_ip = false,
                    static_ip_name = NULL,
                    public_ipv4 = $2,
                    last_synced_at = $3
                WHERE id = $1 AND deleted_at IS NULL
                "#,
            )
            .bind(inst_id.0)
            .bind(dyn_net)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
            hints
        } else {
            Vec::new()
        };

        sqlx::query(
            r#"
            UPDATE static_ips
            SET attached_instance_id = NULL,
                is_idle = true,
                lifecycle_state = $2,
                last_synced_at = $3
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(id.0)
        .bind(lifecycle_state)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let mut rec = fetch_static_ip_by_id_tx(&mut tx, id, false)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "static IP not found"))?;
        rec.dns_binding_hints = dns_hints;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn mark_static_ip_released(
        &self,
        principal: &AuthPrincipal,
        id: StaticIpId,
        now: DateTime<Utc>,
    ) -> CoreResult<StaticIpRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let Some(existing) = fetch_static_ip_by_id_tx(&mut tx, id, true).await? else {
            return Err(CoreError::new(ErrorCode::NotFound, "static IP not found"));
        };
        if let Some(inst_id) = existing.attached_instance_id {
            sqlx::query(
                r#"
                UPDATE instances
                SET is_static_ip = false,
                    static_ip_name = NULL,
                    last_synced_at = $2
                WHERE id = $1 AND deleted_at IS NULL
                "#,
            )
            .bind(inst_id.0)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        }

        sqlx::query(
            r#"
            UPDATE static_ips
            SET attached_instance_id = NULL,
                is_idle = true,
                lifecycle_state = 'released',
                deleted_at = COALESCE(deleted_at, $2),
                last_synced_at = $2
            WHERE id = $1
            "#,
        )
        .bind(id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let rec = fetch_static_ip_by_id_tx(&mut tx, id, true)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "static IP not found"))?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn list_dns_hints_for_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Vec<DnsBindingHint>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let hints = fetch_dns_hints_tx(&mut tx, instance_id).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(hints)
    }

    pub async fn list_disks(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
        account_id: Option<AccountId>,
        region: Option<&str>,
    ) -> CoreResult<(Vec<DiskRecord>, PaginationMeta)> {
        let sort_field = DiskSortField::parse(page.sort_by.as_deref())?;
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Asc);
        let limit = page.limit.clamp(1, 200);
        let offset = decode_offset_cursor(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;

        let mut count_qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT COUNT(*) FROM attached_disks d WHERE d.deleted_at IS NULL AND d.state <> 'deleted'",
        );
        if let Some(acc) = account_id {
            count_qb.push(" AND d.cloud_account_id = ").push_bind(acc.0);
        }
        if let Some(reg) = region.map(str::trim).filter(|s| !s.is_empty()) {
            count_qb.push(" AND d.region = ").push_bind(reg);
        }
        let total_count: i64 = count_qb
            .build_query_scalar()
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            r#"
            SELECT d.id, d.external_id, d.tenant_user_id, d.cloud_account_id,
                   ca.aws_account_id, d.region, d.cloud_name, d.arn,
                   d.size_gb, d.iops, d.state, d.attached_instance_id,
                   i.cloud_name AS attached_instance_cloud_name,
                   d.is_auto_snapshot, d.last_synced_at, d.deleted_at, d.created_at
            FROM attached_disks d
            JOIN cloud_accounts ca ON ca.id = d.cloud_account_id
            LEFT JOIN instances i ON i.id = d.attached_instance_id AND i.deleted_at IS NULL
            WHERE d.deleted_at IS NULL AND d.state <> 'deleted'
            "#,
        );
        if let Some(acc) = account_id {
            qb.push(" AND d.cloud_account_id = ").push_bind(acc.0);
        }
        if let Some(reg) = region.map(str::trim).filter(|s| !s.is_empty()) {
            qb.push(" AND d.region = ").push_bind(reg);
        }

        let dir_sql = match sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        qb.push(" ORDER BY ")
            .push(sort_field.sql_col())
            .push(" ")
            .push(dir_sql);
        if sort_field != DiskSortField::Id {
            qb.push(", d.id ").push(dir_sql);
        }
        qb.push(" LIMIT ")
            .push_bind(i64::from(limit) + 1)
            .push(" OFFSET ")
            .push_bind(i64::try_from(offset).unwrap_or(i64::MAX));

        let rows = qb.build().fetch_all(&mut *tx).await.map_err(map_db_err)?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        for row in rows.into_iter().take(limit as usize) {
            items.push(row_to_disk(&row)?);
        }

        tx.commit().await.map_err(map_db_err)?;

        let next_cursor = if has_more {
            Some(encode_offset_cursor(offset + u64::from(limit)))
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
                sort_by: sort_field.as_str().to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn get_disk(
        &self,
        principal: &AuthPrincipal,
        id: DiskId,
    ) -> CoreResult<Option<DiskRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rec = fetch_disk_by_id_tx(&mut tx, id, false).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn insert_disk(
        &self,
        principal: &AuthPrincipal,
        input: InsertDiskInput,
    ) -> CoreResult<DiskRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let state = if input.attached_instance_id.is_some() {
            "in_use"
        } else {
            "available"
        };

        let id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO attached_disks (
                tenant_user_id, cloud_account_id, region, attached_instance_id,
                cloud_name, arn, size_gb, iops, state, is_auto_snapshot, last_synced_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING id
            "#,
        )
        .bind(input.tenant_user_id.0)
        .bind(input.cloud_account_id.0)
        .bind(&input.region)
        .bind(input.attached_instance_id.map(|i| i.0))
        .bind(&input.cloud_name)
        .bind(input.arn.as_deref())
        .bind(input.size_gb)
        .bind(input.iops)
        .bind(state)
        .bind(input.is_auto_snapshot)
        .bind(input.synced_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let rec = fetch_disk_by_id_tx(&mut tx, DiskId(id), false)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "inserted disk not visible"))?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn mark_disk_attached(
        &self,
        principal: &AuthPrincipal,
        id: DiskId,
        instance_id: InstanceId,
        now: DateTime<Utc>,
    ) -> CoreResult<DiskRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let updated = sqlx::query(
            r#"
            UPDATE attached_disks
            SET attached_instance_id = $2,
                state = 'in_use',
                last_synced_at = $3
            WHERE id = $1 AND deleted_at IS NULL AND state <> 'deleted'
            "#,
        )
        .bind(id.0)
        .bind(instance_id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if updated.rows_affected() == 0 {
            return Err(CoreError::new(ErrorCode::NotFound, "disk not found"));
        }

        let rec = fetch_disk_by_id_tx(&mut tx, id, false)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "disk not found"))?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn mark_disk_detached(
        &self,
        principal: &AuthPrincipal,
        id: DiskId,
        now: DateTime<Utc>,
    ) -> CoreResult<DiskRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let updated = sqlx::query(
            r#"
            UPDATE attached_disks
            SET attached_instance_id = NULL,
                state = 'available',
                last_synced_at = $2
            WHERE id = $1 AND deleted_at IS NULL AND state <> 'deleted'
            "#,
        )
        .bind(id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if updated.rows_affected() == 0 {
            return Err(CoreError::new(ErrorCode::NotFound, "disk not found"));
        }

        let rec = fetch_disk_by_id_tx(&mut tx, id, false)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "disk not found"))?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn mark_disk_deleted(
        &self,
        principal: &AuthPrincipal,
        id: DiskId,
        now: DateTime<Utc>,
    ) -> CoreResult<DiskRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let updated = sqlx::query(
            r#"
            UPDATE attached_disks
            SET attached_instance_id = NULL,
                state = 'deleted',
                deleted_at = COALESCE(deleted_at, $2),
                last_synced_at = $2
            WHERE id = $1
            "#,
        )
        .bind(id.0)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if updated.rows_affected() == 0 {
            return Err(CoreError::new(ErrorCode::NotFound, "disk not found"));
        }

        let rec = fetch_disk_by_id_tx(&mut tx, id, true)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "disk not found"))?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn get_instance_network_target(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<InstanceNetworkTarget>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT id, cloud_account_id, aws_account_id, tenant_user_id, region,
                   availability_zone, cloud_name, arn, resource_generation,
                   bundle_id, blueprint_id, power_state, lifecycle_state,
                   ownership_status, ip_address_type, public_ipv4, ipv6_addresses,
                   is_static_ip, static_ip_name, destroy_protected, manual_lock,
                   circuit_breaker_locked, monitoring_excluded, version
            FROM instances
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(r) = row else {
            tx.rollback().await.ok();
            return Ok(None);
        };
        let target = row_to_instance_network_target(&r)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(Some(target))
    }

    pub async fn update_instance_ip_address_type(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        ip_address_type: IpAddressType,
        public_ipv4: Option<IpAddr>,
        ipv6_addresses: &[IpAddr],
        now: DateTime<Utc>,
    ) -> CoreResult<InstanceNetworkTarget> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let ip_type_str = match ip_address_type {
            IpAddressType::Dualstack => "dualstack",
            IpAddressType::Ipv4 => "ipv4",
            IpAddressType::Ipv6 => "ipv6",
        };
        let pub_v4 = public_ipv4.map(IpNet::from);
        let ipv6_nets: Vec<IpNet> = ipv6_addresses.iter().copied().map(IpNet::from).collect();

        let updated = sqlx::query(
            r#"
            UPDATE instances
            SET ip_address_type = $2,
                public_ipv4 = $3,
                ipv6_addresses = $4,
                version = version + 1,
                last_synced_at = $5
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(instance_id.0)
        .bind(ip_type_str)
        .bind(pub_v4)
        .bind(&ipv6_nets)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if updated.rows_affected() == 0 {
            return Err(CoreError::new(ErrorCode::NotFound, "instance not found"));
        }

        let row = sqlx::query(
            r#"
            SELECT id, cloud_account_id, aws_account_id, tenant_user_id, region,
                   availability_zone, cloud_name, arn, resource_generation,
                   bundle_id, blueprint_id, power_state, lifecycle_state,
                   ownership_status, ip_address_type, public_ipv4, ipv6_addresses,
                   is_static_ip, static_ip_name, destroy_protected, manual_lock,
                   circuit_breaker_locked, monitoring_excluded, version
            FROM instances
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let target = row_to_instance_network_target(&row)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(target)
    }

    pub async fn get_account_aws_id(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
    ) -> CoreResult<Option<(String, bool)>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            "SELECT aws_account_id, is_enabled FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(row.map(|r| (r.get("aws_account_id"), r.get("is_enabled"))))
    }

    pub async fn find_grant_for_user(
        &self,
        principal: &AuthPrincipal,
        user_id: UserId,
        account_id: AccountId,
    ) -> CoreResult<Option<UserAccountGrant>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            r#"
            SELECT id, tenant_user_id, cloud_account_id, allowed_actions,
                   allowed_regions, allowed_bundles, allowed_blueprints,
                   status, grant_version, expires_at
            FROM user_account_grants
            WHERE tenant_user_id = $1 AND cloud_account_id = $2
            "#,
        )
        .bind(user_id.0)
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let grant = row.map(|r| row_to_grant(&r)).transpose()?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(grant)
    }

    pub async fn list_firewall_rules(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Vec<FirewallRuleRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, instance_id, protocol, from_port, to_port,
                   cidrs, cidr_list_aliases, rule_source, sync_state, updated_at
            FROM firewall_rules
            WHERE instance_id = $1
            ORDER BY protocol ASC, from_port ASC, to_port ASC, id ASC
            "#,
        )
        .bind(instance_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let mut rules = Vec::with_capacity(rows.len());
        for row in rows {
            rules.push(row_to_firewall_rule(&row)?);
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(rules)
    }

    pub async fn replace_instance_firewall_rules(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        expected_version: i64,
        rules: &[FirewallRuleInput],
        sync_state: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<(i64, Vec<FirewallRuleRecord>)> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let inst_row = sqlx::query(
            r#"
            SELECT id, tenant_user_id, cloud_account_id, version
            FROM instances
            WHERE id = $1 AND deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(inst_row) = inst_row else {
            return Err(CoreError::new(ErrorCode::NotFound, "instance not found"));
        };
        let current_version: i64 = inst_row.try_get("version").map_err(map_db_err)?;
        if current_version != expected_version {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "firewall optimistic version mismatch: expected {expected_version}, found {current_version}"
                ),
            ));
        }

        let tenant_user_id: Uuid = inst_row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "cannot manage firewall on unassigned instance",
                )
            })?;
        let cloud_account_id: Uuid = inst_row.try_get("cloud_account_id").map_err(map_db_err)?;

        let new_version: i64 = sqlx::query_scalar(
            r#"
            UPDATE instances
            SET version = version + 1,
                last_synced_at = $2
            WHERE id = $1 AND deleted_at IS NULL
            RETURNING version
            "#,
        )
        .bind(instance_id.0)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        sqlx::query("DELETE FROM firewall_rules WHERE instance_id = $1")
            .bind(instance_id.0)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        let mut inserted = Vec::with_capacity(rules.len());
        for rule in rules {
            let mut combined_cidrs = rule.cidrs.clone();
            for v6 in &rule.ipv6_cidrs {
                if !combined_cidrs.contains(v6) {
                    combined_cidrs.push(v6.clone());
                }
            }
            let row = sqlx::query(
                r#"
                INSERT INTO firewall_rules (
                    instance_id, tenant_user_id, cloud_account_id, protocol,
                    from_port, to_port, cidrs, cidr_list_aliases, rule_source, sync_state, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'panel_managed', $9, $10)
                RETURNING id, instance_id, protocol, from_port, to_port,
                          cidrs, cidr_list_aliases, rule_source, sync_state, updated_at
                "#,
            )
            .bind(instance_id.0)
            .bind(tenant_user_id)
            .bind(cloud_account_id)
            .bind(&rule.protocol)
            .bind(rule.from_port)
            .bind(rule.to_port)
            .bind(&combined_cidrs)
            .bind(&rule.cidr_list_aliases)
            .bind(sync_state)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;
            inserted.push(row_to_firewall_rule(&row)?);
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok((new_version, inserted))
    }

    pub async fn mark_instance_firewall_sync_state(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        sync_state: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        sqlx::query(
            "UPDATE firewall_rules SET sync_state = $2, updated_at = $3 WHERE instance_id = $1",
        )
        .bind(instance_id.0)
        .bind(sync_state)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn list_firewall_templates(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<FirewallTemplateRecord>, PaginationMeta)> {
        let sort_field = FirewallTemplateSortField::parse(page.sort_by.as_deref())?;
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let limit = page.limit.clamp(1, 200);
        let offset = decode_offset_cursor(page.cursor.as_deref())?;

        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let total_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM firewall_templates")
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;

        let dir_sql = match sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT id, tenant_user_id, name, is_system_preset, is_host_firewall_template, rules_json, description, created_at, updated_at FROM firewall_templates ORDER BY ",
        );
        qb.push(sort_field.sql_col())
            .push(" ")
            .push(dir_sql)
            .push(", id ")
            .push(dir_sql)
            .push(" LIMIT ")
            .push_bind(i64::from(limit) + 1)
            .push(" OFFSET ")
            .push_bind(i64::try_from(offset).unwrap_or(i64::MAX));

        let rows = qb.build().fetch_all(&mut *tx).await.map_err(map_db_err)?;
        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        for row in rows.into_iter().take(limit as usize) {
            items.push(row_to_firewall_template(&row)?);
        }
        tx.commit().await.map_err(map_db_err)?;

        let next_cursor = if has_more {
            Some(encode_offset_cursor(offset + u64::from(limit)))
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
                sort_by: sort_field.as_str().to_string(),
                sort_dir,
            },
        ))
    }

    pub async fn get_firewall_template(
        &self,
        principal: &AuthPrincipal,
        id: Uuid,
    ) -> CoreResult<Option<FirewallTemplateRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let row = sqlx::query(
            "SELECT id, tenant_user_id, name, is_system_preset, is_host_firewall_template, rules_json, description, created_at, updated_at FROM firewall_templates WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let rec = row.map(|r| row_to_firewall_template(&r)).transpose()?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn create_firewall_template(
        &self,
        principal: &AuthPrincipal,
        input: CreateFirewallTemplateInput,
    ) -> CoreResult<FirewallTemplateRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rules_json = serde_json::to_value(&input.rules).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("failed to serialize firewall rules: {e}"),
            )
        })?;
        let row = sqlx::query(
            r#"
            INSERT INTO firewall_templates (
                tenant_user_id, name, is_system_preset, is_host_firewall_template, rules_json, description
            )
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING id, tenant_user_id, name, is_system_preset, is_host_firewall_template,
                      rules_json, description, created_at, updated_at
            "#,
        )
        .bind(input.tenant_user_id.map(|u| u.0))
        .bind(&input.name)
        .bind(input.is_system_preset)
        .bind(input.is_host_firewall_template)
        .bind(rules_json)
        .bind(&input.description)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let rec = row_to_firewall_template(&row)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn update_firewall_template(
        &self,
        principal: &AuthPrincipal,
        id: Uuid,
        name: &str,
        description: &str,
        rules: &[FirewallRuleInput],
    ) -> CoreResult<Option<FirewallTemplateRecord>> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let rules_json = serde_json::to_value(rules).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("failed to serialize firewall rules: {e}"),
            )
        })?;
        let row = sqlx::query(
            r#"
            UPDATE firewall_templates
            SET name = $2,
                description = $3,
                rules_json = $4,
                updated_at = now()
            WHERE id = $1
            RETURNING id, tenant_user_id, name, is_system_preset, is_host_firewall_template,
                      rules_json, description, created_at, updated_at
            "#,
        )
        .bind(id)
        .bind(name)
        .bind(description)
        .bind(rules_json)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let rec = row.map(|r| row_to_firewall_template(&r)).transpose()?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn delete_firewall_template(
        &self,
        principal: &AuthPrincipal,
        id: Uuid,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        let res = sqlx::query("DELETE FROM firewall_templates WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn ensure_host_private_boundary_template(
        &self,
        principal: &AuthPrincipal,
        name: &str,
        description: &str,
        rules: &[FirewallRuleInput],
    ) -> CoreResult<FirewallTemplateRecord> {
        let mut tx = begin_rls_tx(&self.pool, DbContext::for_principal(principal)).await?;
        if let Some(row) = sqlx::query(
            r#"
            SELECT id, tenant_user_id, name, is_system_preset, is_host_firewall_template,
                   rules_json, description, created_at, updated_at
            FROM firewall_templates
            WHERE is_system_preset = true AND is_host_firewall_template = true
            ORDER BY created_at ASC, id ASC
            LIMIT 1
            "#,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?
        {
            let rec = row_to_firewall_template(&row)?;
            tx.commit().await.map_err(map_db_err)?;
            return Ok(rec);
        }

        let rules_json = serde_json::to_value(rules).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("failed to serialize firewall rules: {e}"),
            )
        })?;
        let row = sqlx::query(
            r#"
            INSERT INTO firewall_templates (
                tenant_user_id, name, is_system_preset, is_host_firewall_template, rules_json, description
            )
            VALUES (NULL, $1, true, true, $2, $3)
            RETURNING id, tenant_user_id, name, is_system_preset, is_host_firewall_template,
                      rules_json, description, created_at, updated_at
            "#,
        )
        .bind(name)
        .bind(rules_json)
        .bind(description)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let rec = row_to_firewall_template(&row)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }
}

async fn fetch_static_ip_by_id_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: StaticIpId,
    include_deleted: bool,
) -> CoreResult<Option<StaticIpRecord>> {
    let row = sqlx::query(
        r#"
        SELECT s.id, s.external_id, s.tenant_user_id, s.cloud_account_id,
               ca.aws_account_id, s.region, s.cloud_name, s.arn,
               s.ip_address, s.attached_instance_id,
               i.cloud_name AS attached_instance_cloud_name,
               s.is_idle, s.lifecycle_state, s.last_synced_at,
               s.deleted_at, s.created_at, s.updated_at
        FROM static_ips s
        JOIN cloud_accounts ca ON ca.id = s.cloud_account_id
        LEFT JOIN instances i ON i.id = s.attached_instance_id AND i.deleted_at IS NULL
        WHERE s.id = $1 AND ($2 OR s.deleted_at IS NULL)
        "#,
    )
    .bind(id.0)
    .bind(include_deleted)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_db_err)?;
    row.map(|r| row_to_static_ip(&r)).transpose()
}

async fn fetch_disk_by_id_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: DiskId,
    include_deleted: bool,
) -> CoreResult<Option<DiskRecord>> {
    let row = sqlx::query(
        r#"
        SELECT d.id, d.external_id, d.tenant_user_id, d.cloud_account_id,
               ca.aws_account_id, d.region, d.cloud_name, d.arn,
               d.size_gb, d.iops, d.state, d.attached_instance_id,
               i.cloud_name AS attached_instance_cloud_name,
               d.is_auto_snapshot, d.last_synced_at, d.deleted_at, d.created_at
        FROM attached_disks d
        JOIN cloud_accounts ca ON ca.id = d.cloud_account_id
        LEFT JOIN instances i ON i.id = d.attached_instance_id AND i.deleted_at IS NULL
        WHERE d.id = $1 AND ($2 OR d.deleted_at IS NULL)
        "#,
    )
    .bind(id.0)
    .bind(include_deleted)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_db_err)?;
    row.map(|r| row_to_disk(&r)).transpose()
}

async fn fetch_dns_hints_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
) -> CoreResult<Vec<DnsBindingHint>> {
    let rows = sqlx::query(
        r#"
        SELECT id, instance_id, fqdn, record_mode, status
        FROM dns_bindings
        WHERE instance_id = $1
          AND deleted_at IS NULL
          AND status <> 'withdrawn'
        ORDER BY fqdn ASC, id ASC
        "#,
    )
    .bind(instance_id.0)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(DnsBindingHint {
            binding_id: DnsBindingId(r.try_get("id").map_err(map_db_err)?),
            instance_id: InstanceId(r.try_get("instance_id").map_err(map_db_err)?),
            fqdn: r.try_get("fqdn").map_err(map_db_err)?,
            record_mode: r.try_get("record_mode").map_err(map_db_err)?,
            status: r.try_get("status").map_err(map_db_err)?,
        });
    }
    Ok(out)
}

fn row_to_static_ip(r: &PgRow) -> CoreResult<StaticIpRecord> {
    let ip_net: IpNet = r.try_get("ip_address").map_err(map_db_err)?;
    Ok(StaticIpRecord {
        id: StaticIpId(r.try_get("id").map_err(map_db_err)?),
        external_id: r.try_get("external_id").map_err(map_db_err)?,
        tenant_user_id: r
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId),
        cloud_account_id: AccountId(r.try_get("cloud_account_id").map_err(map_db_err)?),
        aws_account_id: r.try_get("aws_account_id").map_err(map_db_err)?,
        region: r.try_get("region").map_err(map_db_err)?,
        cloud_name: r.try_get("cloud_name").map_err(map_db_err)?,
        arn: r.try_get("arn").map_err(map_db_err)?,
        ip_address: ip_net.addr(),
        attached_instance_id: r
            .try_get::<Option<Uuid>, _>("attached_instance_id")
            .map_err(map_db_err)?
            .map(InstanceId),
        attached_instance_cloud_name: r
            .try_get("attached_instance_cloud_name")
            .map_err(map_db_err)?,
        is_idle: r.try_get("is_idle").map_err(map_db_err)?,
        lifecycle_state: r.try_get("lifecycle_state").map_err(map_db_err)?,
        last_synced_at: r.try_get("last_synced_at").map_err(map_db_err)?,
        deleted_at: r.try_get("deleted_at").map_err(map_db_err)?,
        created_at: r.try_get("created_at").map_err(map_db_err)?,
        updated_at: r.try_get("updated_at").map_err(map_db_err)?,
        dns_binding_hints: Vec::new(),
    })
}

fn row_to_disk(r: &PgRow) -> CoreResult<DiskRecord> {
    let attached_instance_id = r
        .try_get::<Option<Uuid>, _>("attached_instance_id")
        .map_err(map_db_err)?
        .map(InstanceId);
    let state: String = r.try_get("state").map_err(map_db_err)?;
    let orphan_cost_warning = attached_instance_id.is_none() && state != "deleted";
    Ok(DiskRecord {
        id: DiskId(r.try_get("id").map_err(map_db_err)?),
        external_id: r.try_get("external_id").map_err(map_db_err)?,
        tenant_user_id: r
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId),
        cloud_account_id: AccountId(r.try_get("cloud_account_id").map_err(map_db_err)?),
        aws_account_id: r.try_get("aws_account_id").map_err(map_db_err)?,
        region: r.try_get("region").map_err(map_db_err)?,
        cloud_name: r.try_get("cloud_name").map_err(map_db_err)?,
        arn: r.try_get("arn").map_err(map_db_err)?,
        size_gb: r.try_get("size_gb").map_err(map_db_err)?,
        iops: r.try_get("iops").map_err(map_db_err)?,
        state,
        attached_instance_id,
        attached_instance_cloud_name: r
            .try_get("attached_instance_cloud_name")
            .map_err(map_db_err)?,
        is_system_disk: false,
        is_auto_snapshot: r.try_get("is_auto_snapshot").map_err(map_db_err)?,
        orphan_cost_warning,
        last_synced_at: r.try_get("last_synced_at").map_err(map_db_err)?,
        deleted_at: r.try_get("deleted_at").map_err(map_db_err)?,
        created_at: r.try_get("created_at").map_err(map_db_err)?,
    })
}

fn row_to_instance_network_target(r: &PgRow) -> CoreResult<InstanceNetworkTarget> {
    let power_raw: String = r.try_get("power_state").map_err(map_db_err)?;
    let lc_raw: String = r.try_get("lifecycle_state").map_err(map_db_err)?;
    let own_raw: String = r.try_get("ownership_status").map_err(map_db_err)?;
    let ip_type_raw: String = r.try_get("ip_address_type").map_err(map_db_err)?;
    let pub_v4 = r
        .try_get::<Option<IpNet>, _>("public_ipv4")
        .map_err(map_db_err)?
        .map(|n| n.addr());
    let ipv6_nets: Vec<IpNet> = r.try_get("ipv6_addresses").map_err(map_db_err)?;

    Ok(InstanceNetworkTarget {
        id: InstanceId(r.try_get("id").map_err(map_db_err)?),
        cloud_account_id: AccountId(r.try_get("cloud_account_id").map_err(map_db_err)?),
        aws_account_id: r.try_get("aws_account_id").map_err(map_db_err)?,
        tenant_user_id: r
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId),
        region: r.try_get("region").map_err(map_db_err)?,
        availability_zone: r.try_get("availability_zone").map_err(map_db_err)?,
        cloud_name: r.try_get("cloud_name").map_err(map_db_err)?,
        arn: r.try_get("arn").map_err(map_db_err)?,
        resource_generation: r.try_get("resource_generation").map_err(map_db_err)?,
        bundle_id: r.try_get("bundle_id").map_err(map_db_err)?,
        blueprint_id: r.try_get("blueprint_id").map_err(map_db_err)?,
        power_state: parse_power_state(&power_raw)?,
        lifecycle_state: parse_lifecycle_state(&lc_raw)?,
        ownership_status: parse_ownership_status(&own_raw)?,
        ip_address_type: parse_ip_address_type(&ip_type_raw)?,
        public_ipv4: pub_v4,
        ipv6_addresses: ipv6_nets.into_iter().map(|n| n.addr()).collect(),
        is_static_ip: r.try_get("is_static_ip").map_db_err_ctx()?,
        static_ip_name: r.try_get("static_ip_name").map_err(map_db_err)?,
        destroy_protected: r.try_get("destroy_protected").map_err(map_db_err)?,
        manual_lock: r.try_get("manual_lock").map_err(map_db_err)?,
        circuit_breaker_locked: r.try_get("circuit_breaker_locked").map_err(map_db_err)?,
        monitoring_excluded: r.try_get("monitoring_excluded").map_err(map_db_err)?,
        version: r.try_get("version").map_err(map_db_err)?,
    })
}

trait MapDbErrExt<T> {
    fn map_db_err_ctx(self) -> CoreResult<T>;
}

impl<T> MapDbErrExt<T> for Result<T, sqlx::Error> {
    fn map_db_err_ctx(self) -> CoreResult<T> {
        self.map_err(map_db_err)
    }
}

fn row_to_grant(r: &PgRow) -> CoreResult<UserAccountGrant> {
    let status_raw: String = r.try_get("status").map_err(map_db_err)?;
    let status = match status_raw.as_str() {
        "active" => GrantStatus::Active,
        "revoked" => GrantStatus::Revoked,
        "frozen" => GrantStatus::Frozen,
        other => {
            return Err(CoreError::new(
                ErrorCode::DatabaseError,
                format!("unknown grant status: {other}"),
            ))
        }
    };
    Ok(UserAccountGrant {
        id: cp_core::GrantId(r.try_get("id").map_err(map_db_err)?),
        tenant_user_id: UserId(r.try_get("tenant_user_id").map_err(map_db_err)?),
        cloud_account_id: AccountId(r.try_get("cloud_account_id").map_err(map_db_err)?),
        allowed_actions: r.try_get("allowed_actions").map_err(map_db_err)?,
        allowed_regions: r.try_get("allowed_regions").map_err(map_db_err)?,
        allowed_bundles: r.try_get("allowed_bundles").map_err(map_db_err)?,
        allowed_blueprints: r.try_get("allowed_blueprints").map_err(map_db_err)?,
        status,
        grant_version: r.try_get("grant_version").map_err(map_db_err)?,
        expires_at: r.try_get("expires_at").map_err(map_db_err)?,
    })
}

fn row_to_firewall_rule(r: &PgRow) -> CoreResult<FirewallRuleRecord> {
    let raw_cidrs: Vec<String> = r.try_get("cidrs").map_err(map_db_err)?;
    let mut ipv4_cidrs = Vec::new();
    let mut ipv6_cidrs = Vec::new();
    for cidr in raw_cidrs {
        if let Ok(IpNet::V6(_)) = cidr.parse::<IpNet>() {
            ipv6_cidrs.push(cidr);
        } else {
            ipv4_cidrs.push(cidr);
        }
    }
    Ok(FirewallRuleRecord {
        id: r.try_get("id").map_err(map_db_err)?,
        instance_id: InstanceId(r.try_get("instance_id").map_err(map_db_err)?),
        protocol: r.try_get("protocol").map_err(map_db_err)?,
        from_port: r.try_get("from_port").map_err(map_db_err)?,
        to_port: r.try_get("to_port").map_err(map_db_err)?,
        cidrs: ipv4_cidrs,
        ipv6_cidrs,
        cidr_list_aliases: r.try_get("cidr_list_aliases").map_err(map_db_err)?,
        rule_source: r.try_get("rule_source").map_err(map_db_err)?,
        sync_state: r.try_get("sync_state").map_err(map_db_err)?,
        updated_at: r.try_get("updated_at").map_err(map_db_err)?,
    })
}

fn row_to_firewall_template(r: &PgRow) -> CoreResult<FirewallTemplateRecord> {
    let rules_val: serde_json::Value = r.try_get("rules_json").map_err(map_db_err)?;
    let rules: Vec<FirewallRuleInput> = serde_json::from_value(rules_val).map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid firewall_templates.rules_json: {e}"),
        )
    })?;
    Ok(FirewallTemplateRecord {
        id: r.try_get("id").map_err(map_db_err)?,
        tenant_user_id: r
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId),
        name: r.try_get("name").map_err(map_db_err)?,
        is_system_preset: r.try_get("is_system_preset").map_err(map_db_err)?,
        is_host_firewall_template: r.try_get("is_host_firewall_template").map_err(map_db_err)?,
        rules,
        description: r.try_get("description").map_err(map_db_err)?,
        created_at: r.try_get("created_at").map_err(map_db_err)?,
        updated_at: r.try_get("updated_at").map_err(map_db_err)?,
    })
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
        "unknown" => Ok(InstancePowerState::Unknown),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown power_state: {other}"),
        )),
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
            format!("unknown lifecycle_state: {other}"),
        )),
    }
}

fn parse_ownership_status(raw: &str) -> CoreResult<OwnershipStatus> {
    match raw {
        "assigned" => Ok(OwnershipStatus::Assigned),
        "unassigned" => Ok(OwnershipStatus::Unassigned),
        "transferred_out" => Ok(OwnershipStatus::TransferredOut),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown ownership_status: {other}"),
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
            format!("unknown ip_address_type: {other}"),
        )),
    }
}

fn encode_offset_cursor(offset: u64) -> String {
    format!("off_{offset}")
}

fn decode_offset_cursor(cursor: Option<&str>) -> CoreResult<u64> {
    let Some(raw) = cursor.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(0);
    };
    if let Some(rest) = raw.strip_prefix("off_") {
        return rest.parse::<u64>().map_err(|_| {
            CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")
                .with_detail("cursor", "malformed offset cursor")
        });
    }
    Err(
        CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")
            .with_detail("cursor", "unrecognized cursor format"),
    )
}

fn map_db_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if let Some(code) = db_err.code() {
            match code.as_ref() {
                "23505" => {
                    return CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!("resource already exists: {}", db_err.message()),
                    );
                }
                "23503" => {
                    return CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!(
                            "referenced resource or grant constraint failed: {}",
                            db_err.message()
                        ),
                    );
                }
                "42501" => {
                    return CoreError::new(
                        ErrorCode::Forbidden,
                        "row-level security policy denied access to resource",
                    );
                }
                _ => {}
            }
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("database error: {err}"))
}
