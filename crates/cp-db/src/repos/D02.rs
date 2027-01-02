//! Task D02: Compute instances list/detail/filter/sort/cursor-pagination, DB-authoritative tags & notes,
//! state reconciliation updates, and unmonitor repository (`VM-02`, `VM-03`).

use crate::db::{begin_rls_tx, begin_worker_tx, DbPools};
use async_trait::async_trait;
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, CloudCallContext, CoreError,
    CoreResult, CredentialId, DnsBindingId, ErrorCode, InstanceActiveLockType, InstanceEntity,
    InstanceId, InstanceLifecycleState, InstancePlatform, InstancePowerState, InstanceRepo,
    IpAddressType, JobId, JobState, OwnershipStatus, PageRequest, PaginationMeta, RequestId,
    SortDir, StaticIpId, UserId,
};
use ipnet::IpNet;
use rust_decimal::prelude::ToPrimitive;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, QueryBuilder, Row, Transaction};
use std::collections::BTreeMap;
use std::net::IpAddr;
use uuid::Uuid;

pub const INTERNAL_NOTES_TAG_KEY: &str = "__cp_notes";
pub const DEFAULT_INSTANCE_LIMIT: u32 = 50;
pub const MAX_INSTANCE_LIMIT: u32 = 200;
const MAX_TAGS_COUNT: usize = 50;

#[derive(Clone, Debug)]
pub struct D02Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl D02Repo {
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
    pub fn from_pools(pools: &DbPools) -> Self {
        Self::new(pools.app.clone()).with_system_pool(pools.system.clone())
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn system_pool(&self) -> &PgPool {
        self.system_pool.as_ref().unwrap_or(&self.pool)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceSortField {
    CreatedAt,
    Alias,
    State,
    Region,
    TrafficUsedBytes,
    ExpiresAt,
}

impl InstanceSortField {
    pub fn parse(raw: Option<&str>) -> CoreResult<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("created_at") => Ok(Self::CreatedAt),
            Some("alias") | Some("display_alias") => Ok(Self::Alias),
            Some("state") | Some("power_state") => Ok(Self::State),
            Some("region") => Ok(Self::Region),
            Some("traffic_used_bytes") => Ok(Self::TrafficUsedBytes),
            Some("expires_at") => Ok(Self::ExpiresAt),
            Some(other) => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported sort_by field: {other}"),
            )
            .with_detail(
                "sort_by",
                "must be one of created_at, alias, state, region, traffic_used_bytes, expires_at",
            )),
        }
    }

    #[must_use]
    pub const fn as_api_str(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::Alias => "alias",
            Self::State => "state",
            Self::Region => "region",
            Self::TrafficUsedBytes => "traffic_used_bytes",
            Self::ExpiresAt => "expires_at",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct InstanceListFilter {
    pub account_id: Option<AccountId>,
    pub region: Option<String>,
    pub power_state: Option<InstancePowerState>,
    pub ip: Option<String>,
    pub q: Option<String>,
    pub owner_user_id: Option<UserId>,
    pub tags: Option<BTreeMap<String, String>>,
    pub expires_before: Option<DateTime<Utc>>,
    pub expires_after: Option<DateTime<Utc>>,
    pub monitored: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceSummaryRecord {
    pub entity: InstanceEntity,
    pub account_alias: String,
    pub owner_username: Option<String>,
    pub active_lock_types: Vec<InstanceActiveLockType>,
    pub traffic_used_bytes: Option<i64>,
    pub traffic_quota_bytes: Option<i64>,
    pub expires_at: Option<DateTime<Utc>>,
    pub notes: Option<String>,
    pub has_active_maintenance_lock: bool,
    pub has_unknown_job: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceJobSummaryRecord {
    pub id: JobId,
    pub batch_id: Option<cp_core::BatchId>,
    pub job_type: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub target_generation: Option<i64>,
    pub status: JobState,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub cloud_operation_id: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub next_retry_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstanceDetailRecord {
    pub summary: InstanceSummaryRecord,
    pub cpu_count: i32,
    pub ram_size_gb: f64,
    pub disk_size_gb: i32,
    pub ssh_key_name: Option<String>,
    pub static_ip_id: Option<StaticIpId>,
    pub dns_binding_ids: Vec<DnsBindingId>,
    pub recent_jobs: Vec<InstanceJobSummaryRecord>,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateInstanceMetadataInput {
    pub alias: Option<String>,
    pub tags: Option<BTreeMap<String, String>>,
    /// `None` = leave notes untouched; `Some(None)` = clear notes; `Some(Some(s))` = set notes.
    pub notes: Option<Option<String>>,
    pub protection_locked: Option<bool>,
    pub auto_destroy_authorized: Option<bool>,
    pub expected_generation: Option<i64>,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct InstanceCloudReconcilePatch {
    pub power_state: InstancePowerState,
    pub public_ipv4: Option<IpAddr>,
    pub private_ipv4: Option<IpAddr>,
    pub ipv6_addresses: Vec<IpAddr>,
    pub is_static_ip: Option<bool>,
    pub availability_zone: Option<String>,
    pub arn: Option<String>,
    pub circuit_breaker_locked: Option<bool>,
    pub manual_lock: Option<bool>,
    pub synced_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct InstanceAuthzSnapshot {
    pub entity: InstanceEntity,
    pub has_active_maintenance_lock: bool,
    pub has_unknown_job: bool,
    pub has_active_deletion_countdown: bool,
    pub notes: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnmonitorResult {
    pub instance: InstanceSummaryRecord,
    pub cancelled_countdowns: u64,
    pub paused_schedules: u64,
    pub disabled_snapshot_policies: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct InstanceCursorPayload {
    sort_value: Value,
    tie_id: String,
}

fn encode_cursor(payload: &InstanceCursorPayload) -> CoreResult<String> {
    let raw = serde_json::to_vec(payload).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to serialize instance cursor: {e}"),
        )
    })?;
    Ok(base64url_encode(&raw))
}

fn decode_cursor(raw: &str) -> CoreResult<InstanceCursorPayload> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(
            CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")
                .with_detail("cursor", "empty or exceeds maximum length"),
        );
    }
    let bytes = base64url_decode(trimmed).ok_or_else(|| {
        CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")
            .with_detail("cursor", "malformed base64url encoding")
    })?;
    serde_json::from_slice::<InstanceCursorPayload>(&bytes).map_err(|_| {
        CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")
            .with_detail("cursor", "malformed cursor payload")
    })
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk.len() > 2 {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk.len() > 3 {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

fn audit_identity_and_entry_point(principal: &AuthPrincipal) -> (&'static str, &'static str) {
    match principal.identity_type {
        AuthIdentityType::Session => ("session", "ui"),
        AuthIdentityType::ApiToken => ("api_token", "api_token"),
        AuthIdentityType::Cli => ("cli", "cli"),
        AuthIdentityType::Scheduler => ("scheduler", "scheduler"),
        AuthIdentityType::System => ("system", "worker"),
    }
}

fn map_db_err(context: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                format!("{context}: unique constraint conflict"),
            );
        }
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(
                ErrorCode::Forbidden,
                format!("{context}: permission denied by database policy"),
            );
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}

#[must_use]
pub fn power_state_to_str(s: InstancePowerState) -> &'static str {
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

pub fn power_state_from_str(raw: &str) -> CoreResult<InstancePowerState> {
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
            format!("invalid power_state in DB: {other}"),
        )),
    }
}

fn lifecycle_state_from_str(raw: &str) -> CoreResult<InstanceLifecycleState> {
    match raw {
        "creating" => Ok(InstanceLifecycleState::Creating),
        "active" => Ok(InstanceLifecycleState::Active),
        "unmonitored" => Ok(InstanceLifecycleState::Unmonitored),
        "suspected_missing" => Ok(InstanceLifecycleState::SuspectedMissing),
        "archived_missing" => Ok(InstanceLifecycleState::ArchivedMissing),
        "deleting" => Ok(InstanceLifecycleState::Deleting),
        "deleted" => Ok(InstanceLifecycleState::Deleted),
        "transferring" => Ok(InstanceLifecycleState::Transferring),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid lifecycle_state in DB: {other}"),
        )),
    }
}

fn ownership_status_from_str(raw: &str) -> CoreResult<OwnershipStatus> {
    match raw {
        "assigned" => Ok(OwnershipStatus::Assigned),
        "unassigned" => Ok(OwnershipStatus::Unassigned),
        "transferred_out" => Ok(OwnershipStatus::TransferredOut),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid ownership_status in DB: {other}"),
        )),
    }
}

fn platform_from_str(raw: &str) -> CoreResult<InstancePlatform> {
    match raw {
        "linux" => Ok(InstancePlatform::Linux),
        "windows" => Ok(InstancePlatform::Windows),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid platform in DB: {other}"),
        )),
    }
}

fn ip_type_from_str(raw: &str) -> CoreResult<IpAddressType> {
    match raw {
        "dualstack" => Ok(IpAddressType::Dualstack),
        "ipv4" => Ok(IpAddressType::Ipv4),
        "ipv6" => Ok(IpAddressType::Ipv6),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid ip_address_type in DB: {other}"),
        )),
    }
}

fn job_state_from_str(raw: &str) -> CoreResult<JobState> {
    match raw {
        "queued" => Ok(JobState::Queued),
        "running" => Ok(JobState::Running),
        "waiting_cloud" => Ok(JobState::WaitingCloud),
        "waiting_verification" => Ok(JobState::WaitingVerification),
        "retrying" => Ok(JobState::Retrying),
        "succeeded" => Ok(JobState::Succeeded),
        "failed" => Ok(JobState::Failed),
        "cancelled" => Ok(JobState::Cancelled),
        "unknown_outcome" => Ok(JobState::UnknownOutcome),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid job status in DB: {other}"),
        )),
    }
}

fn current_billing_month_utc(now: DateTime<Utc>) -> NaiveDate {
    let d = now.date_naive();
    NaiveDate::from_ymd_opt(d.year(), d.month(), 1).unwrap_or(d)
}

fn extract_tags_and_notes(raw: &Value) -> (BTreeMap<String, String>, Option<String>) {
    let mut tags = BTreeMap::new();
    let mut notes = None;
    if let Some(obj) = raw.as_object() {
        for (k, v) in obj {
            if k == INTERNAL_NOTES_TAG_KEY {
                if let Some(s) = v.as_str() {
                    if !s.is_empty() {
                        notes = Some(s.to_string());
                    }
                }
            } else if let Some(s) = v.as_str() {
                tags.insert(k.clone(), s.to_string());
            } else {
                tags.insert(k.clone(), v.to_string());
            }
        }
    }
    (tags, notes)
}

fn build_tags_json_with_notes(
    tags: &BTreeMap<String, String>,
    notes: Option<&str>,
) -> CoreResult<Value> {
    if tags.len() > MAX_TAGS_COUNT {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("tags may contain at most {MAX_TAGS_COUNT} entries"),
        )
        .with_detail("tags", "too many tags"));
    }
    let mut map = serde_json::Map::new();
    for (k, v) in tags {
        if k == INTERNAL_NOTES_TAG_KEY {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "reserved tag key is not allowed",
            )
            .with_detail("tags", "reserved tag key"));
        }
        if k.trim().is_empty() || k.len() > 128 || v.len() > 256 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "tag key must be 1..=128 chars and value <= 256 chars",
            )
            .with_detail("tags", "invalid tag key or value length"));
        }
        map.insert(k.clone(), Value::String(v.clone()));
    }
    if let Some(n) = notes {
        if n.len() > 2000 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "notes must be at most 2000 characters",
            )
            .with_detail("notes", "exceeds 2000 characters"));
        }
        if !n.is_empty() {
            map.insert(
                INTERNAL_NOTES_TAG_KEY.to_string(),
                Value::String(n.to_string()),
            );
        }
    }
    Ok(Value::Object(map))
}

fn compute_active_lock_types(
    circuit_breaker_locked: bool,
    has_active_maintenance_lock: bool,
    manual_lock: bool,
    destroy_protected: bool,
    has_active_deletion_countdown: bool,
) -> Vec<InstanceActiveLockType> {
    let mut out = Vec::new();
    if circuit_breaker_locked {
        out.push(InstanceActiveLockType::Breaker);
    }
    if has_active_maintenance_lock {
        out.push(InstanceActiveLockType::Maintenance);
    }
    if manual_lock {
        out.push(InstanceActiveLockType::ManualStop);
    }
    if destroy_protected {
        out.push(InstanceActiveLockType::Protection);
    }
    if has_active_deletion_countdown {
        out.push(InstanceActiveLockType::DeletionCountdown);
    }
    out
}

fn row_to_instance_entity(row: &PgRow) -> CoreResult<(InstanceEntity, Option<String>)> {
    let aws_acc_raw: String = row
        .try_get("aws_account_id")
        .map_err(|e| map_db_err("inst aws_account_id", e))?;
    let aws_account_id = AwsAccountId::parse(&aws_acc_raw)
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, e))?;
    let platform_str: String = row
        .try_get("platform")
        .map_err(|e| map_db_err("inst platform", e))?;
    let power_str: String = row
        .try_get("power_state")
        .map_err(|e| map_db_err("inst power_state", e))?;
    let lc_str: String = row
        .try_get("lifecycle_state")
        .map_err(|e| map_db_err("inst lifecycle_state", e))?;
    let own_str: String = row
        .try_get("ownership_status")
        .map_err(|e| map_db_err("inst ownership_status", e))?;
    let ip_type_str: String = row
        .try_get("ip_address_type")
        .map_err(|e| map_db_err("inst ip_address_type", e))?;
    let pub_v4: Option<IpNet> = row
        .try_get("public_ipv4")
        .map_err(|e| map_db_err("inst public_ipv4", e))?;
    let priv_v4: Option<IpNet> = row
        .try_get("private_ipv4")
        .map_err(|e| map_db_err("inst private_ipv4", e))?;
    let ipv6_nets: Vec<IpNet> = row
        .try_get("ipv6_addresses")
        .map_err(|e| map_db_err("inst ipv6_addresses", e))?;
    let tags_val: Value = row
        .try_get("tags")
        .map_err(|e| map_db_err("inst tags", e))?;
    let (tags, notes) = extract_tags_and_notes(&tags_val);

    let entity = InstanceEntity {
        id: InstanceId(row.try_get("id").map_err(|e| map_db_err("inst id", e))?),
        external_id: row
            .try_get("external_id")
            .map_err(|e| map_db_err("inst external_id", e))?,
        cloud_account_id: AccountId(
            row.try_get("cloud_account_id")
                .map_err(|e| map_db_err("inst cloud_account_id", e))?,
        ),
        tenant_user_id: row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(|e| map_db_err("inst tenant_user_id", e))?
            .map(UserId),
        aws_account_id,
        region: row
            .try_get("region")
            .map_err(|e| map_db_err("inst region", e))?,
        availability_zone: row
            .try_get("availability_zone")
            .map_err(|e| map_db_err("inst availability_zone", e))?,
        cloud_name: row
            .try_get("cloud_name")
            .map_err(|e| map_db_err("inst cloud_name", e))?,
        display_alias: row
            .try_get("display_alias")
            .map_err(|e| map_db_err("inst display_alias", e))?,
        arn: row.try_get("arn").map_err(|e| map_db_err("inst arn", e))?,
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_db_err("inst resource_generation", e))?,
        cloud_created_at: row
            .try_get("cloud_created_at")
            .map_err(|e| map_db_err("inst cloud_created_at", e))?,
        platform: platform_from_str(&platform_str)?,
        blueprint_id: row
            .try_get("blueprint_id")
            .map_err(|e| map_db_err("inst blueprint_id", e))?,
        bundle_id: row
            .try_get("bundle_id")
            .map_err(|e| map_db_err("inst bundle_id", e))?,
        equivalence_group_key: row
            .try_get("equivalence_group_key")
            .map_err(|e| map_db_err("inst equivalence_group_key", e))?,
        power_state: power_state_from_str(&power_str)?,
        lifecycle_state: lifecycle_state_from_str(&lc_str)?,
        ownership_status: ownership_status_from_str(&own_str)?,
        ip_address_type: ip_type_from_str(&ip_type_str)?,
        public_ipv4: pub_v4.map(|n| n.addr()),
        private_ipv4: priv_v4.map(|n| n.addr()),
        ipv6_addresses: ipv6_nets.into_iter().map(|n| n.addr()).collect(),
        is_static_ip: row
            .try_get("is_static_ip")
            .map_err(|e| map_db_err("inst is_static_ip", e))?,
        static_ip_name: row
            .try_get("static_ip_name")
            .map_err(|e| map_db_err("inst static_ip_name", e))?,
        destroy_protected: row
            .try_get("destroy_protected")
            .map_err(|e| map_db_err("inst destroy_protected", e))?,
        monitoring_excluded: row
            .try_get("monitoring_excluded")
            .map_err(|e| map_db_err("inst monitoring_excluded", e))?,
        auto_destroy_authorized: row
            .try_get("auto_destroy_authorized")
            .map_err(|e| map_db_err("inst auto_destroy_authorized", e))?,
        manual_lock: row
            .try_get("manual_lock")
            .map_err(|e| map_db_err("inst manual_lock", e))?,
        manual_lock_reason: row
            .try_get("manual_lock_reason")
            .map_err(|e| map_db_err("inst manual_lock_reason", e))?,
        manual_lock_expires_at: row
            .try_get("manual_lock_expires_at")
            .map_err(|e| map_db_err("inst manual_lock_expires_at", e))?,
        circuit_breaker_locked: row
            .try_get("circuit_breaker_locked")
            .map_err(|e| map_db_err("inst circuit_breaker_locked", e))?,
        tags,
        version: row
            .try_get("version")
            .map_err(|e| map_db_err("inst version", e))?,
        last_synced_at: row
            .try_get("last_synced_at")
            .map_err(|e| map_db_err("inst last_synced_at", e))?,
        deleted_at: row
            .try_get("deleted_at")
            .map_err(|e| map_db_err("inst deleted_at", e))?,
    };

    Ok((entity, notes))
}

fn row_to_summary_record(row: &PgRow) -> CoreResult<InstanceSummaryRecord> {
    let (entity, notes) = row_to_instance_entity(row)?;
    let account_alias: String = row
        .try_get::<Option<String>, _>("account_alias")
        .map_err(|e| map_db_err("inst account_alias", e))?
        .unwrap_or_else(|| entity.cloud_account_id.0.to_string());
    let owner_username: Option<String> = row
        .try_get("owner_username")
        .map_err(|e| map_db_err("inst owner_username", e))?;
    let has_active_maintenance_lock: bool = row
        .try_get("has_active_maintenance_lock")
        .map_err(|e| map_db_err("inst has_active_maintenance_lock", e))?;
    let has_active_deletion_countdown: bool = row
        .try_get("has_active_deletion_countdown")
        .map_err(|e| map_db_err("inst has_active_deletion_countdown", e))?;
    let has_unknown_job: bool = row
        .try_get("has_unknown_job")
        .map_err(|e| map_db_err("inst has_unknown_job", e))?;
    let traffic_used_bytes: Option<i64> = row
        .try_get("traffic_used_bytes")
        .map_err(|e| map_db_err("inst traffic_used_bytes", e))?;
    let traffic_quota_bytes: Option<i64> = row
        .try_get("traffic_quota_bytes")
        .map_err(|e| map_db_err("inst traffic_quota_bytes", e))?;
    let expires_at: Option<DateTime<Utc>> = row
        .try_get("expires_at")
        .map_err(|e| map_db_err("inst expires_at", e))?;
    let created_at: DateTime<Utc> = row
        .try_get("created_at")
        .map_err(|e| map_db_err("inst created_at", e))?;
    let updated_at: DateTime<Utc> = row
        .try_get("updated_at")
        .map_err(|e| map_db_err("inst updated_at", e))?;

    let active_lock_types = compute_active_lock_types(
        entity.circuit_breaker_locked,
        has_active_maintenance_lock,
        entity.manual_lock,
        entity.destroy_protected,
        has_active_deletion_countdown,
    );

    Ok(InstanceSummaryRecord {
        entity,
        account_alias,
        owner_username,
        active_lock_types,
        traffic_used_bytes,
        traffic_quota_bytes,
        expires_at,
        notes,
        has_active_maintenance_lock,
        has_unknown_job,
        created_at,
        updated_at,
    })
}

fn push_instance_filter_predicates(qb: &mut QueryBuilder<Postgres>, filter: &InstanceListFilter) {
    qb.push(" WHERE i.deleted_at IS NULL");

    if let Some(acc_id) = filter.account_id {
        qb.push(" AND i.cloud_account_id = ");
        qb.push_bind(acc_id.0);
    }
    if let Some(ref region) = filter.region {
        let trimmed = region.trim();
        if !trimmed.is_empty() {
            qb.push(" AND i.region = ");
            qb.push_bind(trimmed.to_string());
        }
    }
    if let Some(state) = filter.power_state {
        qb.push(" AND i.power_state = ");
        qb.push_bind(power_state_to_str(state));
    }
    if let Some(monitored) = filter.monitored {
        qb.push(" AND i.monitoring_excluded = ");
        qb.push_bind(!monitored);
    }
    if let Some(owner) = filter.owner_user_id {
        qb.push(" AND i.tenant_user_id = ");
        qb.push_bind(owner.0);
    }
    if let Some(ref ip) = filter.ip {
        let trimmed = ip.trim();
        if !trimmed.is_empty() {
            let pat = format!("%{trimmed}%");
            qb.push(" AND (host(i.public_ipv4) ILIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR host(i.private_ipv4) ILIKE ");
            qb.push_bind(pat.clone());
            qb.push(
                " OR EXISTS (SELECT 1 FROM unnest(i.ipv6_addresses) AS v6 WHERE host(v6) ILIKE ",
            );
            qb.push_bind(pat);
            qb.push("))");
        }
    }
    if let Some(ref q) = filter.q {
        let trimmed = q.trim();
        if !trimmed.is_empty() {
            let pat = format!("%{trimmed}%");
            qb.push(" AND (i.display_alias ILIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR i.cloud_name ILIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR COALESCE(i.arn, '') ILIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR COALESCE(host(i.public_ipv4), '') ILIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR COALESCE(host(i.private_ipv4), '') ILIKE ");
            qb.push_bind(pat.clone());
            qb.push(" OR i.tags::text ILIKE ");
            qb.push_bind(pat);
            qb.push(")");
        }
    }
    if let Some(ref tags) = filter.tags {
        if !tags.is_empty() {
            let tags_json = serde_json::to_value(tags).unwrap_or_else(|_| json!({}));
            qb.push(" AND i.tags @> ");
            qb.push_bind(tags_json);
        }
    }
    if let Some(before) = filter.expires_before {
        qb.push(" AND exp.expires_at IS NOT NULL AND exp.expires_at <= ");
        qb.push_bind(before);
    }
    if let Some(after) = filter.expires_after {
        qb.push(" AND exp.expires_at IS NOT NULL AND exp.expires_at >= ");
        qb.push_bind(after);
    }
}

fn build_cursor_from_summary(
    item: &InstanceSummaryRecord,
    sort_field: InstanceSortField,
) -> CoreResult<String> {
    let sort_value = match sort_field {
        InstanceSortField::CreatedAt => Value::String(item.created_at.to_rfc3339()),
        InstanceSortField::Alias => Value::String(item.entity.display_alias.clone()),
        InstanceSortField::State => {
            Value::String(power_state_to_str(item.entity.power_state).to_string())
        }
        InstanceSortField::Region => Value::String(item.entity.region.clone()),
        InstanceSortField::TrafficUsedBytes => json!(item.traffic_used_bytes.unwrap_or(-1)),
        InstanceSortField::ExpiresAt => Value::String(item.expires_at.map_or_else(
            || "9999-12-31T23:59:59+00:00".to_string(),
            |dt| dt.to_rfc3339(),
        )),
    };
    encode_cursor(&InstanceCursorPayload {
        sort_value,
        tie_id: item.entity.id.0.to_string(),
    })
}

impl D02Repo {
    /// List instances under PostgreSQL Forced RLS with filter, allowlisted sort, and stable keyset cursor pagination.
    pub async fn list_instances_filtered(
        &self,
        principal: &AuthPrincipal,
        filter: &InstanceListFilter,
        page: &PageRequest,
    ) -> CoreResult<(Vec<InstanceSummaryRecord>, PaginationMeta)> {
        let sort_field = InstanceSortField::parse(page.sort_by.as_deref())?;
        let sort_dir = page.sort_dir.unwrap_or(SortDir::Desc);
        let limit = if page.limit == 0 {
            DEFAULT_INSTANCE_LIMIT
        } else {
            page.limit.min(MAX_INSTANCE_LIMIT)
        };
        let billing_month = current_billing_month_utc(Utc::now());

        let cursor_decoded = page.cursor.as_deref().map(decode_cursor).transpose()?;

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let mut count_qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT COUNT(*)::bigint
             FROM instances i
             LEFT JOIN LATERAL (
                 SELECT MIN(s.expires_at) AS expires_at
                 FROM automation_schedules s
                 WHERE s.instance_id = i.id
                   AND s.deleted_at IS NULL
                   AND s.is_paused = false
                   AND s.expires_at IS NOT NULL
                   AND s.action_type IN ('expire_stop', 'expire_destroy')
             ) exp ON true",
        );
        push_instance_filter_predicates(&mut count_qb, filter);
        let total_count: i64 = count_qb
            .build_query_scalar()
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err("count instances", e))?;

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT
                i.id, i.external_id, i.cloud_account_id, i.tenant_user_id, i.aws_account_id,
                i.region, i.availability_zone, i.cloud_name, i.display_alias, i.arn,
                i.resource_generation, i.cloud_created_at, i.platform, i.blueprint_id, i.bundle_id,
                i.equivalence_group_key, i.power_state, i.lifecycle_state, i.ownership_status,
                i.ip_address_type, i.public_ipv4, i.private_ipv4, i.ipv6_addresses,
                i.is_static_ip, i.static_ip_name, i.destroy_protected, i.monitoring_excluded,
                i.auto_destroy_authorized, i.manual_lock, i.manual_lock_reason,
                i.manual_lock_expires_at, i.circuit_breaker_locked, i.tags, i.version,
                i.last_synced_at, i.deleted_at, i.created_at, i.updated_at,
                ca.alias AS account_alias,
                u.username AS owner_username,
                trm.bytes_total AS traffic_used_bytes,
                COALESCE(trm.control_quota_bytes, lcb.monthly_transfer_bytes) AS traffic_quota_bytes,
                exp.expires_at AS expires_at,
                EXISTS (
                    SELECT 1 FROM maintenance_locks ml
                    WHERE ml.instance_id = i.id
                      AND ml.released_at IS NULL
                      AND (ml.expires_at IS NULL OR ml.expires_at > now())
                ) AS has_active_maintenance_lock,
                EXISTS (
                    SELECT 1 FROM destruction_countdowns dc
                    WHERE dc.instance_id = i.id
                      AND dc.resource_generation = i.resource_generation
                      AND dc.status NOT IN ('completed', 'cancelled', 'snapshot_failed_aborted')
                ) AS has_active_deletion_countdown,
                EXISTS (
                    SELECT 1 FROM jobs j
                    WHERE j.instance_id = i.id
                      AND j.status IN ('waiting_verification', 'unknown_outcome')
                ) AS has_unknown_job
             FROM instances i
             LEFT JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
             LEFT JOIN users u ON u.id = i.tenant_user_id
             LEFT JOIN lightsail_catalog_bundles lcb
               ON lcb.region = i.region AND lcb.bundle_id = i.bundle_id
             LEFT JOIN traffic_rollups_monthly trm
               ON trm.instance_id = i.id
              AND trm.resource_generation = i.resource_generation
              AND trm.billing_period_month = ",
        );
        qb.push_bind(billing_month);
        qb.push(
            " LEFT JOIN LATERAL (
                 SELECT MIN(s.expires_at) AS expires_at
                 FROM automation_schedules s
                 WHERE s.instance_id = i.id
                   AND s.deleted_at IS NULL
                   AND s.is_paused = false
                   AND s.expires_at IS NOT NULL
                   AND s.action_type IN ('expire_stop', 'expire_destroy')
             ) exp ON true",
        );

        push_instance_filter_predicates(&mut qb, filter);

        if let Some(ref cur) = cursor_decoded {
            let tie_uuid = Uuid::parse_str(cur.tie_id.trim()).map_err(|_| {
                CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")
                    .with_detail("cursor", "tie_id must be a valid UUID")
            })?;
            let op = match sort_dir {
                SortDir::Asc => ">",
                SortDir::Desc => "<",
            };
            match sort_field {
                InstanceSortField::CreatedAt => {
                    let ts_str = cur.sort_value.as_str().ok_or_else(|| {
                        CoreError::new(ErrorCode::ValidationError, "invalid cursor sort_value")
                    })?;
                    let ts = DateTime::parse_from_rfc3339(ts_str)
                        .map_err(|_| {
                            CoreError::new(ErrorCode::ValidationError, "invalid cursor timestamp")
                        })?
                        .with_timezone(&Utc);
                    qb.push(format!(" AND (i.created_at, i.id) {op} ("));
                    qb.push_bind(ts);
                    qb.push(", ");
                    qb.push_bind(tie_uuid);
                    qb.push(")");
                }
                InstanceSortField::Alias => {
                    let s = cur.sort_value.as_str().ok_or_else(|| {
                        CoreError::new(ErrorCode::ValidationError, "invalid cursor sort_value")
                    })?;
                    qb.push(format!(" AND (i.display_alias, i.id) {op} ("));
                    qb.push_bind(s.to_string());
                    qb.push(", ");
                    qb.push_bind(tie_uuid);
                    qb.push(")");
                }
                InstanceSortField::State => {
                    let s = cur.sort_value.as_str().ok_or_else(|| {
                        CoreError::new(ErrorCode::ValidationError, "invalid cursor sort_value")
                    })?;
                    qb.push(format!(" AND (i.power_state, i.id) {op} ("));
                    qb.push_bind(s.to_string());
                    qb.push(", ");
                    qb.push_bind(tie_uuid);
                    qb.push(")");
                }
                InstanceSortField::Region => {
                    let s = cur.sort_value.as_str().ok_or_else(|| {
                        CoreError::new(ErrorCode::ValidationError, "invalid cursor sort_value")
                    })?;
                    qb.push(format!(" AND (i.region, i.id) {op} ("));
                    qb.push_bind(s.to_string());
                    qb.push(", ");
                    qb.push_bind(tie_uuid);
                    qb.push(")");
                }
                InstanceSortField::TrafficUsedBytes => {
                    let v = cur.sort_value.as_i64().ok_or_else(|| {
                        CoreError::new(ErrorCode::ValidationError, "invalid cursor sort_value")
                    })?;
                    qb.push(format!(" AND (COALESCE(trm.bytes_total, -1), i.id) {op} ("));
                    qb.push_bind(v);
                    qb.push(", ");
                    qb.push_bind(tie_uuid);
                    qb.push(")");
                }
                InstanceSortField::ExpiresAt => {
                    let ts_str = cur.sort_value.as_str().ok_or_else(|| {
                        CoreError::new(ErrorCode::ValidationError, "invalid cursor sort_value")
                    })?;
                    let ts = DateTime::parse_from_rfc3339(ts_str)
                        .map_err(|_| {
                            CoreError::new(ErrorCode::ValidationError, "invalid cursor timestamp")
                        })?
                        .with_timezone(&Utc);
                    qb.push(format!(
                        " AND (COALESCE(exp.expires_at, '9999-12-31T23:59:59+00:00'::timestamptz), i.id) {op} ("
                    ));
                    qb.push_bind(ts);
                    qb.push(", ");
                    qb.push_bind(tie_uuid);
                    qb.push(")");
                }
            }
        }

        let dir_sql = match sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        let order_expr = match sort_field {
            InstanceSortField::CreatedAt => "i.created_at",
            InstanceSortField::Alias => "i.display_alias",
            InstanceSortField::State => "i.power_state",
            InstanceSortField::Region => "i.region",
            InstanceSortField::TrafficUsedBytes => "COALESCE(trm.bytes_total, -1)",
            InstanceSortField::ExpiresAt => {
                "COALESCE(exp.expires_at, '9999-12-31T23:59:59+00:00'::timestamptz)"
            }
        };
        qb.push(format!(
            " ORDER BY {order_expr} {dir_sql}, i.id {dir_sql} LIMIT "
        ));
        qb.push_bind(i64::from(limit) + 1);

        let rows = qb
            .build()
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_db_err("list_instances_filtered", e))?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit list_instances_filtered", e))?;

        let has_more = rows.len() > limit as usize;
        let take_len = rows.len().min(limit as usize);
        let mut items = Vec::with_capacity(take_len);
        for row in rows.into_iter().take(take_len) {
            items.push(row_to_summary_record(&row)?);
        }
        let next_cursor = if has_more {
            items
                .last()
                .map(|last| build_cursor_from_summary(last, sort_field))
                .transpose()?
        } else {
            None
        };

        let meta = PaginationMeta {
            limit,
            next_cursor,
            has_more,
            total_count: Some(total_count),
            sort_by: sort_field.as_api_str().to_string(),
            sort_dir,
        };
        Ok((items, meta))
    }

    /// Get full instance detail under PostgreSQL Forced RLS (`None` for missing or out-of-scope instances).
    pub async fn get_instance_detail(
        &self,
        principal: &AuthPrincipal,
        id: InstanceId,
    ) -> CoreResult<Option<InstanceDetailRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let detail = Self::get_instance_detail_in_tx(&mut tx, id).await?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit get_instance_detail", e))?;
        Ok(detail)
    }

    async fn get_instance_detail_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        id: InstanceId,
    ) -> CoreResult<Option<InstanceDetailRecord>> {
        let billing_month = current_billing_month_utc(Utc::now());
        let row = sqlx::query(
            "SELECT
                i.id, i.external_id, i.cloud_account_id, i.tenant_user_id, i.aws_account_id,
                i.region, i.availability_zone, i.cloud_name, i.display_alias, i.arn,
                i.resource_generation, i.cloud_created_at, i.platform, i.blueprint_id, i.bundle_id,
                i.equivalence_group_key, i.power_state, i.lifecycle_state, i.ownership_status,
                i.ip_address_type, i.public_ipv4, i.private_ipv4, i.ipv6_addresses,
                i.is_static_ip, i.static_ip_name, i.destroy_protected, i.monitoring_excluded,
                i.auto_destroy_authorized, i.manual_lock, i.manual_lock_reason,
                i.manual_lock_expires_at, i.circuit_breaker_locked, i.tags, i.version,
                i.last_synced_at, i.deleted_at, i.created_at, i.updated_at,
                ca.alias AS account_alias,
                u.username AS owner_username,
                trm.bytes_total AS traffic_used_bytes,
                COALESCE(trm.control_quota_bytes, lcb.monthly_transfer_bytes) AS traffic_quota_bytes,
                lcb.cpu_count AS cat_cpu_count,
                lcb.ram_size_gb AS cat_ram_size_gb,
                lcb.disk_size_gb AS cat_disk_size_gb,
                exp.expires_at AS expires_at,
                EXISTS (
                    SELECT 1 FROM maintenance_locks ml
                    WHERE ml.instance_id = i.id
                      AND ml.released_at IS NULL
                      AND (ml.expires_at IS NULL OR ml.expires_at > now())
                ) AS has_active_maintenance_lock,
                EXISTS (
                    SELECT 1 FROM destruction_countdowns dc
                    WHERE dc.instance_id = i.id
                      AND dc.resource_generation = i.resource_generation
                      AND dc.status NOT IN ('completed', 'cancelled', 'snapshot_failed_aborted')
                ) AS has_active_deletion_countdown,
                EXISTS (
                    SELECT 1 FROM jobs j
                    WHERE j.instance_id = i.id
                      AND j.status IN ('waiting_verification', 'unknown_outcome')
                ) AS has_unknown_job
             FROM instances i
             LEFT JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
             LEFT JOIN users u ON u.id = i.tenant_user_id
             LEFT JOIN lightsail_catalog_bundles lcb
               ON lcb.region = i.region AND lcb.bundle_id = i.bundle_id
             LEFT JOIN traffic_rollups_monthly trm
               ON trm.instance_id = i.id
              AND trm.resource_generation = i.resource_generation
              AND trm.billing_period_month = $2
             LEFT JOIN LATERAL (
                 SELECT MIN(s.expires_at) AS expires_at
                 FROM automation_schedules s
                 WHERE s.instance_id = i.id
                   AND s.deleted_at IS NULL
                   AND s.is_paused = false
                   AND s.expires_at IS NOT NULL
                   AND s.action_type IN ('expire_stop', 'expire_destroy')
             ) exp ON true
             WHERE i.id = $1 AND i.deleted_at IS NULL",
        )
        .bind(id.0)
        .bind(billing_month)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_db_err("get_instance_detail select", e))?;

        let Some(row) = row else {
            return Ok(None);
        };

        let summary = row_to_summary_record(&row)?;
        let cpu_count: i32 = row
            .try_get::<Option<i32>, _>("cat_cpu_count")
            .map_err(|e| map_db_err("cat_cpu_count", e))?
            .unwrap_or(1);
        let ram_size_gb: f64 = row
            .try_get::<Option<Decimal>, _>("cat_ram_size_gb")
            .map_err(|e| map_db_err("cat_ram_size_gb", e))?
            .and_then(|d| d.to_f64())
            .unwrap_or(0.5);
        let disk_size_gb: i32 = row
            .try_get::<Option<i32>, _>("cat_disk_size_gb")
            .map_err(|e| map_db_err("cat_disk_size_gb", e))?
            .unwrap_or(20);

        let static_ip_id = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM static_ips
             WHERE attached_instance_id = $1 AND deleted_at IS NULL
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_db_err("select static_ip_id", e))?
        .map(StaticIpId);

        let dns_rows = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM dns_bindings
             WHERE instance_id = $1
               AND resource_generation = $2
               AND deleted_at IS NULL
             ORDER BY created_at ASC",
        )
        .bind(id.0)
        .bind(summary.entity.resource_generation)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_db_err("select dns_binding_ids", e))?;
        let dns_binding_ids: Vec<DnsBindingId> = dns_rows.into_iter().map(DnsBindingId).collect();

        let job_rows = sqlx::query(
            "SELECT id, batch_id, action_type, instance_id, target_resource_generation,
                    status, attempt_count, max_attempts, cloud_operation_id,
                    last_error_code, last_error_message, next_run_at,
                    created_at, updated_at, finished_at
             FROM jobs
             WHERE instance_id = $1
             ORDER BY created_at DESC, id DESC
             LIMIT 20",
        )
        .bind(id.0)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_db_err("select recent_jobs", e))?;

        let mut recent_jobs = Vec::with_capacity(job_rows.len());
        for jr in job_rows {
            let status_raw: String = jr
                .try_get("status")
                .map_err(|e| map_db_err("job status", e))?;
            let status = job_state_from_str(&status_raw)?;
            let next_run_at: DateTime<Utc> = jr
                .try_get("next_run_at")
                .map_err(|e| map_db_err("job next_run_at", e))?;
            recent_jobs.push(InstanceJobSummaryRecord {
                id: JobId(jr.try_get("id").map_err(|e| map_db_err("job id", e))?),
                batch_id: jr
                    .try_get::<Option<Uuid>, _>("batch_id")
                    .map_err(|e| map_db_err("job batch_id", e))?
                    .map(cp_core::BatchId),
                job_type: jr
                    .try_get("action_type")
                    .map_err(|e| map_db_err("job action_type", e))?,
                target_type: Some("instance".to_string()),
                target_id: Some(id.0.to_string()),
                target_generation: jr
                    .try_get("target_resource_generation")
                    .map_err(|e| map_db_err("job target_gen", e))?,
                status,
                attempt_count: jr
                    .try_get("attempt_count")
                    .map_err(|e| map_db_err("job attempt_count", e))?,
                max_attempts: jr
                    .try_get("max_attempts")
                    .map_err(|e| map_db_err("job max_attempts", e))?,
                cloud_operation_id: jr
                    .try_get("cloud_operation_id")
                    .map_err(|e| map_db_err("job cloud_operation_id", e))?,
                error_code: jr
                    .try_get("last_error_code")
                    .map_err(|e| map_db_err("job last_error_code", e))?,
                error_message: jr
                    .try_get("last_error_message")
                    .map_err(|e| map_db_err("job last_error_message", e))?,
                next_retry_at: if status == JobState::Retrying {
                    Some(next_run_at)
                } else {
                    None
                },
                created_at: jr
                    .try_get("created_at")
                    .map_err(|e| map_db_err("job created_at", e))?,
                updated_at: jr
                    .try_get("updated_at")
                    .map_err(|e| map_db_err("job updated_at", e))?,
                finished_at: jr
                    .try_get("finished_at")
                    .map_err(|e| map_db_err("job finished_at", e))?,
            });
        }

        let ssh_key_name = summary
            .entity
            .tags
            .get("KeyPairName")
            .or_else(|| summary.entity.tags.get("key_pair_name"))
            .cloned();

        Ok(Some(InstanceDetailRecord {
            summary,
            cpu_count,
            ram_size_gb,
            disk_size_gb,
            ssh_key_name,
            static_ip_id,
            dns_binding_ids,
            recent_jobs,
        }))
    }

    /// Load instance + active maintenance lock / unknown-job / countdown snapshot under Forced RLS.
    pub async fn load_instance_authz_snapshot(
        &self,
        principal: &AuthPrincipal,
        id: InstanceId,
    ) -> CoreResult<Option<InstanceAuthzSnapshot>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT
                i.id, i.external_id, i.cloud_account_id, i.tenant_user_id, i.aws_account_id,
                i.region, i.availability_zone, i.cloud_name, i.display_alias, i.arn,
                i.resource_generation, i.cloud_created_at, i.platform, i.blueprint_id, i.bundle_id,
                i.equivalence_group_key, i.power_state, i.lifecycle_state, i.ownership_status,
                i.ip_address_type, i.public_ipv4, i.private_ipv4, i.ipv6_addresses,
                i.is_static_ip, i.static_ip_name, i.destroy_protected, i.monitoring_excluded,
                i.auto_destroy_authorized, i.manual_lock, i.manual_lock_reason,
                i.manual_lock_expires_at, i.circuit_breaker_locked, i.tags, i.version,
                i.last_synced_at, i.deleted_at,
                EXISTS (
                    SELECT 1 FROM maintenance_locks ml
                    WHERE ml.instance_id = i.id
                      AND ml.released_at IS NULL
                      AND (ml.expires_at IS NULL OR ml.expires_at > now())
                ) AS has_active_maintenance_lock,
                EXISTS (
                    SELECT 1 FROM jobs j
                    WHERE j.instance_id = i.id
                      AND j.status IN ('waiting_verification', 'unknown_outcome')
                ) AS has_unknown_job,
                EXISTS (
                    SELECT 1 FROM destruction_countdowns dc
                    WHERE dc.instance_id = i.id
                      AND dc.resource_generation = i.resource_generation
                      AND dc.status NOT IN ('completed', 'cancelled', 'snapshot_failed_aborted')
                ) AS has_active_deletion_countdown
             FROM instances i
             WHERE i.id = $1 AND i.deleted_at IS NULL",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("load_instance_authz_snapshot", e))?;
        tx.commit().await.ok();

        let Some(row) = row else {
            return Ok(None);
        };
        let (entity, notes) = row_to_instance_entity(&row)?;
        let has_active_maintenance_lock: bool = row
            .try_get("has_active_maintenance_lock")
            .map_err(|e| map_db_err("snap maint_lock", e))?;
        let has_unknown_job: bool = row
            .try_get("has_unknown_job")
            .map_err(|e| map_db_err("snap unknown_job", e))?;
        let has_active_deletion_countdown: bool = row
            .try_get("has_active_deletion_countdown")
            .map_err(|e| map_db_err("snap deletion_countdown", e))?;

        Ok(Some(InstanceAuthzSnapshot {
            entity,
            has_active_maintenance_lock,
            has_unknown_job,
            has_active_deletion_countdown,
            notes,
        }))
    }

    /// Fetch `(CloudCallContext, cloud_name)` for an already-authorized instance using `system_pool`
    /// (`cloud_credential_bindings` is protected from `cp_app` by Forced RLS).
    pub async fn get_cloud_call_context_for_instance(
        &self,
        instance_id: InstanceId,
        request_id: RequestId,
    ) -> CoreResult<(CloudCallContext, String)> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            "SELECT
                i.cloud_account_id, i.aws_account_id, i.region, i.cloud_name, i.deleted_at,
                ca.is_enabled AS account_enabled, ca.deleted_at AS account_deleted_at,
                ccb.id AS credential_id, ccb.credential_version
             FROM instances i
             JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
             LEFT JOIN LATERAL (
                 SELECT id, credential_version
                 FROM cloud_credential_bindings
                 WHERE cloud_account_id = ca.id
                   AND status = 'active'
                   AND deleted_at IS NULL
                 ORDER BY created_at DESC
                 LIMIT 1
             ) ccb ON true
             WHERE i.id = $1",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("get_cloud_call_context_for_instance", e))?;
        tx.commit().await.ok();

        let Some(r) = row else {
            return Err(CoreError::new(ErrorCode::NotFound, "instance not found"));
        };
        let inst_del: Option<DateTime<Utc>> = r.try_get("deleted_at").unwrap_or(None);
        if inst_del.is_some() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "instance is deleted",
            ));
        }
        let acc_enabled: bool = r.try_get("account_enabled").unwrap_or(false);
        let acc_del: Option<DateTime<Utc>> = r.try_get("account_deleted_at").unwrap_or(None);
        if acc_del.is_some() || !acc_enabled {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cloud account is disabled or deleted",
            ));
        }
        let cred_id: Option<Uuid> = r.try_get("credential_id").unwrap_or(None);
        let Some(cred_uuid) = cred_id else {
            return Err(CoreError::new(
                ErrorCode::ProviderAccessDenied,
                "cloud account has no active credential binding",
            ));
        };
        let cred_ver: i64 = r.try_get("credential_version").unwrap_or(1);
        let aws_raw: String = r
            .try_get("aws_account_id")
            .map_err(|e| map_db_err("ctx aws_account_id", e))?;
        let aws_account_id = AwsAccountId::parse(&aws_raw)
            .map_err(|e| CoreError::new(ErrorCode::DatabaseError, e))?;

        let ctx = CloudCallContext {
            account_id: AccountId(
                r.try_get("cloud_account_id")
                    .map_err(|e| map_db_err("ctx cloud_account_id", e))?,
            ),
            aws_account_id,
            region: r
                .try_get("region")
                .map_err(|e| map_db_err("ctx region", e))?,
            credential_id: CredentialId(cred_uuid),
            credential_version: cred_ver,
            request_id,
        };
        let cloud_name: String = r
            .try_get("cloud_name")
            .map_err(|e| map_db_err("ctx cloud_name", e))?;
        Ok((ctx, cloud_name))
    }

    /// DB-authoritative tag, note, alias, and lock metadata update under Forced RLS.
    pub async fn update_instance_metadata(
        &self,
        principal: &AuthPrincipal,
        id: InstanceId,
        input: &UpdateInstanceMetadataInput,
    ) -> CoreResult<InstanceDetailRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot update instance metadata",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT
                i.id, i.external_id, i.cloud_account_id, i.tenant_user_id, i.aws_account_id,
                i.region, i.availability_zone, i.cloud_name, i.display_alias, i.arn,
                i.resource_generation, i.cloud_created_at, i.platform, i.blueprint_id, i.bundle_id,
                i.equivalence_group_key, i.power_state, i.lifecycle_state, i.ownership_status,
                i.ip_address_type, i.public_ipv4, i.private_ipv4, i.ipv6_addresses,
                i.is_static_ip, i.static_ip_name, i.destroy_protected, i.monitoring_excluded,
                i.auto_destroy_authorized, i.manual_lock, i.manual_lock_reason,
                i.manual_lock_expires_at, i.circuit_breaker_locked, i.tags, i.version,
                i.last_synced_at, i.deleted_at
             FROM instances i
             WHERE i.id = $1 AND i.deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("update_instance_metadata select", e))?;

        let Some(row) = row else {
            tx.rollback().await.ok();
            return Err(CoreError::new(ErrorCode::NotFound, "Resource not found"));
        };
        let (existing, existing_notes) = row_to_instance_entity(&row)?;

        if !principal.role.is_super_admin() {
            if existing.ownership_status != OwnershipStatus::Assigned
                || existing.tenant_user_id != Some(principal.user_id)
            {
                tx.rollback().await.ok();
                return Err(CoreError::new(ErrorCode::NotFound, "Resource not found"));
            }
            let grant_ok: Option<bool> = sqlx::query_scalar(
                "SELECT (status = 'active' AND (expires_at IS NULL OR expires_at > now()))
                 FROM user_account_grants
                 WHERE tenant_user_id = $1 AND cloud_account_id = $2",
            )
            .bind(principal.user_id.0)
            .bind(existing.cloud_account_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err("update_instance_metadata grant check", e))?;
            if grant_ok != Some(true) {
                tx.rollback().await.ok();
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Account grant is missing, revoked, or expired",
                ));
            }
        }

        if existing.lifecycle_state == InstanceLifecycleState::Transferring {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Instance is frozen during an active ownership transfer",
            ));
        }

        if let Some(exp_gen) = input.expected_generation {
            if exp_gen != existing.resource_generation {
                tx.rollback().await.ok();
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "resource_generation mismatch: expected {exp_gen}, found {}",
                        existing.resource_generation
                    ),
                ));
            }
        }

        let next_alias = match input.alias.as_deref() {
            Some(a) => {
                let trimmed = a.trim();
                if trimmed.is_empty() || trimmed.len() > 128 {
                    tx.rollback().await.ok();
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "alias must be 1..=128 characters",
                    )
                    .with_detail("alias", "invalid length"));
                }
                trimmed.to_string()
            }
            None => existing.display_alias.clone(),
        };

        let next_tags = input.tags.as_ref().unwrap_or(&existing.tags);
        let next_notes: Option<&str> = match &input.notes {
            None => existing_notes.as_deref(),
            Some(None) => None,
            Some(Some(s)) => Some(s.trim()),
        };
        let next_tags_json = build_tags_json_with_notes(next_tags, next_notes)?;

        let next_destroy_protected = input
            .protection_locked
            .unwrap_or(existing.destroy_protected);
        let next_auto_destroy = input
            .auto_destroy_authorized
            .unwrap_or(existing.auto_destroy_authorized);

        sqlx::query(
            "UPDATE instances
             SET display_alias = $2,
                 tags = $3,
                 destroy_protected = $4,
                 auto_destroy_authorized = $5,
                 version = version + 1,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(id.0)
        .bind(&next_alias)
        .bind(&next_tags_json)
        .bind(next_destroy_protected)
        .bind(next_auto_destroy)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("update_instance_metadata update", e))?;

        let before_state = json!({
            "alias": existing.display_alias,
            "tags": existing.tags,
            "notes": existing_notes,
            "protection_locked": existing.destroy_protected,
            "auto_destroy_authorized": existing.auto_destroy_authorized,
        });
        let after_state = json!({
            "alias": next_alias,
            "tags": next_tags,
            "notes": next_notes,
            "protection_locked": next_destroy_protected,
            "auto_destroy_authorized": next_auto_destroy,
        });

        let (auth_id_str, entry_pt_str) = match principal.identity_type {
            AuthIdentityType::Session => ("session", "ui"),
            AuthIdentityType::ApiToken => ("api_token", "api_token"),
            AuthIdentityType::Cli => ("cli", "cli"),
            AuthIdentityType::Scheduler => ("scheduler", "scheduler"),
            AuthIdentityType::System => ("system", "worker"),
        };

        sqlx::query(
            "INSERT INTO audit_logs (
                actor_user_id, beneficiary_user_id, auth_identity_type, entry_point,
                cloud_account_id, region, instance_id, resource_generation, action,
                before_state, after_state, request_id, outcome
             ) VALUES (
                $1, $2, $3, $4,
                $5, $6, $7, $8, 'instance.metadata_updated',
                $9, $10, $11, 'succeeded'
             )",
        )
        .bind(principal.user_id.0)
        .bind(existing.tenant_user_id.map(|u| u.0))
        .bind(auth_id_str)
        .bind(entry_pt_str)
        .bind(existing.cloud_account_id.0)
        .bind(&existing.region)
        .bind(existing.id.0)
        .bind(existing.resource_generation)
        .bind(&before_state)
        .bind(&after_state)
        .bind(input.request_id.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("audit update_instance_metadata", e))?;

        let detail = Self::get_instance_detail_in_tx(&mut tx, id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Resource not found"))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_instance_metadata", e))?;
        Ok(detail)
    }

    /// Reconcile runtime cloud state (`power_state`, IPs, `last_synced_at`, optional breaker/lock)
    /// into PostgreSQL WITHOUT clobbering DB-authoritative `display_alias`, `tags`, `notes`, or `destroy_protected`.
    pub async fn reconcile_instance_from_cloud(
        &self,
        id: InstanceId,
        expected_generation: Option<i64>,
        patch: &InstanceCloudReconcilePatch,
    ) -> CoreResult<InstanceEntity> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            "SELECT
                id, external_id, cloud_account_id, tenant_user_id, aws_account_id,
                region, availability_zone, cloud_name, display_alias, arn,
                resource_generation, cloud_created_at, platform, blueprint_id, bundle_id,
                equivalence_group_key, power_state, lifecycle_state, ownership_status,
                ip_address_type, public_ipv4, private_ipv4, ipv6_addresses,
                is_static_ip, static_ip_name, destroy_protected, monitoring_excluded,
                auto_destroy_authorized, manual_lock, manual_lock_reason,
                manual_lock_expires_at, circuit_breaker_locked, tags, version,
                last_synced_at, deleted_at
             FROM instances
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("reconcile_instance_from_cloud select", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "instance not found"))?;

        let (existing, _) = row_to_instance_entity(&row)?;
        if let Some(exp_gen) = expected_generation {
            if existing.resource_generation != exp_gen {
                tx.rollback().await.ok();
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "resource_generation mismatch during reconciliation: expected {exp_gen}, found {}",
                        existing.resource_generation
                    ),
                ));
            }
        }

        let pub_v4 = patch.public_ipv4.map(IpNet::from);
        let priv_v4 = patch.private_ipv4.map(IpNet::from);
        let ipv6s: Vec<IpNet> = patch
            .ipv6_addresses
            .iter()
            .copied()
            .map(IpNet::from)
            .collect();
        let next_is_static = patch.is_static_ip.unwrap_or(existing.is_static_ip);
        let next_az = patch
            .availability_zone
            .as_deref()
            .unwrap_or(&existing.availability_zone);
        let next_arn = patch.arn.as_deref().or(existing.arn.as_deref());
        let next_breaker = patch
            .circuit_breaker_locked
            .unwrap_or(existing.circuit_breaker_locked);
        let next_manual_lock = patch.manual_lock.unwrap_or(existing.manual_lock);

        let updated_row = sqlx::query(
            "UPDATE instances
             SET power_state = $2,
                 public_ipv4 = $3,
                 private_ipv4 = $4,
                 ipv6_addresses = $5,
                 is_static_ip = $6,
                 availability_zone = $7,
                 arn = $8,
                 circuit_breaker_locked = $9,
                 manual_lock = $10,
                 last_synced_at = $11,
                 suspected_missing_since = NULL,
                 version = version + 1,
                 updated_at = now()
             WHERE id = $1
             RETURNING
                id, external_id, cloud_account_id, tenant_user_id, aws_account_id,
                region, availability_zone, cloud_name, display_alias, arn,
                resource_generation, cloud_created_at, platform, blueprint_id, bundle_id,
                equivalence_group_key, power_state, lifecycle_state, ownership_status,
                ip_address_type, public_ipv4, private_ipv4, ipv6_addresses,
                is_static_ip, static_ip_name, destroy_protected, monitoring_excluded,
                auto_destroy_authorized, manual_lock, manual_lock_reason,
                manual_lock_expires_at, circuit_breaker_locked, tags, version,
                last_synced_at, deleted_at",
        )
        .bind(id.0)
        .bind(power_state_to_str(patch.power_state))
        .bind(pub_v4)
        .bind(priv_v4)
        .bind(&ipv6s)
        .bind(next_is_static)
        .bind(next_az)
        .bind(next_arn)
        .bind(next_breaker)
        .bind(next_manual_lock)
        .bind(patch.synced_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err("reconcile_instance_from_cloud update", e))?;

        let (updated, _) = row_to_instance_entity(&updated_row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit reconcile_instance_from_cloud", e))?;
        Ok(updated)
    }

    /// Update only `power_state` and optional `circuit_breaker_locked` / `manual_lock` via system pool.
    pub async fn update_instance_power_and_lock_state(
        &self,
        id: InstanceId,
        power_state: InstancePowerState,
        circuit_breaker_locked: Option<bool>,
        manual_lock: Option<bool>,
        synced_at: DateTime<Utc>,
    ) -> CoreResult<InstanceEntity> {
        let mut tx = begin_worker_tx(self.system_pool()).await?;
        let row = sqlx::query(
            "UPDATE instances
             SET power_state = $2,
                 circuit_breaker_locked = COALESCE($3, circuit_breaker_locked),
                 manual_lock = COALESCE($4, manual_lock),
                 last_synced_at = $5,
                 version = version + 1,
                 updated_at = now()
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING
                id, external_id, cloud_account_id, tenant_user_id, aws_account_id,
                region, availability_zone, cloud_name, display_alias, arn,
                resource_generation, cloud_created_at, platform, blueprint_id, bundle_id,
                equivalence_group_key, power_state, lifecycle_state, ownership_status,
                ip_address_type, public_ipv4, private_ipv4, ipv6_addresses,
                is_static_ip, static_ip_name, destroy_protected, monitoring_excluded,
                auto_destroy_authorized, manual_lock, manual_lock_reason,
                manual_lock_expires_at, circuit_breaker_locked, tags, version,
                last_synced_at, deleted_at",
        )
        .bind(id.0)
        .bind(power_state_to_str(power_state))
        .bind(circuit_breaker_locked)
        .bind(manual_lock)
        .bind(synced_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("update_instance_power_and_lock_state", e))?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "instance not found"))?;

        let (updated, _) = row_to_instance_entity(&row)?;
        tx.commit()
            .await
            .map_err(|e| map_db_err("commit update_instance_power_and_lock_state", e))?;
        Ok(updated)
    }

    /// Remove instance from CloudPilot monitoring WITHOUT calling AWS DeleteInstance (`VM-03`).
    ///
    /// Stops automated schedules/snapshot policies, cancels active destruction countdowns,
    /// sets `monitoring_excluded = true` & `lifecycle_state = 'unmonitored'`, and preserves
    /// ownership, historical metrics, and cost records.
    pub async fn unmonitor_instance(
        &self,
        principal: &AuthPrincipal,
        id: InstanceId,
        expected_generation: Option<i64>,
        reason: Option<&str>,
        request_id: Option<&str>,
    ) -> CoreResult<UnmonitorResult> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot unmonitor instances",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT
                i.id, i.external_id, i.cloud_account_id, i.tenant_user_id, i.aws_account_id,
                i.region, i.availability_zone, i.cloud_name, i.display_alias, i.arn,
                i.resource_generation, i.cloud_created_at, i.platform, i.blueprint_id, i.bundle_id,
                i.equivalence_group_key, i.power_state, i.lifecycle_state, i.ownership_status,
                i.ip_address_type, i.public_ipv4, i.private_ipv4, i.ipv6_addresses,
                i.is_static_ip, i.static_ip_name, i.destroy_protected, i.monitoring_excluded,
                i.auto_destroy_authorized, i.manual_lock, i.manual_lock_reason,
                i.manual_lock_expires_at, i.circuit_breaker_locked, i.tags, i.version,
                i.last_synced_at, i.deleted_at
             FROM instances i
             WHERE i.id = $1 AND i.deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("unmonitor_instance select", e))?;

        let Some(row) = row else {
            tx.rollback().await.ok();
            return Err(CoreError::new(ErrorCode::NotFound, "Resource not found"));
        };
        let (existing, _) = row_to_instance_entity(&row)?;

        if !principal.role.is_super_admin() {
            if existing.ownership_status != OwnershipStatus::Assigned
                || existing.tenant_user_id != Some(principal.user_id)
            {
                tx.rollback().await.ok();
                return Err(CoreError::new(ErrorCode::NotFound, "Resource not found"));
            }
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Super administrator role is required to remove monitoring",
            ));
        }

        if existing.lifecycle_state == InstanceLifecycleState::Transferring {
            tx.rollback().await.ok();
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Instance is frozen during an active ownership transfer",
            ));
        }
        if let Some(exp_gen) = expected_generation {
            if exp_gen != existing.resource_generation {
                tx.rollback().await.ok();
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "resource_generation mismatch: expected {exp_gen}, found {}",
                        existing.resource_generation
                    ),
                ));
            }
        }

        sqlx::query(
            "UPDATE instances
             SET monitoring_excluded = true,
                 power_state = 'unmonitored',
                 lifecycle_state = 'unmonitored',
                 auto_destroy_authorized = false,
                 version = version + 1,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("unmonitor_instance update", e))?;

        let paused_schedules = sqlx::query(
            "UPDATE automation_schedules
             SET is_paused = true,
                 schedule_version = schedule_version + 1,
                 updated_at = now()
             WHERE instance_id = $1 AND deleted_at IS NULL AND is_paused = false",
        )
        .bind(id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("unmonitor pause schedules", e))?
        .rows_affected();

        let disabled_snapshot_policies = sqlx::query(
            "UPDATE snapshot_policies
             SET enabled = false,
                 updated_at = now()
             WHERE instance_id = $1 AND enabled = true",
        )
        .bind(id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("unmonitor disable snapshot_policies", e))?
        .rows_affected();

        let cancel_reason = reason.unwrap_or("unmonitored");
        let cancelled_countdowns = sqlx::query(
            "UPDATE destruction_countdowns
             SET status = 'cancelled',
                 cancelled_at = now(),
                 cancelled_by_user_id = $2,
                 cancel_reason = $3,
                 version = version + 1,
                 updated_at = now()
             WHERE instance_id = $1
               AND resource_generation = $4
               AND status IN ('pending_pre_notice', 'countdown_waiting', 'pre_commit_verifying')",
        )
        .bind(id.0)
        .bind(principal.user_id.0)
        .bind(cancel_reason)
        .bind(existing.resource_generation)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("unmonitor cancel countdowns", e))?
        .rows_affected();

        let (auth_id_str, entry_pt_str) = audit_identity_and_entry_point(principal);
        sqlx::query(
            "INSERT INTO audit_logs (
                actor_user_id, beneficiary_user_id, auth_identity_type, entry_point,
                cloud_account_id, region, instance_id, resource_generation, action,
                before_state, after_state, request_id, outcome
             ) VALUES (
                $1, $2, $10, $11,
                $3, $4, $5, $6, 'instance.remove_monitoring',
                $7, $8, $9, 'succeeded'
             )",
        )
        .bind(principal.user_id.0)
        .bind(existing.tenant_user_id.map(|u| u.0))
        .bind(existing.cloud_account_id.0)
        .bind(&existing.region)
        .bind(existing.id.0)
        .bind(existing.resource_generation)
        .bind(json!({
            "power_state": power_state_to_str(existing.power_state),
            "monitoring_excluded": existing.monitoring_excluded,
        }))
        .bind(json!({
            "power_state": "unmonitored",
            "lifecycle_state": "unmonitored",
            "monitoring_excluded": true,
            "reason": cancel_reason,
            "paused_schedules": paused_schedules,
            "disabled_snapshot_policies": disabled_snapshot_policies,
            "cancelled_countdowns": cancelled_countdowns,
        }))
        .bind(request_id)
        .bind(auth_id_str)
        .bind(entry_pt_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("audit unmonitor_instance", e))?;

        let detail = Self::get_instance_detail_in_tx(&mut tx, id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Resource not found"))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit unmonitor_instance", e))?;

        Ok(UnmonitorResult {
            instance: detail.summary,
            cancelled_countdowns,
            paused_schedules,
            disabled_snapshot_policies,
        })
    }

    /// Re-enable CloudPilot monitoring on a previously unmonitored instance (`IL-10`).
    pub async fn re_monitor_instance(
        &self,
        principal: &AuthPrincipal,
        id: InstanceId,
        expected_generation: Option<i64>,
        request_id: Option<&str>,
    ) -> CoreResult<InstanceDetailRecord> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Super administrator role is required to re-monitor instances",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT
                id, external_id, cloud_account_id, tenant_user_id, aws_account_id,
                region, availability_zone, cloud_name, display_alias, arn,
                resource_generation, cloud_created_at, platform, blueprint_id, bundle_id,
                equivalence_group_key, power_state, lifecycle_state, ownership_status,
                ip_address_type, public_ipv4, private_ipv4, ipv6_addresses,
                is_static_ip, static_ip_name, destroy_protected, monitoring_excluded,
                auto_destroy_authorized, manual_lock, manual_lock_reason,
                manual_lock_expires_at, circuit_breaker_locked, tags, version,
                last_synced_at, deleted_at
             FROM instances
             WHERE id = $1 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err("re_monitor_instance select", e))?;

        let Some(row) = row else {
            tx.rollback().await.ok();
            return Err(CoreError::new(ErrorCode::NotFound, "Resource not found"));
        };
        let (existing, _) = row_to_instance_entity(&row)?;

        if let Some(exp_gen) = expected_generation {
            if exp_gen != existing.resource_generation {
                tx.rollback().await.ok();
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "resource_generation mismatch",
                ));
            }
        }

        sqlx::query(
            "UPDATE instances
             SET monitoring_excluded = false,
                 lifecycle_state = 'active',
                 power_state = CASE WHEN power_state = 'unmonitored' THEN 'unknown' ELSE power_state END,
                 version = version + 1,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("re_monitor_instance update", e))?;

        let (auth_id_str, entry_pt_str) = audit_identity_and_entry_point(principal);
        sqlx::query(
            "INSERT INTO audit_logs (
                actor_user_id, beneficiary_user_id, auth_identity_type, entry_point,
                cloud_account_id, region, instance_id, resource_generation, action,
                before_state, after_state, request_id, outcome
             ) VALUES (
                $1, $2, $10, $11,
                $3, $4, $5, $6, 'instance.re_monitor',
                $7, $8, $9, 'succeeded'
             )",
        )
        .bind(principal.user_id.0)
        .bind(existing.tenant_user_id.map(|u| u.0))
        .bind(existing.cloud_account_id.0)
        .bind(&existing.region)
        .bind(existing.id.0)
        .bind(existing.resource_generation)
        .bind(json!({ "monitoring_excluded": existing.monitoring_excluded }))
        .bind(json!({ "monitoring_excluded": false, "lifecycle_state": "active" }))
        .bind(request_id)
        .bind(auth_id_str)
        .bind(entry_pt_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err("audit re_monitor_instance", e))?;

        let detail = Self::get_instance_detail_in_tx(&mut tx, id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Resource not found"))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err("commit re_monitor_instance", e))?;
        Ok(detail)
    }
}

#[async_trait]
impl InstanceRepo for D02Repo {
    async fn find_by_id(
        &self,
        principal: &AuthPrincipal,
        id: InstanceId,
    ) -> CoreResult<Option<InstanceEntity>> {
        Ok(self
            .get_instance_detail(principal, id)
            .await?
            .map(|d| d.summary.entity))
    }

    async fn list_instances(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<InstanceEntity>, PaginationMeta)> {
        let (rows, meta) = self
            .list_instances_filtered(principal, &InstanceListFilter::default(), page)
            .await?;
        let entities = rows.into_iter().map(|r| r.entity).collect();
        Ok((entities, meta))
    }
}
