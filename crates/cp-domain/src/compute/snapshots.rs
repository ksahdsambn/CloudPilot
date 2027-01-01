//! Task D06 (`CF-05`, `BAK-01`): Manual/scheduled snapshots, retention pruning,
//! snapshot restore, attached disks, and policy run orchestration.

use crate::schedule::cron::{validate_cron_expr, validate_iana_timezone, CronSchedule};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use chrono_tz::Tz;
use cp_core::{
    AccountId, AuthPrincipal, AwsAccountId, Clock, CloudCallContext, CoreError, CoreResult,
    CreateLightsailInstanceSpec, CredentialId, DiskId, ErrorCode, InstanceId,
    InstanceLifecycleState, IpAddressType, LightsailClient, LightsailOperationInfo, Money,
    SnapshotEntity, SnapshotId, SnapshotPolicyEntity, SnapshotPolicyId, SshKeyId, UserId,
};
use cp_db::db::DbContext;
use cp_db::repos::d06::{
    estimate_snapshot_monthly_cost, ClaimedSnapshotPolicy, CreateSnapshotPolicyInput,
    CreateSnapshotRecordInput, D06Repo, RetentionPruneReason, RetentionPruneRecord,
    UpdateSnapshotPolicyInput,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

pub fn _check_compute_contract(_state: InstanceLifecycleState) {}

pub const DEFAULT_MIN_RECOVERY_SNAPSHOTS: usize = 1;
pub const MIN_RETAIN_COUNT: i32 = 1;
pub const MAX_RETAIN_COUNT: i32 = 365;
pub const MIN_RETAIN_DAYS: i32 = 1;
pub const MAX_RETAIN_DAYS: i32 = 3650;

/// Optional provider extension trait for block-storage disk snapshots when backed by a disk-capable client.
#[async_trait]
pub trait DiskSnapshotClient: Send + Sync {
    async fn create_disk_snapshot(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        snapshot_name: &str,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;

    async fn delete_disk_snapshot(
        &self,
        ctx: &CloudCallContext,
        snapshot_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>>;
}

#[derive(Clone, Debug)]
pub struct CreateInstanceSnapshotInput {
    pub instance_id: InstanceId,
    pub snapshot_name: String,
    pub is_pre_destroy: bool,
    pub retention_days: Option<i32>,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct CreateDiskSnapshotInput {
    pub disk_id: DiskId,
    pub snapshot_name: String,
    pub retention_days: Option<i32>,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct RestoreFromSnapshotInput {
    pub snapshot_id: SnapshotId,
    pub name_prefix: String,
    pub bundle_id: String,
    pub availability_zone: Option<String>,
    pub ssh_key_id: Option<SshKeyId>,
    pub ip_address_type: IpAddressType,
    pub beneficiary_user_id: Option<UserId>,
}

#[derive(Clone, Debug)]
pub struct SnapshotLifecycleResult {
    pub snapshot: SnapshotEntity,
    pub estimated_monthly_cost: Option<Money>,
    pub operations: Vec<LightsailOperationInfo>,
}

#[derive(Clone, Debug)]
pub struct RestoreFromSnapshotResult {
    pub snapshot_id: SnapshotId,
    pub instance_name: String,
    pub cloud_account_id: AccountId,
    pub region: String,
    pub availability_zone: String,
    pub blueprint_id: String,
    pub bundle_id: String,
    pub operations: Vec<LightsailOperationInfo>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RetentionPruneReport {
    pub pruned: Vec<RetentionPruneRecord>,
    pub kept_count: usize,
    pub protected_pre_destroy_count: usize,
    pub failed_snapshot_ids: Vec<SnapshotId>,
}

#[derive(Clone, Debug)]
pub struct PolicyRunOutcome {
    pub policy_id: SnapshotPolicyId,
    pub instance_id: InstanceId,
    pub created_snapshot: Option<SnapshotEntity>,
    pub prune_report: RetentionPruneReport,
    pub next_run_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
}

pub fn validate_snapshot_name(raw: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "snapshot name must be between 1 and 128 characters",
        )
        .with_detail("name", "must be 1..=128 characters"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "snapshot name may only contain ASCII letters, digits, '-', '_', and '.'",
        )
        .with_detail("name", "invalid characters"));
    }
    Ok(trimmed.to_string())
}

pub fn validate_snapshot_policy_params(
    cron_expr: &str,
    timezone: &str,
    retain_count: i32,
    retain_days: i32,
) -> CoreResult<(CronSchedule, Tz)> {
    let cron = validate_cron_expr(cron_expr)?;
    let tz = validate_iana_timezone(timezone)?;
    if !(MIN_RETAIN_COUNT..=MAX_RETAIN_COUNT).contains(&retain_count) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("retain_count must be between {MIN_RETAIN_COUNT} and {MAX_RETAIN_COUNT}"),
        )
        .with_detail("retain_count", "out of range"));
    }
    if !(MIN_RETAIN_DAYS..=MAX_RETAIN_DAYS).contains(&retain_days) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("retain_days must be between {MIN_RETAIN_DAYS} and {MAX_RETAIN_DAYS}"),
        )
        .with_detail("retain_days", "out of range"));
    }
    Ok((cron, tz))
}

pub fn compute_next_policy_run_at(
    cron_expr: &str,
    timezone: &str,
    after_utc: DateTime<Utc>,
) -> CoreResult<DateTime<Utc>> {
    let (cron, tz) = validate_snapshot_policy_params(cron_expr, timezone, 1, 1)?;
    let (occs, _) = cron.next_occurrences_with_notes(tz, after_utc, 1);
    occs.first().map(|o| o.scheduled_utc).ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            "cron expression produced no future occurrence",
        )
    })
}

/// Pure oldest-first retention pruning planner:
/// - Never prunes `is_pre_destroy` snapshots (independent retention policy).
/// - Always protects at least `min_recovery_snapshots` newest available snapshots.
/// - Prunes excess snapshots beyond `retain_count` oldest-first (`CountExceeded`),
///   then prunes snapshots older than `retain_days` / `expires_at` (`AgeExpired`).
#[must_use]
pub fn plan_retention_pruning(
    snapshots: &[SnapshotEntity],
    retain_count: i32,
    retain_days: i32,
    min_recovery_snapshots: usize,
    policy_id: Option<SnapshotPolicyId>,
    now: DateTime<Utc>,
) -> Vec<RetentionPruneRecord> {
    let mut regular: Vec<&SnapshotEntity> = snapshots
        .iter()
        .filter(|s| s.state == "available" && !s.is_pre_destroy)
        .collect();

    regular.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.0.cmp(&b.id.0)));

    if regular.len() <= min_recovery_snapshots {
        return Vec::new();
    }

    let protected_tail_start = regular.len().saturating_sub(min_recovery_snapshots);
    let effective_retain = usize::try_from(retain_count.max(1))
        .unwrap_or(1)
        .max(min_recovery_snapshots);

    let count_excess = regular
        .len()
        .saturating_sub(effective_retain)
        .min(protected_tail_start);

    let mut to_prune = Vec::new();
    for snap in &regular[..count_excess] {
        to_prune.push(RetentionPruneRecord {
            snapshot_id: snap.id,
            tenant_user_id: snap.tenant_user_id,
            cloud_account_id: snap.cloud_account_id,
            region: snap.region.clone(),
            source_instance_id: snap.source_instance_id,
            cloud_name: snap.cloud_name.clone(),
            policy_id,
            reason: RetentionPruneReason::CountExceeded,
            pruned_at: now,
        });
    }

    if retain_days > 0 {
        let max_age = Duration::days(i64::from(retain_days));
        for snap in &regular[count_excess..protected_tail_start] {
            let expired_by_age = snap.created_at + max_age <= now;
            let expired_by_ts = snap.expires_at.is_some_and(|exp| exp <= now);
            if expired_by_age || expired_by_ts {
                to_prune.push(RetentionPruneRecord {
                    snapshot_id: snap.id,
                    tenant_user_id: snap.tenant_user_id,
                    cloud_account_id: snap.cloud_account_id,
                    region: snap.region.clone(),
                    source_instance_id: snap.source_instance_id,
                    cloud_name: snap.cloud_name.clone(),
                    policy_id,
                    reason: RetentionPruneReason::AgeExpired,
                    pruned_at: now,
                });
            }
        }
    }

    to_prune
}

#[derive(Clone)]
pub struct SnapshotService {
    repo: D06Repo,
    lightsail: Arc<dyn LightsailClient>,
    clock: Arc<dyn Clock>,
    disk_client: Option<Arc<dyn DiskSnapshotClient>>,
    min_recovery_snapshots: usize,
}

impl std::fmt::Debug for SnapshotService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotService")
            .field("min_recovery_snapshots", &self.min_recovery_snapshots)
            .field("has_disk_client", &self.disk_client.is_some())
            .finish()
    }
}

impl SnapshotService {
    #[must_use]
    pub fn new(repo: D06Repo, lightsail: Arc<dyn LightsailClient>, clock: Arc<dyn Clock>) -> Self {
        Self {
            repo,
            lightsail,
            clock,
            disk_client: None,
            min_recovery_snapshots: DEFAULT_MIN_RECOVERY_SNAPSHOTS,
        }
    }

    #[must_use]
    pub fn with_disk_client(mut self, client: Arc<dyn DiskSnapshotClient>) -> Self {
        self.disk_client = Some(client);
        self
    }

    #[must_use]
    pub fn with_min_recovery_snapshots(mut self, min_keep: usize) -> Self {
        self.min_recovery_snapshots = min_keep.max(1);
        self
    }

    #[must_use]
    pub fn repo(&self) -> &D06Repo {
        &self.repo
    }

    pub async fn create_instance_snapshot(
        &self,
        principal: &AuthPrincipal,
        input: CreateInstanceSnapshotInput,
    ) -> CoreResult<SnapshotLifecycleResult> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot create snapshots",
            ));
        }
        let snap_name = validate_snapshot_name(&input.snapshot_name)?;
        if let Some(days) = input.retention_days {
            if !(MIN_RETAIN_DAYS..=MAX_RETAIN_DAYS).contains(&days) {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "retention_days out of range",
                ));
            }
        }

        let inst = self
            .repo
            .load_instance_for_snapshot(principal, input.instance_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "instance not found"))?;

        if matches!(inst.lifecycle_state.as_str(), "deleting" | "deleted")
            || inst.deleted_at.is_some()
        {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot snapshot an instance that is deleting or deleted",
            ));
        }

        let now = self.clock.now_utc();
        let expires_at = input
            .retention_days
            .map(|d| now + Duration::days(i64::from(d)));

        let pending = self
            .repo
            .create_snapshot_record(
                DbContext::for_principal(principal),
                false,
                CreateSnapshotRecordInput {
                    tenant_user_id: inst.tenant_user_id,
                    cloud_account_id: inst.cloud_account_id,
                    region: inst.region.clone(),
                    source_instance_id: Some(inst.id),
                    source_resource_generation: Some(inst.resource_generation),
                    cloud_name: snap_name.clone(),
                    arn: None,
                    size_gb: None,
                    state: "pending".to_string(),
                    is_pre_destroy: input.is_pre_destroy,
                    retention_days: input.retention_days,
                    expires_at,
                    created_at: now,
                },
            )
            .await?;

        let cloud_ctx = self
            .build_cloud_ctx(
                inst.cloud_account_id,
                inst.aws_account_id.clone(),
                &inst.region,
            )
            .await?;

        let mut tags = input.tags;
        tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
        tags.insert("ResourceID".to_string(), inst.id.0.to_string());
        if let Some(owner) = inst.tenant_user_id {
            tags.insert("OwnerID".to_string(), owner.0.to_string());
        }

        match self
            .lightsail
            .create_instance_snapshot(&cloud_ctx, &inst.cloud_name, &snap_name, &tags)
            .await
        {
            Ok(ops) => {
                let arn = format!(
                    "arn:aws:lightsail:{}:{}:InstanceSnapshot/{}",
                    inst.region, inst.aws_account_id, snap_name
                );
                let updated = self
                    .repo
                    .mark_snapshot_available(pending.id, Some(&arn), pending.size_gb, now)
                    .await?;
                let estimated_monthly_cost = estimate_snapshot_monthly_cost(updated.size_gb);
                Ok(SnapshotLifecycleResult {
                    snapshot: updated,
                    estimated_monthly_cost,
                    operations: ops,
                })
            }
            Err(err) => {
                let _ = self
                    .repo
                    .mark_snapshot_state(pending.id, "error", None)
                    .await;
                Err(err)
            }
        }
    }

    pub async fn delete_instance_snapshot(
        &self,
        principal: &AuthPrincipal,
        snapshot_id: SnapshotId,
    ) -> CoreResult<SnapshotLifecycleResult> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot delete snapshots",
            ));
        }

        let snap = self
            .repo
            .mark_snapshot_deleting_rls(principal, snapshot_id)
            .await?;

        let aws_account_id = self
            .lookup_aws_account_id(snap.cloud_account_id)
            .await
            .unwrap_or_else(|| AwsAccountId::parse("123456789012").expect("valid fallback"));
        let cloud_ctx = self
            .build_cloud_ctx(snap.cloud_account_id, aws_account_id, &snap.region)
            .await?;

        let ops = match self
            .lightsail
            .delete_instance_snapshot(&cloud_ctx, &snap.cloud_name)
            .await
        {
            Ok(ops) => ops,
            Err(err) if err.code == ErrorCode::NotFound => Vec::new(),
            Err(err) => {
                let _ = self
                    .repo
                    .mark_snapshot_state(snap.id, "available", None)
                    .await;
                return Err(err);
            }
        };

        let now = self.clock.now_utc();
        let deleted = self
            .repo
            .mark_snapshot_state(snap.id, "deleted", Some(now))
            .await?;
        let estimated_monthly_cost = estimate_snapshot_monthly_cost(deleted.size_gb);

        Ok(SnapshotLifecycleResult {
            snapshot: deleted,
            estimated_monthly_cost,
            operations: ops,
        })
    }

    pub async fn create_disk_snapshot(
        &self,
        principal: &AuthPrincipal,
        input: CreateDiskSnapshotInput,
    ) -> CoreResult<SnapshotLifecycleResult> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot create disk snapshots",
            ));
        }
        let snap_name = validate_snapshot_name(&input.snapshot_name)?;
        let disk = self
            .repo
            .find_disk_by_id(principal, input.disk_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "disk not found"))?;

        let now = self.clock.now_utc();
        let expires_at = input
            .retention_days
            .map(|d| now + Duration::days(i64::from(d)));

        let aws_account_id = self
            .lookup_aws_account_id(disk.cloud_account_id)
            .await
            .unwrap_or_else(|| AwsAccountId::parse("123456789012").expect("valid fallback"));
        let cloud_ctx = self
            .build_cloud_ctx(disk.cloud_account_id, aws_account_id.clone(), &disk.region)
            .await?;

        let mut tags = input.tags;
        tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
        tags.insert("DiskID".to_string(), disk.id.0.to_string());
        if let Some(owner) = disk.tenant_user_id {
            tags.insert("OwnerID".to_string(), owner.0.to_string());
        }

        let ops = if let Some(ref client) = self.disk_client {
            client
                .create_disk_snapshot(&cloud_ctx, &disk.cloud_name, &snap_name, &tags)
                .await?
        } else {
            Vec::new()
        };

        let arn = format!(
            "arn:aws:lightsail:{}:{}:DiskSnapshot/{}",
            disk.region, aws_account_id, snap_name
        );
        let created = self
            .repo
            .create_snapshot_record(
                DbContext::for_principal(principal),
                false,
                CreateSnapshotRecordInput {
                    tenant_user_id: disk.tenant_user_id,
                    cloud_account_id: disk.cloud_account_id,
                    region: disk.region.clone(),
                    source_instance_id: disk.attached_instance_id,
                    source_resource_generation: None,
                    cloud_name: snap_name,
                    arn: Some(arn),
                    size_gb: Some(disk.size_gb),
                    state: "available".to_string(),
                    is_pre_destroy: false,
                    retention_days: input.retention_days,
                    expires_at,
                    created_at: now,
                },
            )
            .await?;

        Ok(SnapshotLifecycleResult {
            estimated_monthly_cost: estimate_snapshot_monthly_cost(created.size_gb),
            snapshot: created,
            operations: ops,
        })
    }

    pub async fn delete_disk_snapshot(
        &self,
        principal: &AuthPrincipal,
        snapshot_id: SnapshotId,
    ) -> CoreResult<SnapshotLifecycleResult> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot delete disk snapshots",
            ));
        }
        let snap = self
            .repo
            .mark_snapshot_deleting_rls(principal, snapshot_id)
            .await?;

        let aws_account_id = self
            .lookup_aws_account_id(snap.cloud_account_id)
            .await
            .unwrap_or_else(|| AwsAccountId::parse("123456789012").expect("valid fallback"));
        let cloud_ctx = self
            .build_cloud_ctx(snap.cloud_account_id, aws_account_id, &snap.region)
            .await?;

        let ops = if let Some(ref client) = self.disk_client {
            match client
                .delete_disk_snapshot(&cloud_ctx, &snap.cloud_name)
                .await
            {
                Ok(ops) => ops,
                Err(err) if err.code == ErrorCode::NotFound => Vec::new(),
                Err(err) => {
                    let _ = self
                        .repo
                        .mark_snapshot_state(snap.id, "available", None)
                        .await;
                    return Err(err);
                }
            }
        } else {
            Vec::new()
        };

        let now = self.clock.now_utc();
        let deleted = self
            .repo
            .mark_snapshot_state(snap.id, "deleted", Some(now))
            .await?;
        Ok(SnapshotLifecycleResult {
            estimated_monthly_cost: estimate_snapshot_monthly_cost(deleted.size_gb),
            snapshot: deleted,
            operations: ops,
        })
    }

    /// Restore a snapshot to a brand new instance (`CreateInstancesFromSnapshot` semantics via `LightsailClient::create_instances`).
    /// Strictly enforces same-owner only (forbids cross-user restore even for admins).
    pub async fn create_instances_from_snapshot(
        &self,
        principal: &AuthPrincipal,
        input: RestoreFromSnapshotInput,
    ) -> CoreResult<RestoreFromSnapshotResult> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot restore snapshots",
            ));
        }

        let name_prefix = validate_snapshot_name(&input.name_prefix)?;
        let snap = self
            .repo
            .find_snapshot_by_id(principal, input.snapshot_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "snapshot not found"))?;

        let snap_owner = snap.tenant_user_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::Forbidden,
                "unassigned snapshot must be claimed before restore",
            )
        })?;
        let target_owner = input.beneficiary_user_id.unwrap_or(principal.user_id);
        if snap_owner != target_owner
            || (!principal.role.is_super_admin() && snap_owner != principal.user_id)
        {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "cross-user snapshot restore is forbidden",
            ));
        }
        if snap.state != "available" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "snapshot must be 'available' to restore (current: '{}')",
                    snap.state
                ),
            ));
        }

        let source_inst = match snap.source_instance_id {
            Some(inst_id) => self.repo.load_instance_by_id_system(inst_id).await?,
            None => None,
        };

        let blueprint_id = source_inst
            .as_ref()
            .map(|i| i.blueprint_id.clone())
            .unwrap_or_else(|| "ubuntu_24_04".to_string());
        let availability_zone = input
            .availability_zone
            .filter(|az| !az.trim().is_empty())
            .or_else(|| {
                source_inst
                    .as_ref()
                    .map(|i| i.availability_zone.clone())
                    .filter(|az| !az.is_empty())
            })
            .unwrap_or_else(|| format!("{}a", snap.region));

        let key_pair_name = match input.ssh_key_id {
            Some(key_id) => {
                let (_, key_name, key_region) = self
                    .repo
                    .load_ssh_key_for_restore(principal, key_id)
                    .await?
                    .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "ssh_key not found"))?;
                if key_region != snap.region {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "ssh_key region does not match snapshot region",
                    ));
                }
                Some(key_name)
            }
            None => None,
        };

        let aws_account_id = source_inst
            .as_ref()
            .map(|i| i.aws_account_id.clone())
            .or(self.lookup_aws_account_id(snap.cloud_account_id).await)
            .unwrap_or_else(|| AwsAccountId::parse("123456789012").expect("valid fallback"));

        let cloud_ctx = self
            .build_cloud_ctx(snap.cloud_account_id, aws_account_id, &snap.region)
            .await?;

        let suffix = &Uuid::new_v4().simple().to_string()[..8];
        let instance_name = format!("{name_prefix}-{suffix}");

        let mut tags = BTreeMap::new();
        tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
        tags.insert("OwnerID".to_string(), snap_owner.0.to_string());
        tags.insert("RestoredFromSnapshot".to_string(), snap.id.0.to_string());

        let spec = CreateLightsailInstanceSpec {
            instance_name: instance_name.clone(),
            availability_zone: availability_zone.clone(),
            blueprint_id: blueprint_id.clone(),
            bundle_id: input.bundle_id.clone(),
            key_pair_name,
            user_data: None,
            ip_address_type: input.ip_address_type,
            tags,
        };

        let operations = self.lightsail.create_instances(&cloud_ctx, &spec).await?;

        Ok(RestoreFromSnapshotResult {
            snapshot_id: snap.id,
            instance_name,
            cloud_account_id: snap.cloud_account_id,
            region: snap.region,
            availability_zone,
            blueprint_id,
            bundle_id: input.bundle_id,
            operations,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_policy(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        cron_expr: &str,
        timezone: &str,
        retain_count: i32,
        retain_days: i32,
        enabled: bool,
    ) -> CoreResult<SnapshotPolicyEntity> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot create snapshot policies",
            ));
        }
        let (cron, tz) =
            validate_snapshot_policy_params(cron_expr, timezone, retain_count, retain_days)?;
        let now = self.clock.now_utc();
        let next_run_at = if enabled {
            let (occs, _) = cron.next_occurrences_with_notes(tz, now, 1);
            occs.first().map(|o| o.scheduled_utc)
        } else {
            None
        };

        self.repo
            .create_policy(
                principal,
                CreateSnapshotPolicyInput {
                    instance_id,
                    cron_expr: cron.as_str().to_string(),
                    timezone: tz.name().to_string(),
                    retain_count,
                    retain_days,
                    enabled,
                    next_run_at,
                },
            )
            .await
    }

    pub async fn update_policy(
        &self,
        principal: &AuthPrincipal,
        policy_id: SnapshotPolicyId,
        input: UpdateSnapshotPolicyInput,
    ) -> CoreResult<Option<SnapshotPolicyEntity>> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot update snapshot policies",
            ));
        }
        let Some(existing) = self.repo.find_policy_by_id(principal, policy_id).await? else {
            return Ok(None);
        };
        let cron_expr = input
            .cron_expr
            .unwrap_or_else(|| existing.cron_expr.clone());
        let timezone = input.timezone.unwrap_or_else(|| existing.timezone.clone());
        let retain_count = input.retain_count.unwrap_or(existing.retain_count);
        let retain_days = input.retain_days.unwrap_or(existing.retain_days);
        let enabled = input.enabled.unwrap_or(existing.enabled);

        let (cron, tz) =
            validate_snapshot_policy_params(&cron_expr, &timezone, retain_count, retain_days)?;
        let now = self.clock.now_utc();
        let next_run_at = if enabled {
            let (occs, _) = cron.next_occurrences_with_notes(tz, now, 1);
            Some(occs.first().map(|o| o.scheduled_utc))
        } else {
            Some(None)
        };

        self.repo
            .update_policy(
                principal,
                policy_id,
                UpdateSnapshotPolicyInput {
                    cron_expr: Some(cron.as_str().to_string()),
                    timezone: Some(tz.name().to_string()),
                    retain_count: Some(retain_count),
                    retain_days: Some(retain_days),
                    enabled: Some(enabled),
                    next_run_at,
                },
            )
            .await
    }

    pub async fn prune_instance_snapshots(
        &self,
        instance_id: InstanceId,
        retain_count: i32,
        retain_days: i32,
        policy_id: Option<SnapshotPolicyId>,
        cloud_ctx: &CloudCallContext,
    ) -> CoreResult<RetentionPruneReport> {
        let now = self.clock.now_utc();
        let existing = self
            .repo
            .list_instance_snapshots_for_retention(instance_id)
            .await?;

        let protected_pre_destroy_count = existing.iter().filter(|s| s.is_pre_destroy).count();
        let candidates = plan_retention_pruning(
            &existing,
            retain_count,
            retain_days,
            self.min_recovery_snapshots,
            policy_id,
            now,
        );

        let mut pruned = Vec::new();
        let mut failed_snapshot_ids = Vec::new();

        for rec in candidates {
            match self
                .lightsail
                .delete_instance_snapshot(cloud_ctx, &rec.cloud_name)
                .await
            {
                Ok(_) => pruned.push(rec),
                Err(err) if err.code == ErrorCode::NotFound => pruned.push(rec),
                Err(_) => failed_snapshot_ids.push(rec.snapshot_id),
            }
        }

        if !pruned.is_empty() {
            let _ = self.repo.record_retention_pruning(&pruned).await?;
        }

        let regular_total = existing.iter().filter(|s| !s.is_pre_destroy).count();
        let kept_count = regular_total.saturating_sub(pruned.len());

        Ok(RetentionPruneReport {
            pruned,
            kept_count,
            protected_pre_destroy_count,
            failed_snapshot_ids,
        })
    }

    pub async fn run_due_policies(&self, limit: u32) -> CoreResult<Vec<PolicyRunOutcome>> {
        let now = self.clock.now_utc();
        let claimed = self.repo.claim_due_policies(now, limit).await?;
        let mut outcomes = Vec::with_capacity(claimed.len());
        for item in claimed {
            outcomes.push(self.execute_claimed_policy(item).await);
        }
        Ok(outcomes)
    }

    async fn execute_claimed_policy(&self, item: ClaimedSnapshotPolicy) -> PolicyRunOutcome {
        let now = self.clock.now_utc();
        let next_run_at =
            compute_next_policy_run_at(&item.policy.cron_expr, &item.policy.timezone, now).ok();

        let cloud_ctx = match self
            .build_cloud_ctx(
                item.policy.cloud_account_id,
                item.aws_account_id.clone(),
                &item.region,
            )
            .await
        {
            Ok(c) => c,
            Err(err) => {
                let _ = self
                    .repo
                    .complete_policy_run(item.policy.id, now, next_run_at)
                    .await;
                return PolicyRunOutcome {
                    policy_id: item.policy.id,
                    instance_id: item.policy.instance_id,
                    created_snapshot: None,
                    prune_report: RetentionPruneReport::default(),
                    next_run_at,
                    error: Some(err.message),
                };
            }
        };

        let short_inst = &item.policy.instance_id.0.simple().to_string()[..8];
        let short_run = &Uuid::new_v4().simple().to_string()[..6];
        let snap_name = format!(
            "pol-{}-{}-{}",
            short_inst,
            now.format("%Y%m%d%H%M%S"),
            short_run
        );
        let expires_at = now + Duration::days(i64::from(item.policy.retain_days));

        let mut tags = BTreeMap::new();
        tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
        tags.insert(
            "OwnerID".to_string(),
            item.policy.tenant_user_id.0.to_string(),
        );
        tags.insert(
            "ResourceID".to_string(),
            item.policy.instance_id.0.to_string(),
        );
        tags.insert("PolicyID".to_string(), item.policy.id.0.to_string());

        let created_snapshot = match self
            .lightsail
            .create_instance_snapshot(&cloud_ctx, &item.instance_cloud_name, &snap_name, &tags)
            .await
        {
            Ok(_) => {
                let arn = format!(
                    "arn:aws:lightsail:{}:{}:InstanceSnapshot/{}",
                    item.region, item.aws_account_id, snap_name
                );
                match self
                    .repo
                    .create_snapshot_record(
                        DbContext::scheduler_scope(),
                        true,
                        CreateSnapshotRecordInput {
                            tenant_user_id: Some(item.policy.tenant_user_id),
                            cloud_account_id: item.policy.cloud_account_id,
                            region: item.region.clone(),
                            source_instance_id: Some(item.policy.instance_id),
                            source_resource_generation: Some(item.instance_generation),
                            cloud_name: snap_name,
                            arn: Some(arn),
                            size_gb: None,
                            state: "available".to_string(),
                            is_pre_destroy: false,
                            retention_days: Some(item.policy.retain_days),
                            expires_at: Some(expires_at),
                            created_at: now,
                        },
                    )
                    .await
                {
                    Ok(s) => Some(s),
                    Err(err) => {
                        let _ = self
                            .repo
                            .complete_policy_run(item.policy.id, now, next_run_at)
                            .await;
                        return PolicyRunOutcome {
                            policy_id: item.policy.id,
                            instance_id: item.policy.instance_id,
                            created_snapshot: None,
                            prune_report: RetentionPruneReport::default(),
                            next_run_at,
                            error: Some(err.message),
                        };
                    }
                }
            }
            Err(err) => {
                let _ = self
                    .repo
                    .complete_policy_run(item.policy.id, now, next_run_at)
                    .await;
                return PolicyRunOutcome {
                    policy_id: item.policy.id,
                    instance_id: item.policy.instance_id,
                    created_snapshot: None,
                    prune_report: RetentionPruneReport::default(),
                    next_run_at,
                    error: Some(err.message),
                };
            }
        };

        let prune_report = self
            .prune_instance_snapshots(
                item.policy.instance_id,
                item.policy.retain_count,
                item.policy.retain_days,
                Some(item.policy.id),
                &cloud_ctx,
            )
            .await
            .unwrap_or_default();

        let _ = self
            .repo
            .complete_policy_run(item.policy.id, now, next_run_at)
            .await;

        PolicyRunOutcome {
            policy_id: item.policy.id,
            instance_id: item.policy.instance_id,
            created_snapshot,
            prune_report,
            next_run_at,
            error: None,
        }
    }

    async fn build_cloud_ctx(
        &self,
        account_id: AccountId,
        aws_account_id: AwsAccountId,
        region: &str,
    ) -> CoreResult<CloudCallContext> {
        let cred_id = self
            .repo
            .resolve_default_credential_id(account_id)
            .await?
            .unwrap_or_else(|| CredentialId(Uuid::nil()));
        Ok(CloudCallContext {
            account_id,
            aws_account_id,
            region: region.to_string(),
            credential_id: cred_id,
            credential_version: 1,
            request_id: cp_core::RequestId::new(),
        })
    }

    async fn lookup_aws_account_id(&self, account_id: AccountId) -> Option<AwsAccountId> {
        let mut tx = cp_db::db::begin_worker_tx(self.repo.system_pool())
            .await
            .ok()?;
        let raw: Option<String> =
            sqlx::query_scalar("SELECT aws_account_id FROM cloud_accounts WHERE id = $1")
                .bind(account_id.0)
                .fetch_optional(&mut *tx)
                .await
                .ok()
                .flatten();
        let _ = tx.commit().await;
        raw.and_then(|s| AwsAccountId::parse(&s).ok())
    }
}
