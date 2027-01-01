//! Task D03: Safe Compute Instance Destruction, Unmonitoring, Protection Locks,
//! ARN/Generation Verification, Pre-Destroy Snapshots, Tombstones & Dependent Cleanup (`CF-03`, `TRF-03`, `VM-03`).

use crate::access::{AccessService, REAUTH_WINDOW_SECS};
use crate::authz::{AuthzAction, C02AuthzService, PrincipalAuthzState};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal, Clock,
    CloudCallContext, CoreError, CoreResult, CredentialId, DestructionCountdownId,
    DestructionState, DestructionTriggerPath, DiskId, ErrorCode, InstanceEntity, InstanceId,
    InstanceLifecycleState, InstancePowerState, LightsailClient, MaintenanceLockEntity, RequestId,
    ResourceGenerationRef, ResourceKind, SnapshotId, StaticIpId, TriggerSource,
};
use cp_db::repos::d03::{
    CreateDestructionRecordInput, D03Repo, DestructionDependentDisk,
    DestructionDependentDnsBinding, DestructionDependentStaticIp, DestructionExecutionRecord,
    DestructionPrecheckRecord, FinalizeTombstoneInput, RecordPreDestroySnapshotInput,
    RemoveMonitoringDbInput,
};
use cp_providers::aws::credentials::MUTATION_TIMEOUT;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestroyMode {
    #[default]
    Destroy,
    Unmonitor,
}

/// Optional external DNS withdrawal hook (implemented by D10/D33 when integrated).
#[async_trait]
pub trait DnsWithdrawalHook: Send + Sync {
    async fn withdraw_binding(
        &self,
        ctx: &CloudCallContext,
        binding: &DestructionDependentDnsBinding,
    ) -> CoreResult<()>;
}

/// Optional external disk detach/delete hook.
#[async_trait]
pub trait DiskCleanupHook: Send + Sync {
    async fn cleanup_disk(
        &self,
        ctx: &CloudCallContext,
        instance_name: &str,
        disk: &DestructionDependentDisk,
        delete_disk: bool,
    ) -> CoreResult<()>;
}

#[derive(Clone, Debug)]
pub struct DestroyInstanceCommand {
    pub principal: AuthPrincipal,
    pub instance_id: InstanceId,
    pub request_id: RequestId,
    pub expected_generation: Option<i64>,
    pub expected_arn: Option<String>,
    pub snapshot_before_destroy: bool,
    pub snapshot_name: Option<String>,
    pub snapshot_retention_days: Option<i32>,
    pub cleanup_dns: bool,
    pub cleanup_static_ip: bool,
    pub release_static_ip: bool,
    pub cleanup_disk_ids: Vec<DiskId>,
    pub delete_detached_disks: bool,
    pub force_auto_destroy: bool,
    pub reason: Option<String>,
    pub confirmation_token: Option<String>,
    pub policy_id: Option<Uuid>,
    pub policy_version: Option<i64>,
    pub trigger_source: TriggerSource,
    pub decrement_quota_slot: bool,
}

impl DestroyInstanceCommand {
    #[must_use]
    pub fn canonical_confirmation_params(&self) -> Value {
        canonical_destroy_confirmation_params(
            self.instance_id,
            self.snapshot_before_destroy,
            self.cleanup_dns,
            self.cleanup_static_ip,
            self.release_static_ip,
            &self.cleanup_disk_ids,
            self.force_auto_destroy,
        )
    }
}

#[must_use]
pub fn canonical_destroy_confirmation_params(
    instance_id: InstanceId,
    snapshot_before_destroy: bool,
    cleanup_dns: bool,
    cleanup_static_ip: bool,
    release_static_ip: bool,
    cleanup_disk_ids: &[DiskId],
    force_auto_destroy: bool,
) -> Value {
    let mut disk_strs: Vec<String> = cleanup_disk_ids.iter().map(|d| d.0.to_string()).collect();
    disk_strs.sort();
    json!({
        "instance_id": instance_id.0.to_string(),
        "snapshot_before_destroy": snapshot_before_destroy,
        "cleanup_dns": cleanup_dns,
        "cleanup_static_ip": cleanup_static_ip,
        "release_static_ip": release_static_ip,
        "cleanup_disk_ids": disk_strs,
        "force_auto_destroy": force_auto_destroy,
    })
}

#[must_use]
pub fn canonical_protection_confirmation_params(
    instance_id: InstanceId,
    destroy_protected: Option<bool>,
    auto_destroy_authorized: Option<bool>,
) -> Value {
    json!({
        "instance_id": instance_id.0.to_string(),
        "protection_locked": destroy_protected,
        "auto_destroy_authorized": auto_destroy_authorized,
    })
}

#[must_use]
pub fn canonical_batch_destroy_confirmation_params(
    snapshot_before_destroy: bool,
    cleanup_dns: bool,
    cleanup_static_ip: bool,
    release_static_ip: bool,
    force_auto_destroy: bool,
) -> Value {
    json!({
        "action": "destroy",
        "snapshot_before_destroy": snapshot_before_destroy,
        "cleanup_dns": cleanup_dns,
        "cleanup_static_ip": cleanup_static_ip,
        "release_static_ip": release_static_ip,
        "force_auto_destroy": force_auto_destroy,
    })
}

#[derive(Clone, Debug)]
pub struct UnmonitorInstanceCommand {
    pub principal: AuthPrincipal,
    pub instance_id: InstanceId,
    pub request_id: RequestId,
    pub expected_generation: Option<i64>,
    pub withdraw_dns: bool,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ReMonitorInstanceCommand {
    pub principal: AuthPrincipal,
    pub instance_id: InstanceId,
    pub request_id: RequestId,
}

#[derive(Clone, Debug)]
pub struct UpdateProtectionFlagsCommand {
    pub principal: AuthPrincipal,
    pub instance_id: InstanceId,
    pub request_id: RequestId,
    pub destroy_protected: Option<bool>,
    pub auto_destroy_authorized: Option<bool>,
    pub expected_version: Option<i64>,
    pub confirmation_token: Option<String>,
}

#[derive(Clone, Debug)]
pub struct BatchDestroyCommand {
    pub principal: AuthPrincipal,
    pub request_id: RequestId,
    pub instance_ids: Vec<InstanceId>,
    pub expected_generations: BTreeMap<InstanceId, i64>,
    pub snapshot_before_destroy: bool,
    pub snapshot_retention_days: Option<i32>,
    pub cleanup_dns: bool,
    pub cleanup_static_ip: bool,
    pub release_static_ip: bool,
    pub force_auto_destroy: bool,
    pub reason: Option<String>,
    pub confirmation_token: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestroyPrecheckReport {
    pub instance_id: InstanceId,
    pub cloud_name: String,
    pub arn: Option<String>,
    pub resource_generation: i64,
    pub lifecycle_state: InstanceLifecycleState,
    pub power_state: InstancePowerState,
    pub destroy_protected: bool,
    pub auto_destroy_authorized: bool,
    pub monitoring_excluded: bool,
    pub manual_lock: bool,
    pub circuit_breaker_locked: bool,
    pub active_maintenance_locks: Vec<MaintenanceLockEntity>,
    pub can_destroy: bool,
    pub can_unmonitor: bool,
    pub blocked_reasons: Vec<String>,
    pub dependent_static_ips: Vec<DestructionDependentStaticIp>,
    pub dependent_disks: Vec<DestructionDependentDisk>,
    pub dependent_dns_bindings: Vec<DestructionDependentDnsBinding>,
    pub active_snapshots_count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanupStepFailure {
    pub step: String,
    pub target_id: String,
    pub error_code: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DependentCleanupSummary {
    pub dns_withdrawn_count: u64,
    pub static_ips_detached: Vec<StaticIpId>,
    pub static_ips_released: Vec<StaticIpId>,
    pub disks_cleaned: Vec<DiskId>,
    pub failed_steps: Vec<CleanupStepFailure>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DestroyInstanceOutcome {
    pub instance: InstanceEntity,
    pub destruction_record_id: Option<DestructionCountdownId>,
    pub final_state: DestructionState,
    pub pre_destroy_snapshot_id: Option<SnapshotId>,
    pub pre_destroy_snapshot_name: Option<String>,
    pub cloud_operation_ids: Vec<String>,
    pub cleanup: DependentCleanupSummary,
    pub partial_cleanup_pending: bool,
    pub reconciled_after_timeout: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchDestroyItemOutcome {
    pub instance_id: InstanceId,
    pub outcome: Option<DestroyInstanceOutcome>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchDestroyOutcome {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub items: Vec<BatchDestroyItemOutcome>,
}

#[derive(Clone)]
pub struct ComputeDestroyService {
    repo: D03Repo,
    authz: C02AuthzService,
    access: Arc<AccessService>,
    lightsail: Arc<dyn LightsailClient>,
    clock: Arc<dyn Clock>,
    mutation_timeout: Duration,
    dns_hook: Option<Arc<dyn DnsWithdrawalHook>>,
    disk_hook: Option<Arc<dyn DiskCleanupHook>>,
}

impl ComputeDestroyService {
    #[must_use]
    pub fn new(
        repo: D03Repo,
        authz: C02AuthzService,
        access: Arc<AccessService>,
        lightsail: Arc<dyn LightsailClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            repo,
            authz,
            access,
            lightsail,
            clock,
            mutation_timeout: MUTATION_TIMEOUT,
            dns_hook: None,
            disk_hook: None,
        }
    }

    #[must_use]
    pub fn with_mutation_timeout(mut self, timeout: Duration) -> Self {
        self.mutation_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_dns_hook(mut self, hook: Arc<dyn DnsWithdrawalHook>) -> Self {
        self.dns_hook = Some(hook);
        self
    }

    #[must_use]
    pub fn with_disk_hook(mut self, hook: Arc<dyn DiskCleanupHook>) -> Self {
        self.disk_hook = Some(hook);
        self
    }

    #[must_use]
    pub fn repo(&self) -> &D03Repo {
        &self.repo
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Read-only precheck report for UI/API preview before destroy or unmonitor.
    pub async fn precheck(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<DestroyPrecheckReport> {
        let now = self.clock.now_utc();
        let principal_state = PrincipalAuthzState::from(principal);
        self.authz
            .authorize_instance_action(
                &principal_state,
                instance_id,
                AuthzAction::ReadResource,
                now,
            )
            .await?;

        let rec = self
            .repo
            .load_destruction_precheck(principal, instance_id, now)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

        let mut blocked_reasons = Vec::new();
        if rec.instance.deleted_at.is_some()
            || rec.instance.lifecycle_state == InstanceLifecycleState::Deleted
        {
            blocked_reasons.push("instance_already_deleted".to_string());
        }
        if rec.instance.destroy_protected {
            blocked_reasons.push("protection_locked".to_string());
        }
        if rec.instance.manual_lock {
            blocked_reasons.push("manual_lock_active".to_string());
        }
        if !rec.active_maintenance_locks.is_empty() {
            blocked_reasons.push("maintenance_lock_active".to_string());
        }
        if rec.has_unknown_job {
            blocked_reasons.push("unknown_outcome_job_pending".to_string());
        }
        if !principal.role.is_super_admin() && !rec.can_destroy_quota {
            blocked_reasons.push("quota_forbids_destroy".to_string());
        }
        if !rec.cloud_account_enabled || rec.cloud_credential_id.is_none() {
            blocked_reasons.push("cloud_account_or_credential_unavailable".to_string());
        }

        let can_destroy = blocked_reasons.is_empty() && !principal.role.is_readonly();
        let can_unmonitor = principal.role.is_super_admin()
            && rec.instance.deleted_at.is_none()
            && !rec.instance.monitoring_excluded;

        Ok(DestroyPrecheckReport {
            instance_id: rec.instance.id,
            cloud_name: rec.instance.cloud_name,
            arn: rec.instance.arn,
            resource_generation: rec.instance.resource_generation,
            lifecycle_state: rec.instance.lifecycle_state,
            power_state: rec.instance.power_state,
            destroy_protected: rec.instance.destroy_protected,
            auto_destroy_authorized: rec.instance.auto_destroy_authorized,
            monitoring_excluded: rec.instance.monitoring_excluded,
            manual_lock: rec.instance.manual_lock,
            circuit_breaker_locked: rec.instance.circuit_breaker_locked,
            active_maintenance_locks: rec.active_maintenance_locks,
            can_destroy,
            can_unmonitor,
            blocked_reasons,
            dependent_static_ips: rec.static_ips,
            dependent_disks: rec.attached_disks,
            dependent_dns_bindings: rec.dns_bindings,
            active_snapshots_count: rec.active_snapshots_count,
        })
    }

    /// Execute safe compute instance destruction (`CF-03`, `TRF-03`, `VM-03`).
    pub async fn destroy_instance(
        &self,
        cmd: DestroyInstanceCommand,
    ) -> CoreResult<DestroyInstanceOutcome> {
        let now = self.clock.now_utc();
        let principal_state = PrincipalAuthzState::from(&cmd.principal);

        // 1. C02 Mode B resource authorization (zero existence oracle: cross-tenant -> 404).
        self.authz
            .authorize_instance_action(
                &principal_state,
                cmd.instance_id,
                AuthzAction::DestroyInstance,
                now,
            )
            .await?;

        // 2. Load full DB precheck state (dependencies, locks, quotas, credential metadata).
        let precheck = self
            .repo
            .load_destruction_precheck(&cmd.principal, cmd.instance_id, now)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

        // 3. Validate pre-intent locks, quotas, generation, ARN, and auto-destroy authorization.
        self.validate_precheck_for_destroy(&cmd, &precheck)?;

        // 4. Enforce 5-min reauth + single-use X-Confirmation-Token (or policy_version >= 1 for automated).
        self.enforce_destroy_authorization(&cmd, precheck.instance.resource_generation, now)
            .await?;

        let execution_mode = if is_automated_identity(&cmd.principal) {
            "auto"
        } else {
            "manual"
        };
        self.execute_verified_destroy(cmd, &precheck, execution_mode)
            .await
    }

    /// Execute verified cloud identity check, optional pre-destroy snapshot, `Committing` intent,
    /// single-attempt `DeleteInstance`, timeout reconciliation, dependent cleanup, and tombstoning.
    async fn execute_verified_destroy(
        &self,
        cmd: DestroyInstanceCommand,
        precheck: &DestructionPrecheckRecord,
        execution_mode: &str,
    ) -> CoreResult<DestroyInstanceOutcome> {
        let now = self.clock.now_utc();

        // 5. Build CloudCallContext from active credential metadata.
        let cloud_ctx = build_cloud_call_ctx(precheck, &cmd.request_id)?;

        // 6. Initialize DestructionState tracking record (assigned instances use `destruction_countdowns`).
        let mut dc_record = if let Some(owner_id) = precheck.instance.tenant_user_id {
            let evidence = json!({
                "execution_mode": execution_mode,
                "force_auto_destroy": cmd.force_auto_destroy,
                "action_intent_written": false,
                "cleanup_dns": cmd.cleanup_dns,
                "cleanup_static_ip": cmd.cleanup_static_ip,
                "release_static_ip": cmd.release_static_ip,
                "cleanup_disk_ids": cmd.cleanup_disk_ids.iter().map(|d| d.0.to_string()).collect::<Vec<_>>(),
                "delete_detached_disks": cmd.delete_detached_disks,
                "failed_cleanup_steps": [],
            });
            Some(
                self.repo
                    .create_destruction_record(
                        &cmd.principal,
                        CreateDestructionRecordInput {
                            instance_id: precheck.instance.id,
                            tenant_user_id: owner_id,
                            cloud_account_id: precheck.instance.cloud_account_id,
                            resource_generation: precheck.instance.resource_generation,
                            trigger_path: DestructionTriggerPath::PureExpiry,
                            policy_id: cmd.policy_id,
                            policy_version: cmd.policy_version.unwrap_or(1),
                            initial_status: DestructionState::PreCommitVerifying,
                            snapshot_before_destroy: cmd.snapshot_before_destroy,
                            evidence_payload: evidence,
                            now,
                        },
                    )
                    .await?,
            )
        } else {
            None
        };

        // 7. Re-verify cloud instance identity (ARN, created_at, region, managed tags) BEFORE commit.
        if let Err(err) = self
            .verify_cloud_identity_before_commit(&cloud_ctx, &precheck.instance)
            .await
        {
            if let Some(ref dc) = dc_record {
                let _ = self
                    .repo
                    .transition_destruction_state(
                        &cmd.principal,
                        dc.id,
                        &[DestructionState::PreCommitVerifying],
                        DestructionState::WaitingManualVerification,
                        dc.version,
                        Some(json!({ "identity_verification_error": err.message })),
                        None,
                        self.clock.now_utc(),
                    )
                    .await;
            }
            self.append_failure_audit(
                &cmd.principal,
                &precheck.instance,
                &cmd.request_id,
                "instance.destroy_identity_mismatch",
                &err,
            )
            .await;
            return Err(err);
        }

        // 8. Pre-destroy snapshot hook (`VM-03`: if snapshot is required and fails, ABORT destruction).
        let mut pre_destroy_snapshot_id = None;
        let mut pre_destroy_snapshot_name = None;
        let mut cloud_operation_ids = Vec::new();
        if cmd.snapshot_before_destroy {
            if let Some(dc) = dc_record.take() {
                dc_record = Some(
                    self.repo
                        .transition_destruction_state(
                            &cmd.principal,
                            dc.id,
                            &[DestructionState::PreCommitVerifying],
                            DestructionState::SnapshottingPrereq,
                            dc.version,
                            None,
                            None,
                            self.clock.now_utc(),
                        )
                        .await?,
                );
            }
            let snap_name = cmd.snapshot_name.clone().unwrap_or_else(|| {
                format!(
                    "{}-pre-destroy-g{}-{}",
                    precheck.instance.cloud_name,
                    precheck.instance.resource_generation,
                    self.clock.now_utc().timestamp()
                )
            });
            let mut tags = BTreeMap::new();
            tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
            tags.insert("PreDestroy".to_string(), "true".to_string());
            tags.insert(
                "CloudPilotInstanceId".to_string(),
                precheck.instance.id.0.to_string(),
            );

            match tokio::time::timeout(
                self.mutation_timeout,
                self.lightsail.create_instance_snapshot(
                    &cloud_ctx,
                    &precheck.instance.cloud_name,
                    &snap_name,
                    &tags,
                ),
            )
            .await
            {
                Ok(Ok(ops)) => {
                    for op in &ops {
                        cloud_operation_ids.push(op.id.clone());
                    }
                    let snap_id = self
                        .repo
                        .record_pre_destroy_snapshot(
                            &cmd.principal,
                            RecordPreDestroySnapshotInput {
                                tenant_user_id: precheck.instance.tenant_user_id,
                                cloud_account_id: precheck.instance.cloud_account_id,
                                region: precheck.instance.region.clone(),
                                source_instance_id: precheck.instance.id,
                                source_resource_generation: precheck.instance.resource_generation,
                                cloud_name: snap_name.clone(),
                                arn: None,
                                retention_days: cmd.snapshot_retention_days,
                                now: self.clock.now_utc(),
                            },
                        )
                        .await?;
                    pre_destroy_snapshot_id = Some(snap_id);
                    pre_destroy_snapshot_name = Some(snap_name);
                }
                Ok(Err(err)) => {
                    if let Some(ref dc) = dc_record {
                        let _ = self
                            .repo
                            .transition_destruction_state(
                                &cmd.principal,
                                dc.id,
                                &[DestructionState::SnapshottingPrereq],
                                DestructionState::SnapshotFailedAborted,
                                dc.version,
                                Some(json!({ "snapshot_error": err.message })),
                                Some("pre_destroy_snapshot_failed"),
                                self.clock.now_utc(),
                            )
                            .await;
                    }
                    self.append_failure_audit(
                        &cmd.principal,
                        &precheck.instance,
                        &cmd.request_id,
                        "instance.destroy_snapshot_failed",
                        &err,
                    )
                    .await;
                    return Err(err);
                }
                Err(_) => {
                    let err = CoreError::new(
                        ErrorCode::ProviderTimeout,
                        "pre-destroy snapshot creation timed out; destruction aborted",
                    );
                    if let Some(ref dc) = dc_record {
                        let _ = self
                            .repo
                            .transition_destruction_state(
                                &cmd.principal,
                                dc.id,
                                &[DestructionState::SnapshottingPrereq],
                                DestructionState::SnapshotFailedAborted,
                                dc.version,
                                Some(json!({ "snapshot_error": err.message })),
                                Some("pre_destroy_snapshot_timeout"),
                                self.clock.now_utc(),
                            )
                            .await;
                    }
                    self.append_failure_audit(
                        &cmd.principal,
                        &precheck.instance,
                        &cmd.request_id,
                        "instance.destroy_snapshot_failed",
                        &err,
                    )
                    .await;
                    return Err(err);
                }
            }
        }

        // 9. IRREVERSIBLE POINT: Persist `Committing` + `action_intent_written = true` + Intent Audit BEFORE DeleteInstance!
        if let Some(dc) = dc_record.take() {
            let from_state = if cmd.snapshot_before_destroy {
                DestructionState::SnapshottingPrereq
            } else {
                DestructionState::PreCommitVerifying
            };
            dc_record = Some(
                self.repo
                    .transition_destruction_state(
                        &cmd.principal,
                        dc.id,
                        &[from_state],
                        DestructionState::Committing,
                        dc.version,
                        Some(json!({
                            "action_intent_written": true,
                            "pre_destroy_snapshot_id": pre_destroy_snapshot_id.map(|s| s.0.to_string()),
                            "pre_destroy_snapshot_name": pre_destroy_snapshot_name,
                        })),
                        None,
                        self.clock.now_utc(),
                    )
                    .await?,
            );
        }

        self.repo
            .append_destruction_audit(
                &cmd.principal,
                &AuditLogEntry {
                    occurred_at: self.clock.now_utc(),
                    actor_user_id: Some(cmd.principal.user_id),
                    beneficiary_user_id: precheck
                        .instance
                        .tenant_user_id
                        .or(Some(cmd.principal.user_id)),
                    auth_identity_type: cmd.principal.identity_type,
                    source_ip: None,
                    entry_point: entry_point_for(cmd.principal.identity_type),
                    cloud_account_id: Some(precheck.instance.cloud_account_id),
                    region: Some(precheck.instance.region.clone()),
                    instance_id: Some(precheck.instance.id),
                    resource_generation: Some(precheck.instance.resource_generation),
                    action: "instance.destroy_intent".to_string(),
                    policy_id: cmd.policy_id,
                    threshold_evidence: None,
                    before_state: Some(json!({
                        "cloud_name": precheck.instance.cloud_name,
                        "arn": precheck.instance.arn,
                        "resource_generation": precheck.instance.resource_generation,
                        "force_auto_destroy": cmd.force_auto_destroy,
                    })),
                    after_state: Some(json!({
                        "status": "committing",
                        "action_intent_written": true,
                    })),
                    request_id: Some(cmd.request_id.0.clone()),
                    aws_request_id: None,
                    job_id: None,
                    attempt_count: 1,
                    duration_ms: None,
                    outcome: AuditOutcome::Intent,
                    error_code: None,
                },
            )
            .await?;

        if let Some(dc) = dc_record.take() {
            dc_record = Some(
                self.repo
                    .transition_destruction_state(
                        &cmd.principal,
                        dc.id,
                        &[DestructionState::Committing],
                        DestructionState::DeletingCloud,
                        dc.version,
                        None,
                        None,
                        self.clock.now_utc(),
                    )
                    .await?,
            );
        }

        // 10. Single-attempt AWS DeleteInstance call (ZERO implicit retry!).
        let force_add_ons = cmd.force_auto_destroy || !cmd.cleanup_disk_ids.is_empty();
        let delete_res = tokio::time::timeout(
            self.mutation_timeout,
            self.lightsail.delete_instance(
                &cloud_ctx,
                &precheck.instance.cloud_name,
                force_add_ons,
            ),
        )
        .await;

        let mut reconciled_after_timeout = false;
        let aws_request_id: Option<String>;

        match delete_res {
            Ok(Ok(ops)) => {
                for op in &ops {
                    cloud_operation_ids.push(op.id.clone());
                }
                aws_request_id = ops.first().map(|o| o.id.clone());
            }
            Ok(Err(err)) if is_ambiguous_or_timeout_error(&err) => {
                reconciled_after_timeout = true;
                aws_request_id = err.aws_request_id.clone();
                if let Some(dc) = dc_record.take() {
                    dc_record = Some(
                        self.repo
                            .transition_destruction_state(
                                &cmd.principal,
                                dc.id,
                                &[DestructionState::DeletingCloud],
                                DestructionState::UnknownOutcomeReconciling,
                                dc.version,
                                Some(json!({ "delete_error": err.message })),
                                None,
                                self.clock.now_utc(),
                            )
                            .await?,
                    );
                }
                let rec_ops = self
                    .reconcile_after_delete_timeout(
                        &cmd.principal,
                        &cloud_ctx,
                        &precheck.instance,
                        dc_record.as_mut(),
                        &cmd.request_id,
                    )
                    .await?;
                cloud_operation_ids.extend(rec_ops);
            }
            Err(_) => {
                reconciled_after_timeout = true;
                let err = CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "DeleteInstance call exceeded mutation_timeout",
                );
                aws_request_id = None;
                if let Some(dc) = dc_record.take() {
                    dc_record = Some(
                        self.repo
                            .transition_destruction_state(
                                &cmd.principal,
                                dc.id,
                                &[DestructionState::DeletingCloud],
                                DestructionState::UnknownOutcomeReconciling,
                                dc.version,
                                Some(json!({ "delete_error": err.message })),
                                None,
                                self.clock.now_utc(),
                            )
                            .await?,
                    );
                }
                let rec_ops = self
                    .reconcile_after_delete_timeout(
                        &cmd.principal,
                        &cloud_ctx,
                        &precheck.instance,
                        dc_record.as_mut(),
                        &cmd.request_id,
                    )
                    .await?;
                cloud_operation_ids.extend(rec_ops);
            }
            Ok(Err(err)) => {
                // Non-ambiguous permanent failure (e.g., ProviderAccessDenied).
                if let Some(ref dc) = dc_record {
                    let _ = self
                        .repo
                        .transition_destruction_state(
                            &cmd.principal,
                            dc.id,
                            &[DestructionState::DeletingCloud],
                            DestructionState::WaitingManualVerification,
                            dc.version,
                            Some(json!({ "delete_error": err.message })),
                            None,
                            self.clock.now_utc(),
                        )
                        .await;
                }
                self.append_failure_audit(
                    &cmd.principal,
                    &precheck.instance,
                    &cmd.request_id,
                    "instance.destroy_cloud_failed",
                    &err,
                )
                .await;
                return Err(err);
            }
        }

        // 11. Cloud instance is confirmed deleted! Transition to CleaningUpDependents.
        if let Some(dc) = dc_record.take() {
            let from = if reconciled_after_timeout {
                DestructionState::UnknownOutcomeReconciling
            } else {
                DestructionState::DeletingCloud
            };
            dc_record = Some(
                self.repo
                    .transition_destruction_state(
                        &cmd.principal,
                        dc.id,
                        &[from],
                        DestructionState::CleaningUpDependents,
                        dc.version,
                        Some(json!({
                            "cloud_operation_ids": cloud_operation_ids,
                            "reconciled_after_timeout": reconciled_after_timeout,
                        })),
                        None,
                        self.clock.now_utc(),
                    )
                    .await?,
            );
        }

        // 12. Independent dependent cleanup (static IPs, disks, DNS). Partial failures are isolated
        //     and NEVER prevent tombstoning or cause re-invocation of DeleteInstance.
        let cleanup = self
            .run_dependent_cleanup(
                &cmd.principal,
                &cloud_ctx,
                precheck,
                cmd.cleanup_dns,
                cmd.cleanup_static_ip,
                cmd.release_static_ip,
                &cmd.cleanup_disk_ids,
                cmd.delete_detached_disks,
            )
            .await;

        // 13. Clean post-destroy soft/archive DB tombstone update.
        let tombstone_reason = cmd.reason.clone().unwrap_or_else(|| {
            if execution_mode == "batch" {
                "batch_destroyed_by_cloudpilot".to_string()
            } else {
                "destroyed_by_cloudpilot".to_string()
            }
        });
        let tombstoned = self
            .repo
            .finalize_instance_tombstone(
                &cmd.principal,
                FinalizeTombstoneInput {
                    instance_id: precheck.instance.id,
                    expected_generation: precheck.instance.resource_generation,
                    reason: tombstone_reason,
                    decrement_quota_slot: cmd.decrement_quota_slot,
                    request_id: Some(cmd.request_id.0.clone()),
                    aws_request_id,
                    now: self.clock.now_utc(),
                },
            )
            .await?;

        let partial_cleanup_pending = !cleanup.failed_steps.is_empty();
        let final_state = if partial_cleanup_pending {
            DestructionState::CleaningUpDependents
        } else {
            DestructionState::Completed
        };

        if let Some(dc) = dc_record.take() {
            let patch = json!({
                "cleanup_summary": cleanup,
                "failed_cleanup_steps": cleanup.failed_steps,
                "partial_cleanup_pending": partial_cleanup_pending,
                "release_static_ip": cmd.release_static_ip,
                "delete_detached_disks": cmd.delete_detached_disks,
            });
            if partial_cleanup_pending {
                // Persist partial cleanup metadata while staying in CleaningUpDependents.
                let updated = self
                    .repo
                    .transition_destruction_state(
                        &cmd.principal,
                        dc.id,
                        &[DestructionState::CleaningUpDependents],
                        DestructionState::CleaningUpDependents,
                        dc.version,
                        Some(patch),
                        None,
                        self.clock.now_utc(),
                    )
                    .await?;
                dc_record = Some(updated);
            } else {
                let updated = self
                    .repo
                    .transition_destruction_state(
                        &cmd.principal,
                        dc.id,
                        &[DestructionState::CleaningUpDependents],
                        DestructionState::Completed,
                        dc.version,
                        Some(patch),
                        None,
                        self.clock.now_utc(),
                    )
                    .await?;
                dc_record = Some(updated);
            }
        }

        Ok(DestroyInstanceOutcome {
            instance: tombstoned,
            destruction_record_id: dc_record.map(|d| d.id),
            final_state,
            pre_destroy_snapshot_id,
            pre_destroy_snapshot_name,
            cloud_operation_ids,
            cleanup,
            partial_cleanup_pending,
            reconciled_after_timeout,
        })
    }

    /// Retry ONLY failed dependent cleanup steps after an instance is already tombstoned (`VM-03`).
    /// Never re-issues `LightsailClient::delete_instance`.
    pub async fn retry_failed_cleanup(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        request_id: RequestId,
    ) -> CoreResult<DestroyInstanceOutcome> {
        let now = self.clock.now_utc();
        let precheck = self
            .repo
            .load_destruction_precheck(principal, instance_id, now)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

        if precheck.instance.deleted_at.is_none() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Instance is not tombstoned; cannot run post-destroy cleanup retry",
            ));
        }

        let dc = self
            .repo
            .find_latest_cleanup_target_for_instance(principal, instance_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::NotFound,
                    "No destruction record found for instance",
                )
            })?;

        let cloud_ctx = build_cloud_call_ctx(&precheck, &request_id)?;
        let release_static_ip = dc
            .evidence_payload
            .get("release_static_ip")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let delete_detached_disks = dc
            .evidence_payload
            .get("delete_detached_disks")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let failed_steps: Vec<CleanupStepFailure> = dc
            .evidence_payload
            .get("failed_cleanup_steps")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();

        let retry_static_ip_ids: Vec<StaticIpId> = failed_steps
            .iter()
            .filter(|f| f.step == "static_ip")
            .filter_map(|f| Uuid::parse_str(&f.target_id).ok().map(StaticIpId))
            .collect();
        let retry_static_ip = !retry_static_ip_ids.is_empty();
        let retry_dns = failed_steps.iter().any(|f| f.step == "dns");
        let retry_disk_ids: Vec<DiskId> = failed_steps
            .iter()
            .filter(|f| f.step == "disk")
            .filter_map(|f| Uuid::parse_str(&f.target_id).ok().map(DiskId))
            .collect();

        let mut precheck_for_retry = precheck;
        if retry_static_ip {
            let extra_sips = self
                .repo
                .list_static_ips_by_ids(principal, &retry_static_ip_ids)
                .await?;
            for sip in extra_sips {
                if !precheck_for_retry.static_ips.iter().any(|s| s.id == sip.id) {
                    precheck_for_retry.static_ips.push(sip);
                }
            }
        }
        if !retry_disk_ids.is_empty() {
            let extra_disks = self
                .repo
                .list_disks_by_ids(principal, &retry_disk_ids)
                .await?;
            for disk in extra_disks {
                if !precheck_for_retry
                    .attached_disks
                    .iter()
                    .any(|d| d.id == disk.id)
                {
                    precheck_for_retry.attached_disks.push(disk);
                }
            }
        }

        let cleanup = self
            .run_dependent_cleanup(
                principal,
                &cloud_ctx,
                &precheck_for_retry,
                retry_dns,
                retry_static_ip,
                release_static_ip,
                &retry_disk_ids,
                delete_detached_disks,
            )
            .await;

        let partial_cleanup_pending = !cleanup.failed_steps.is_empty();
        let next_state = if partial_cleanup_pending {
            DestructionState::CleaningUpDependents
        } else {
            DestructionState::Completed
        };

        let updated_dc = self
            .repo
            .transition_destruction_state(
                principal,
                dc.id,
                &[
                    DestructionState::CleaningUpDependents,
                    DestructionState::Completed,
                ],
                next_state,
                dc.version,
                Some(json!({
                    "cleanup_summary": cleanup,
                    "failed_cleanup_steps": cleanup.failed_steps,
                    "partial_cleanup_pending": partial_cleanup_pending,
                    "cleanup_retried_at": now,
                })),
                None,
                now,
            )
            .await?;

        Ok(DestroyInstanceOutcome {
            instance: precheck_for_retry.instance,
            destruction_record_id: Some(updated_dc.id),
            final_state: updated_dc.status,
            pre_destroy_snapshot_id: None,
            pre_destroy_snapshot_name: None,
            cloud_operation_ids: Vec::new(),
            cleanup,
            partial_cleanup_pending,
            reconciled_after_timeout: false,
        })
    }

    /// Admin-only: Remove monitoring (`VM-03`). Keeps cloud instance running and preserves historical ledger.
    pub async fn unmonitor_instance(
        &self,
        cmd: UnmonitorInstanceCommand,
    ) -> CoreResult<InstanceEntity> {
        let now = self.clock.now_utc();
        let principal_state = PrincipalAuthzState::from(&cmd.principal);

        self.authz
            .authorize_instance_action(
                &principal_state,
                cmd.instance_id,
                AuthzAction::RemoveMonitoring,
                now,
            )
            .await?;

        self.repo
            .apply_remove_monitoring(
                &cmd.principal,
                RemoveMonitoringDbInput {
                    instance_id: cmd.instance_id,
                    expected_generation: cmd.expected_generation,
                    withdraw_dns: cmd.withdraw_dns,
                    reason: cmd.reason,
                    request_id: Some(cmd.request_id.0),
                    now,
                },
            )
            .await
    }

    /// Admin-only: Re-onboard an unmonitored instance (`PL-01` re-enables `destroy_protected = true`).
    pub async fn re_monitor_instance(
        &self,
        cmd: ReMonitorInstanceCommand,
    ) -> CoreResult<InstanceEntity> {
        let now = self.clock.now_utc();
        let principal_state = PrincipalAuthzState::from(&cmd.principal);

        self.authz
            .authorize_instance_action(
                &principal_state,
                cmd.instance_id,
                AuthzAction::ReMonitor,
                now,
            )
            .await?;

        let precheck = self
            .repo
            .load_destruction_precheck(&cmd.principal, cmd.instance_id, now)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

        let observed_state = if precheck.cloud_credential_id.is_some() {
            let ctx = build_cloud_call_ctx(&precheck, &cmd.request_id)?;
            self.lightsail
                .get_instance_state(&ctx, &precheck.instance.cloud_name)
                .await
                .ok()
        } else {
            None
        };

        self.repo
            .apply_re_monitor(
                &cmd.principal,
                cmd.instance_id,
                observed_state,
                Some(cmd.request_id.0),
                now,
            )
            .await
    }

    /// Update protection flags (`destroy_protected` / `auto_destroy_authorized`).
    /// Unlocking `destroy_protected` or enabling `auto_destroy_authorized` requires 5-min reauth + X-Confirmation-Token.
    pub async fn update_protection_flags(
        &self,
        cmd: UpdateProtectionFlagsCommand,
    ) -> CoreResult<InstanceEntity> {
        let now = self.clock.now_utc();
        let principal_state = PrincipalAuthzState::from(&cmd.principal);

        self.authz
            .authorize_instance_action(
                &principal_state,
                cmd.instance_id,
                AuthzAction::ManageProtectionLock,
                now,
            )
            .await?;

        let precheck = self
            .repo
            .load_destruction_precheck(&cmd.principal, cmd.instance_id, now)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;

        let requires_confirmation =
            cmd.destroy_protected == Some(false) || cmd.auto_destroy_authorized == Some(true);

        if requires_confirmation {
            self.enforce_reauth_window(&cmd.principal, now).await?;
            let raw_tok = cmd.confirmation_token.as_deref().ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ConfirmationRequired,
                    "X-Confirmation-Token header is required to unlock protection or authorize auto-destroy",
                )
            })?;
            let resources = vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: cmd.instance_id.0.to_string(),
                generation: precheck.instance.resource_generation,
            }];
            let params = canonical_protection_confirmation_params(
                cmd.instance_id,
                cmd.destroy_protected,
                cmd.auto_destroy_authorized,
            );
            self.access
                .verify_and_consume_confirmation(
                    &cmd.principal,
                    raw_tok,
                    "unlock_protection",
                    &resources,
                    &params,
                )
                .await?;
        }

        self.repo
            .update_protection_flags(
                &cmd.principal,
                cmd.instance_id,
                cmd.destroy_protected,
                cmd.auto_destroy_authorized,
                cmd.expected_version,
                Some(&cmd.request_id.0),
                now,
            )
            .await
    }

    /// Atomic-precheck batch destroy (`ID-02`, `VM-02`, `VM-03`):
    /// Rejects the entire batch BEFORE touching AWS if ANY target is unauthorized,
    /// cross-tenant (404), protected (403), maintenance-locked (409), or fails confirmation.
    pub async fn batch_destroy(&self, cmd: BatchDestroyCommand) -> CoreResult<BatchDestroyOutcome> {
        let now = self.clock.now_utc();
        if cmd.instance_ids.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Batch destroy requires at least one instance_id",
            ));
        }

        let mut seen = HashSet::new();
        for id in &cmd.instance_ids {
            if !seen.insert(*id) {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    format!("duplicate instance_id {} in batch destroy", id.0),
                ));
            }
        }

        let principal_state = PrincipalAuthzState::from(&cmd.principal);
        let authz_items: Vec<(InstanceId, AuthzAction)> = cmd
            .instance_ids
            .iter()
            .map(|id| (*id, AuthzAction::DestroyInstance))
            .collect();
        self.authz
            .authorize_instance_batch(&principal_state, &authz_items, now)
            .await?;

        let mut prechecks = Vec::with_capacity(cmd.instance_ids.len());
        let mut target_refs = Vec::with_capacity(cmd.instance_ids.len());
        for inst_id in &cmd.instance_ids {
            let pc = self
                .repo
                .load_destruction_precheck(&cmd.principal, *inst_id, now)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Instance not found"))?;
            let exp_gen = cmd.expected_generations.get(inst_id).copied();
            self.validate_batch_target_precheck(&cmd, &pc, exp_gen)?;
            target_refs.push(ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_id.0.to_string(),
                generation: pc.instance.resource_generation,
            });
            prechecks.push(pc);
        }

        self.enforce_reauth_window(&cmd.principal, now).await?;
        let raw_tok = cmd.confirmation_token.as_deref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::ConfirmationRequired,
                "X-Confirmation-Token header is required for batch destroy",
            )
        })?;
        let batch_params = canonical_batch_destroy_confirmation_params(
            cmd.snapshot_before_destroy,
            cmd.cleanup_dns,
            cmd.cleanup_static_ip,
            cmd.release_static_ip,
            cmd.force_auto_destroy,
        );
        self.access
            .verify_and_consume_confirmation(
                &cmd.principal,
                raw_tok,
                "destroy",
                &target_refs,
                &batch_params,
            )
            .await?;

        // All targets verified and confirmation consumed; execute item-by-item using pre-verified system auth.
        let mut items = Vec::with_capacity(prechecks.len());
        let mut succeeded = 0usize;
        let mut failed = 0usize;

        for pc in prechecks {
            let sub_cmd = DestroyInstanceCommand {
                principal: cmd.principal.clone(),
                instance_id: pc.instance.id,
                request_id: cmd.request_id.clone(),
                expected_generation: Some(pc.instance.resource_generation),
                expected_arn: pc.instance.arn.clone(),
                snapshot_before_destroy: cmd.snapshot_before_destroy,
                snapshot_name: None,
                snapshot_retention_days: cmd.snapshot_retention_days,
                cleanup_dns: cmd.cleanup_dns,
                cleanup_static_ip: cmd.cleanup_static_ip,
                release_static_ip: cmd.release_static_ip,
                cleanup_disk_ids: Vec::new(),
                delete_detached_disks: false,
                force_auto_destroy: cmd.force_auto_destroy,
                reason: cmd.reason.clone(),
                confirmation_token: None,
                policy_id: None,
                policy_version: None,
                trigger_source: TriggerSource::Api,
                decrement_quota_slot: true,
            };
            match self.execute_verified_destroy(sub_cmd, &pc, "batch").await {
                Ok(out) => {
                    succeeded += 1;
                    items.push(BatchDestroyItemOutcome {
                        instance_id: pc.instance.id,
                        outcome: Some(out),
                        error_code: None,
                        error_message: None,
                    });
                }
                Err(err) => {
                    failed += 1;
                    items.push(BatchDestroyItemOutcome {
                        instance_id: pc.instance.id,
                        outcome: None,
                        error_code: Some(err.code.as_str().to_string()),
                        error_message: Some(err.message),
                    });
                }
            }
        }

        Ok(BatchDestroyOutcome {
            total: items.len(),
            succeeded,
            failed,
            items,
        })
    }

    fn validate_precheck_for_destroy(
        &self,
        cmd: &DestroyInstanceCommand,
        precheck: &DestructionPrecheckRecord,
    ) -> CoreResult<()> {
        if precheck.instance.deleted_at.is_some()
            || precheck.instance.lifecycle_state == InstanceLifecycleState::Deleted
        {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "instance has already been destroyed",
            ));
        }
        if precheck.instance.lifecycle_state == InstanceLifecycleState::Deleting {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "instance destruction is already in progress",
            ));
        }
        if let Some(exp_gen) = cmd.expected_generation {
            if precheck.instance.resource_generation != exp_gen {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "resource_generation mismatch: expected {exp_gen}, found {}",
                        precheck.instance.resource_generation
                    ),
                ));
            }
        }
        if let Some(ref exp_arn) = cmd.expected_arn {
            if precheck.instance.arn.as_deref() != Some(exp_arn.as_str()) {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "instance ARN does not match expected ARN",
                ));
            }
        }
        if precheck.instance.destroy_protected {
            return Err(CoreError::new(
                ErrorCode::ProtectionLocked,
                "instance destruction is blocked by protection lock",
            ));
        }
        if precheck.instance.manual_lock {
            return Err(CoreError::new(
                ErrorCode::ProtectionLocked,
                "instance destruction is blocked by manual lock",
            ));
        }
        if !precheck.active_maintenance_locks.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "instance destruction is blocked by an active maintenance lock",
            ));
        }
        if precheck.has_unknown_job {
            return Err(CoreError::new(
                ErrorCode::UnknownOutcome,
                "instance has a pending unknown_outcome job requiring reconciliation",
            ));
        }
        if let Some(st) = precheck.active_countdown_status {
            if matches!(
                st,
                DestructionState::Committing
                    | DestructionState::DeletingCloud
                    | DestructionState::UnknownOutcomeReconciling
            ) {
                return Err(CoreError::new(
                    ErrorCode::UnknownOutcome,
                    "instance already has an active committing or reconciling destruction",
                ));
            }
        }
        if !cmd.principal.role.is_super_admin() && !precheck.can_destroy_quota {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "user quota policy forbids instance destruction",
            ));
        }
        if cmd.force_auto_destroy {
            if !precheck.instance.auto_destroy_authorized {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "force_auto_destroy requires explicit per-instance auto_destroy_authorized",
                ));
            }
            if !cmd.principal.role.is_super_admin() && !precheck.can_auto_destroy_quota {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "user quota policy forbids auto-destruction",
                ));
            }
        }
        if !precheck.cloud_account_enabled {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "target cloud account is disabled",
            ));
        }
        if precheck.cloud_credential_id.is_none() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "no active cloud credential binding for target account",
            ));
        }
        Ok(())
    }

    fn validate_batch_target_precheck(
        &self,
        cmd: &BatchDestroyCommand,
        precheck: &DestructionPrecheckRecord,
        expected_generation: Option<i64>,
    ) -> CoreResult<()> {
        let single = DestroyInstanceCommand {
            principal: cmd.principal.clone(),
            instance_id: precheck.instance.id,
            request_id: cmd.request_id.clone(),
            expected_generation,
            expected_arn: None,
            snapshot_before_destroy: cmd.snapshot_before_destroy,
            snapshot_name: None,
            snapshot_retention_days: cmd.snapshot_retention_days,
            cleanup_dns: cmd.cleanup_dns,
            cleanup_static_ip: cmd.cleanup_static_ip,
            release_static_ip: cmd.release_static_ip,
            cleanup_disk_ids: Vec::new(),
            delete_detached_disks: false,
            force_auto_destroy: cmd.force_auto_destroy,
            reason: cmd.reason.clone(),
            confirmation_token: None,
            policy_id: None,
            policy_version: None,
            trigger_source: TriggerSource::Api,
            decrement_quota_slot: true,
        };
        self.validate_precheck_for_destroy(&single, precheck)
    }

    async fn enforce_reauth_window(
        &self,
        principal: &AuthPrincipal,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let last_reauth = self
            .access
            .repo()
            .get_session_last_reauth_at(principal, now)
            .await?;
        let Some(ts) = last_reauth else {
            return Err(CoreError::new(
                ErrorCode::ReauthRequired,
                "recent re-authentication within 5 minutes is required",
            ));
        };
        let age = (now - ts).num_seconds();
        if !(-5..=REAUTH_WINDOW_SECS).contains(&age) {
            return Err(CoreError::new(
                ErrorCode::ReauthRequired,
                "re-authentication has expired; please re-authenticate within 5 minutes",
            ));
        }
        Ok(())
    }

    async fn enforce_destroy_authorization(
        &self,
        cmd: &DestroyInstanceCommand,
        resource_generation: i64,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        if is_automated_identity(&cmd.principal) {
            if cmd.confirmation_token.is_some() {
                return Err(CoreError::new(
                    ErrorCode::ConfirmationMismatch,
                    "automated executions must not supply interactive confirmation tokens",
                ));
            }
            if cmd.policy_version.unwrap_or(0) < 1 {
                return Err(CoreError::new(
                    ErrorCode::ConfirmationMismatch,
                    "automated destruction requires persisted policy_version >= 1",
                ));
            }
            return Ok(());
        }

        self.enforce_reauth_window(&cmd.principal, now).await?;
        let raw_tok = cmd.confirmation_token.as_deref().ok_or_else(|| {
            CoreError::new(
                ErrorCode::ConfirmationRequired,
                "X-Confirmation-Token header is required for instance destruction",
            )
        })?;
        let resources = vec![ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: cmd.instance_id.0.to_string(),
            generation: resource_generation,
        }];
        let params = cmd.canonical_confirmation_params();
        self.access
            .verify_and_consume_confirmation(
                &cmd.principal,
                raw_tok,
                "destroy",
                &resources,
                &params,
            )
            .await
    }

    async fn verify_cloud_identity_before_commit(
        &self,
        cloud_ctx: &CloudCallContext,
        instance: &InstanceEntity,
    ) -> CoreResult<()> {
        let cloud_opt = self
            .lightsail
            .get_instance(cloud_ctx, &instance.cloud_name)
            .await?;
        let Some(cloud_inst) = cloud_opt else {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "cloud instance '{}' not found during pre-commit identity check",
                    instance.cloud_name
                ),
            ));
        };
        if let Some(ref db_arn) = instance.arn {
            if cloud_inst.arn != *db_arn {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "cloud instance ARN mismatch for '{}': expected '{}', found '{}'",
                        instance.cloud_name, db_arn, cloud_inst.arn
                    ),
                ));
            }
        }
        if cloud_inst.region != instance.region {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cloud instance region mismatch during pre-commit identity check",
            ));
        }
        if let Some(db_created_at) = instance.cloud_created_at {
            if (cloud_inst.created_at - db_created_at).num_seconds().abs() > 2 {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "cloud instance creation timestamp mismatch; possible external replacement",
                ));
            }
        }
        if let Some(tag_id) = cloud_inst.tags.get("CloudPilotInstanceId") {
            if *tag_id != instance.id.0.to_string() {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "cloud instance managed tag CloudPilotInstanceId mismatch",
                ));
            }
        }
        Ok(())
    }

    async fn reconcile_after_delete_timeout(
        &self,
        principal: &AuthPrincipal,
        cloud_ctx: &CloudCallContext,
        instance: &InstanceEntity,
        dc_record: Option<&mut DestructionExecutionRecord>,
        request_id: &RequestId,
    ) -> CoreResult<Vec<String>> {
        let ops_res = self
            .lightsail
            .get_operations_for_resource(cloud_ctx, &instance.cloud_name)
            .await;
        let inst_res = self
            .lightsail
            .get_instance(cloud_ctx, &instance.cloud_name)
            .await;

        let op_ids: Vec<String> = ops_res
            .as_ref()
            .map(|ops| {
                ops.iter()
                    .filter(|o| o.operation_type == "DeleteInstance")
                    .map(|o| o.id.clone())
                    .collect()
            })
            .unwrap_or_default();

        match inst_res {
            Ok(None) => Ok(op_ids),
            Ok(Some(cloud_inst)) if matches!(cloud_inst.state, InstancePowerState::Deleted) => {
                Ok(op_ids)
            }
            Ok(Some(cloud_inst)) => {
                if let Some(dc) = dc_record {
                    let updated = self
                        .repo
                        .transition_destruction_state(
                            principal,
                            dc.id,
                            &[DestructionState::UnknownOutcomeReconciling],
                            DestructionState::WaitingManualVerification,
                            dc.version,
                            Some(json!({
                                "reconciled_cloud_state": format!("{:?}", cloud_inst.state),
                                "reconciled_arn": cloud_inst.arn,
                            })),
                            None,
                            self.clock.now_utc(),
                        )
                        .await?;
                    *dc = updated;
                }
                let err = CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "cloud instance '{}' still exists after DeleteInstance timeout (state {:?})",
                        instance.cloud_name, cloud_inst.state
                    ),
                );
                self.append_failure_audit(
                    principal,
                    instance,
                    request_id,
                    "instance.destroy_reconciled_still_exists",
                    &err,
                )
                .await;
                Err(err)
            }
            Err(err) => {
                let unknown_err = CoreError::new(
                    ErrorCode::UnknownOutcome,
                    format!(
                        "unable to verify DeleteInstance outcome via read-only reconciliation: {}",
                        err.message
                    ),
                );
                self.append_failure_audit(
                    principal,
                    instance,
                    request_id,
                    "instance.destroy_unknown_outcome",
                    &unknown_err,
                )
                .await;
                Err(unknown_err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_dependent_cleanup(
        &self,
        principal: &AuthPrincipal,
        cloud_ctx: &CloudCallContext,
        precheck: &DestructionPrecheckRecord,
        cleanup_dns: bool,
        cleanup_static_ip: bool,
        release_static_ip: bool,
        cleanup_disk_ids: &[DiskId],
        delete_detached_disks: bool,
    ) -> DependentCleanupSummary {
        let mut summary = DependentCleanupSummary::default();
        let now = self.clock.now_utc();

        if cleanup_static_ip {
            for sip in &precheck.static_ips {
                let detach_ok = if sip.is_idle {
                    true
                } else {
                    match self
                        .lightsail
                        .detach_static_ip(cloud_ctx, &sip.cloud_name)
                        .await
                    {
                        Ok(_) => true,
                        Err(err) if err.code == ErrorCode::NotFound => true,
                        Err(err) => {
                            summary.failed_steps.push(CleanupStepFailure {
                                step: "static_ip".to_string(),
                                target_id: sip.id.0.to_string(),
                                error_code: err.code.as_str().to_string(),
                                message: err.message,
                            });
                            false
                        }
                    }
                };
                if !detach_ok {
                    continue;
                }
                if release_static_ip {
                    match self
                        .lightsail
                        .release_static_ip(cloud_ctx, &sip.cloud_name)
                        .await
                    {
                        Ok(_) => {
                            let _ = self
                                .repo
                                .mark_static_ip_detached_or_released(principal, sip.id, true, now)
                                .await;
                            summary.static_ips_released.push(sip.id);
                        }
                        Err(err) => {
                            let _ = self
                                .repo
                                .mark_static_ip_detached_or_released(principal, sip.id, false, now)
                                .await;
                            summary.static_ips_detached.push(sip.id);
                            summary.failed_steps.push(CleanupStepFailure {
                                step: "static_ip".to_string(),
                                target_id: sip.id.0.to_string(),
                                error_code: err.code.as_str().to_string(),
                                message: err.message,
                            });
                        }
                    }
                } else {
                    let _ = self
                        .repo
                        .mark_static_ip_detached_or_released(principal, sip.id, false, now)
                        .await;
                    summary.static_ips_detached.push(sip.id);
                }
            }
        }

        if !cleanup_disk_ids.is_empty() {
            let wanted: HashSet<DiskId> = cleanup_disk_ids.iter().copied().collect();
            for disk in &precheck.attached_disks {
                if !wanted.contains(&disk.id) {
                    continue;
                }
                if let Some(ref hook) = self.disk_hook {
                    if let Err(err) = hook
                        .cleanup_disk(
                            cloud_ctx,
                            &precheck.instance.cloud_name,
                            disk,
                            delete_detached_disks,
                        )
                        .await
                    {
                        summary.failed_steps.push(CleanupStepFailure {
                            step: "disk".to_string(),
                            target_id: disk.id.0.to_string(),
                            error_code: err.code.as_str().to_string(),
                            message: err.message,
                        });
                        continue;
                    }
                }
                if let Err(err) = self
                    .repo
                    .mark_disk_detached_or_deleted(principal, disk.id, delete_detached_disks, now)
                    .await
                {
                    summary.failed_steps.push(CleanupStepFailure {
                        step: "disk".to_string(),
                        target_id: disk.id.0.to_string(),
                        error_code: err.code.as_str().to_string(),
                        message: err.message,
                    });
                } else {
                    summary.disks_cleaned.push(disk.id);
                }
            }
        }

        if cleanup_dns && !precheck.dns_bindings.is_empty() {
            for binding in &precheck.dns_bindings {
                if !binding.withdraw_on_stop_or_delete {
                    continue;
                }
                if let Some(ref hook) = self.dns_hook {
                    if let Err(err) = hook.withdraw_binding(cloud_ctx, binding).await {
                        let _ = self
                            .repo
                            .mark_dns_binding_failed(principal, binding.id, &err.message, now)
                            .await;
                        summary.failed_steps.push(CleanupStepFailure {
                            step: "dns".to_string(),
                            target_id: binding.id.0.to_string(),
                            error_code: err.code.as_str().to_string(),
                            message: err.message,
                        });
                        continue;
                    }
                }
                match self
                    .repo
                    .mark_dns_bindings_withdrawn(
                        principal,
                        precheck.instance.id,
                        Some(&[binding.id]),
                        now,
                    )
                    .await
                {
                    Ok(cnt) => summary.dns_withdrawn_count += cnt,
                    Err(err) => summary.failed_steps.push(CleanupStepFailure {
                        step: "dns".to_string(),
                        target_id: binding.id.0.to_string(),
                        error_code: err.code.as_str().to_string(),
                        message: err.message,
                    }),
                }
            }
        }

        summary
    }

    async fn append_failure_audit(
        &self,
        principal: &AuthPrincipal,
        instance: &InstanceEntity,
        request_id: &RequestId,
        action: &str,
        err: &CoreError,
    ) {
        let outcome = if err.code == ErrorCode::UnknownOutcome {
            AuditOutcome::UnknownOutcome
        } else {
            AuditOutcome::Failed
        };
        let _ = self
            .repo
            .append_destruction_audit(
                principal,
                &AuditLogEntry {
                    occurred_at: self.clock.now_utc(),
                    actor_user_id: Some(principal.user_id),
                    beneficiary_user_id: instance.tenant_user_id.or(Some(principal.user_id)),
                    auth_identity_type: principal.identity_type,
                    source_ip: None,
                    entry_point: entry_point_for(principal.identity_type),
                    cloud_account_id: Some(instance.cloud_account_id),
                    region: Some(instance.region.clone()),
                    instance_id: Some(instance.id),
                    resource_generation: Some(instance.resource_generation),
                    action: action.to_string(),
                    policy_id: None,
                    threshold_evidence: None,
                    before_state: None,
                    after_state: Some(json!({ "error": err.message })),
                    request_id: Some(request_id.0.clone()),
                    aws_request_id: err.aws_request_id.clone(),
                    job_id: None,
                    attempt_count: 1,
                    duration_ms: None,
                    outcome,
                    error_code: Some(err.code.as_str().to_string()),
                },
            )
            .await;
    }
}

fn build_cloud_call_ctx(
    precheck: &DestructionPrecheckRecord,
    request_id: &RequestId,
) -> CoreResult<CloudCallContext> {
    let cred_id = precheck
        .cloud_credential_id
        .unwrap_or_else(|| CredentialId(Uuid::nil()));
    let cred_ver = precheck.cloud_credential_version.unwrap_or(1);
    Ok(CloudCallContext {
        account_id: precheck.instance.cloud_account_id,
        aws_account_id: precheck.instance.aws_account_id.clone(),
        region: precheck.instance.region.clone(),
        credential_id: cred_id,
        credential_version: cred_ver,
        request_id: request_id.clone(),
    })
}

fn is_automated_identity(principal: &AuthPrincipal) -> bool {
    matches!(
        principal.identity_type,
        AuthIdentityType::Scheduler | AuthIdentityType::System
    )
}

fn is_ambiguous_or_timeout_error(err: &CoreError) -> bool {
    matches!(
        err.code,
        ErrorCode::ProviderTimeout
            | ErrorCode::ProviderThrottled
            | ErrorCode::UnknownOutcome
            | ErrorCode::InternalError
    )
}

fn entry_point_for(id_type: AuthIdentityType) -> AuditEntryPoint {
    match id_type {
        AuthIdentityType::Session => AuditEntryPoint::Ui,
        AuthIdentityType::ApiToken => AuditEntryPoint::ApiToken,
        AuthIdentityType::Cli => AuditEntryPoint::Cli,
        AuthIdentityType::Scheduler => AuditEntryPoint::Scheduler,
        AuthIdentityType::System => AuditEntryPoint::Worker,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_destroy_params_are_order_independent_for_disk_ids() {
        let inst = InstanceId::new_v4();
        let d1 = DiskId(Uuid::from_u128(1));
        let d2 = DiskId(Uuid::from_u128(2));
        let p1 =
            canonical_destroy_confirmation_params(inst, true, true, false, false, &[d1, d2], false);
        let p2 =
            canonical_destroy_confirmation_params(inst, true, true, false, false, &[d2, d1], false);
        assert_eq!(p1, p2);
    }
}
