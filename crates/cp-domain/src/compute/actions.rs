//! Task D02: Compute power & operational domain service (`VM-02`, `VM-03`).
//!
//! Enforces `C02` Mode B tenant/grant authorization, `MaintenanceLock` & `TrafficBreakerLock`
//! precedence (allowing emergency breaker force-stop ONLY via safety policy), DB-authoritative
//! tags/notes, unmonitor without AWS deletion, and timeout-after-cloud-commit single-attempt
//! read-only reconciliation semantics.

use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{
    AuthIdentityType, AuthPrincipal, Clock, CoreError, CoreResult, ErrorCode, GrantRepo,
    InstanceId, InstanceLifecycleState, InstancePowerState, LightsailClient, LightsailInstanceInfo,
    LightsailOperationInfo, RequestId, ResourceKind,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::d02::{
    D02Repo, InstanceAuthzSnapshot, InstanceCloudReconcilePatch, InstanceDetailRecord,
    UnmonitorResult, UpdateInstanceMetadataInput,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

use crate::authz::{
    authorize_principal_active, authorize_resource_action, not_found_no_oracle, AuthzAction,
    PrincipalAuthzState, ResourceAuthzContext,
};

pub fn _check_compute_contract(_state: InstanceLifecycleState) {}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerActionKind {
    Start,
    Stop,
    Reboot,
}

impl PowerActionKind {
    #[must_use]
    pub const fn authz_action(self) -> AuthzAction {
        match self {
            Self::Start => AuthzAction::StartInstance,
            Self::Stop => AuthzAction::StopInstance,
            Self::Reboot => AuthzAction::RebootInstance,
        }
    }

    #[must_use]
    pub const fn resulting_power_state(self) -> InstancePowerState {
        match self {
            Self::Start | Self::Reboot => InstancePowerState::Running,
            Self::Stop => InstancePowerState::Stopped,
        }
    }
}

/// Safety policy governing whether a power stop is a normal user/scheduled stop or a Tier-2
/// traffic-breaker emergency force-stop (which outranks Tier-3 `MaintenanceLock` / `manual_lock`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionSafetyPolicy {
    Standard,
    BreakerEmergencyForceStop,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerActionResolution {
    Executed,
    ReconciledSucceeded,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PowerActionOutcome {
    pub instance_id: InstanceId,
    pub action: PowerActionKind,
    pub resolution: PowerActionResolution,
    pub reconciled_after_timeout: bool,
    pub power_state: InstancePowerState,
    pub circuit_breaker_locked: bool,
    pub operation_id: Option<String>,
}

#[derive(Clone)]
pub struct ComputeActionsService {
    repo: D02Repo,
    c02_repo: C02Repo,
    lightsail: Arc<dyn LightsailClient>,
    clock: Arc<dyn Clock>,
    mutation_timeout: Duration,
}

impl std::fmt::Debug for ComputeActionsService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComputeActionsService")
            .field("mutation_timeout", &self.mutation_timeout)
            .finish()
    }
}

impl ComputeActionsService {
    #[must_use]
    pub fn new(
        repo: D02Repo,
        c02_repo: C02Repo,
        lightsail: Arc<dyn LightsailClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            repo,
            c02_repo,
            lightsail,
            clock,
            mutation_timeout: cp_providers::aws::credentials::MUTATION_TIMEOUT,
        }
    }

    #[must_use]
    pub const fn with_mutation_timeout(mut self, timeout: Duration) -> Self {
        self.mutation_timeout = timeout;
        self
    }

    pub async fn start_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        expected_generation: Option<i64>,
        request_id: RequestId,
    ) -> CoreResult<PowerActionOutcome> {
        self.execute_power_action(
            principal,
            instance_id,
            PowerActionKind::Start,
            ActionSafetyPolicy::Standard,
            expected_generation,
            request_id,
        )
        .await
    }

    pub async fn stop_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        expected_generation: Option<i64>,
        safety_policy: ActionSafetyPolicy,
        request_id: RequestId,
    ) -> CoreResult<PowerActionOutcome> {
        self.execute_power_action(
            principal,
            instance_id,
            PowerActionKind::Stop,
            safety_policy,
            expected_generation,
            request_id,
        )
        .await
    }

    pub async fn reboot_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        expected_generation: Option<i64>,
        request_id: RequestId,
    ) -> CoreResult<PowerActionOutcome> {
        self.execute_power_action(
            principal,
            instance_id,
            PowerActionKind::Reboot,
            ActionSafetyPolicy::Standard,
            expected_generation,
            request_id,
        )
        .await
    }

    async fn execute_power_action(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        action: PowerActionKind,
        safety_policy: ActionSafetyPolicy,
        expected_generation: Option<i64>,
        request_id: RequestId,
    ) -> CoreResult<PowerActionOutcome> {
        let now = self.clock.now_utc();
        if safety_policy == ActionSafetyPolicy::BreakerEmergencyForceStop {
            if action != PowerActionKind::Stop {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "BreakerEmergencyForceStop safety policy is valid only for stop actions",
                ));
            }
            if !matches!(
                principal.identity_type,
                AuthIdentityType::System | AuthIdentityType::Scheduler
            ) && !principal.role.is_super_admin()
            {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "BreakerEmergencyForceStop requires system, scheduler, or super_admin safety policy",
                ));
            }
        } else if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot execute instance power actions",
            ));
        }

        let snap = self
            .repo
            .load_instance_authz_snapshot(principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;

        self.authorize_power_action(
            principal,
            &snap,
            action,
            safety_policy,
            expected_generation,
            now,
        )
        .await?;

        let (cloud_ctx, cloud_name) = self
            .repo
            .get_cloud_call_context_for_instance(instance_id, request_id)
            .await?;

        let started_at = Utc::now();
        let call_res = tokio::time::timeout(self.mutation_timeout, async {
            match action {
                PowerActionKind::Start => {
                    self.lightsail.start_instance(&cloud_ctx, &cloud_name).await
                }
                PowerActionKind::Stop => {
                    self.lightsail.stop_instance(&cloud_ctx, &cloud_name).await
                }
                PowerActionKind::Reboot => {
                    self.lightsail
                        .reboot_instance(&cloud_ctx, &cloud_name)
                        .await
                }
            }
        })
        .await;

        let mark_breaker = safety_policy == ActionSafetyPolicy::BreakerEmergencyForceStop;

        match call_res {
            Ok(Ok(ops)) => {
                let target_state = action.resulting_power_state();
                let updated = self
                    .repo
                    .update_instance_power_and_lock_state(
                        instance_id,
                        target_state,
                        if mark_breaker { Some(true) } else { None },
                        None,
                        self.clock.now_utc(),
                    )
                    .await?;
                Ok(PowerActionOutcome {
                    instance_id,
                    action,
                    resolution: PowerActionResolution::Executed,
                    reconciled_after_timeout: false,
                    power_state: updated.power_state,
                    circuit_breaker_locked: updated.circuit_breaker_locked,
                    operation_id: ops.first().map(|o| o.id.clone()),
                })
            }
            Ok(Err(err)) if err.code != ErrorCode::ProviderTimeout => Err(err),
            Ok(Err(_)) | Err(_) => {
                // Timeout after potential cloud commit: NEVER blindly retry the mutating call!
                // Perform single-attempt read-only reconciliation against Lightsail state & ops.
                self.reconcile_power_timeout_read_only(
                    &cloud_ctx,
                    &cloud_name,
                    &snap,
                    action,
                    mark_breaker,
                    started_at,
                )
                .await
            }
        }
    }

    async fn authorize_power_action(
        &self,
        principal: &AuthPrincipal,
        snap: &InstanceAuthzSnapshot,
        action: PowerActionKind,
        safety_policy: ActionSafetyPolicy,
        expected_generation: Option<i64>,
        now: chrono::DateTime<Utc>,
    ) -> CoreResult<()> {
        let ent = &snap.entity;
        if ent.lifecycle_state == InstanceLifecycleState::Deleted {
            return Err(not_found_no_oracle());
        }
        if matches!(
            ent.lifecycle_state,
            InstanceLifecycleState::Deleting
                | InstanceLifecycleState::Unmonitored
                | InstanceLifecycleState::Transferring
        ) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "Instance cannot execute power action in lifecycle state {:?}",
                    ent.lifecycle_state
                ),
            ));
        }
        if snap.has_unknown_job {
            return Err(CoreError::new(
                ErrorCode::UnknownOutcome,
                "Instance has a pending unknown_outcome or waiting_verification job",
            ));
        }
        if let Some(exp_gen) = expected_generation {
            if ent.resource_generation != exp_gen {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "resource_generation mismatch: expected {exp_gen}, found {}",
                        ent.resource_generation
                    ),
                ));
            }
        }

        authorize_principal_active(principal, None, now)?;

        if safety_policy == ActionSafetyPolicy::BreakerEmergencyForceStop {
            return Ok(());
        }

        let res_ctx = snapshot_to_resource_authz_ctx(snap);
        let grant = if principal.role.is_super_admin() {
            None
        } else {
            self.c02_repo
                .find_active_grant(principal, principal.user_id, ent.cloud_account_id)
                .await?
        };
        let principal_state = PrincipalAuthzState {
            principal: principal.clone(),
            expires_at: None,
        };
        authorize_resource_action(
            &principal_state,
            grant.as_ref(),
            Some(&res_ctx),
            action.authz_action(),
            now,
        )?;

        if snap.has_active_maintenance_lock || ent.manual_lock {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Instance action is blocked by active maintenance lock",
            ));
        }

        Ok(())
    }

    async fn reconcile_power_timeout_read_only(
        &self,
        cloud_ctx: &cp_core::CloudCallContext,
        cloud_name: &str,
        snap: &InstanceAuthzSnapshot,
        action: PowerActionKind,
        mark_breaker: bool,
        started_at: chrono::DateTime<Utc>,
    ) -> CoreResult<PowerActionOutcome> {
        let op_lower_bound = started_at - ChronoDuration::seconds(5);
        let ops = self
            .lightsail
            .get_operations_for_resource(cloud_ctx, cloud_name)
            .await
            .unwrap_or_default();
        let matched_op = ops
            .iter()
            .filter(|op| op_matches_power_action(op, action) && op.created_at >= op_lower_bound)
            .max_by_key(|op| op.created_at)
            .cloned();

        let inst_opt = self
            .lightsail
            .get_instance(cloud_ctx, cloud_name)
            .await
            .map_err(|_| {
                CoreError::new(
                    ErrorCode::UnknownOutcome,
                    "Cloud mutation timed out and read-only get_instance verification failed",
                )
            })?;

        let Some(cloud_inst) = inst_opt else {
            return Err(CoreError::new(
                ErrorCode::UnknownOutcome,
                "Cloud mutation timed out and instance was not found during verification",
            ));
        };

        let committed = match action {
            PowerActionKind::Stop => {
                let op_failed = matched_op
                    .as_ref()
                    .is_some_and(|op| op.status.eq_ignore_ascii_case("failed"));
                if op_failed {
                    false
                } else {
                    matches!(
                        cloud_inst.state,
                        InstancePowerState::Stopped | InstancePowerState::Stopping
                    ) || matched_op
                        .as_ref()
                        .is_some_and(|op| op.status.eq_ignore_ascii_case("succeeded"))
                }
            }
            PowerActionKind::Start => {
                let op_failed = matched_op
                    .as_ref()
                    .is_some_and(|op| op.status.eq_ignore_ascii_case("failed"));
                if op_failed {
                    false
                } else {
                    matches!(
                        cloud_inst.state,
                        InstancePowerState::Running | InstancePowerState::Pending
                    ) || matched_op
                        .as_ref()
                        .is_some_and(|op| op.status.eq_ignore_ascii_case("succeeded"))
                }
            }
            PowerActionKind::Reboot => {
                matched_op
                    .as_ref()
                    .is_some_and(|op| op.status.eq_ignore_ascii_case("succeeded"))
                    && matches!(
                        cloud_inst.state,
                        InstancePowerState::Running
                            | InstancePowerState::Rebooting
                            | InstancePowerState::Pending
                    )
            }
        };

        if committed {
            let patch = build_reconcile_patch(&cloud_inst, mark_breaker, self.clock.now_utc());
            let updated = self
                .repo
                .reconcile_instance_from_cloud(
                    snap.entity.id,
                    Some(snap.entity.resource_generation),
                    &patch,
                )
                .await?;
            return Ok(PowerActionOutcome {
                instance_id: snap.entity.id,
                action,
                resolution: PowerActionResolution::ReconciledSucceeded,
                reconciled_after_timeout: true,
                power_state: updated.power_state,
                circuit_breaker_locked: updated.circuit_breaker_locked,
                operation_id: matched_op.map(|o| o.id),
            });
        }

        // Not applied or ambiguous: reconcile current observed state without retrying mutation!
        let patch = build_reconcile_patch(&cloud_inst, false, self.clock.now_utc());
        let _ = self
            .repo
            .reconcile_instance_from_cloud(
                snap.entity.id,
                Some(snap.entity.resource_generation),
                &patch,
            )
            .await;

        Err(CoreError::new(
            ErrorCode::UnknownOutcome,
            "Cloud mutation timed out and read-only verification could not confirm execution",
        ))
    }

    /// Refresh runtime instance state from `LightsailClient::get_instance` while preserving
    /// DB-authoritative `display_alias`, `tags`, `notes`, and protection locks.
    pub async fn sync_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        expected_generation: Option<i64>,
        request_id: RequestId,
    ) -> CoreResult<InstanceDetailRecord> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot trigger instance sync",
            ));
        }

        let snap = self
            .repo
            .load_instance_authz_snapshot(principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        if let Some(exp_gen) = expected_generation {
            if snap.entity.resource_generation != exp_gen {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "resource_generation mismatch: expected {exp_gen}, found {}",
                        snap.entity.resource_generation
                    ),
                ));
            }
        }
        if !principal.role.is_super_admin() {
            let res_ctx = snapshot_to_resource_authz_ctx(&snap);
            let grant = self
                .c02_repo
                .find_active_grant(principal, principal.user_id, snap.entity.cloud_account_id)
                .await?;
            let principal_state = PrincipalAuthzState {
                principal: principal.clone(),
                expires_at: None,
            };
            authorize_resource_action(
                &principal_state,
                grant.as_ref(),
                Some(&res_ctx),
                AuthzAction::ReadResource,
                self.clock.now_utc(),
            )?;
            if grant.is_none() {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Active account grant is required to sync instance",
                ));
            }
        }

        let (cloud_ctx, cloud_name) = self
            .repo
            .get_cloud_call_context_for_instance(instance_id, request_id)
            .await?;

        let cloud_inst = self
            .lightsail
            .get_instance(&cloud_ctx, &cloud_name)
            .await?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::NotFound,
                    "Instance was not found in AWS Lightsail during sync",
                )
            })?;

        let patch = build_reconcile_patch(&cloud_inst, false, self.clock.now_utc());
        self.repo
            .reconcile_instance_from_cloud(
                instance_id,
                Some(snap.entity.resource_generation),
                &patch,
            )
            .await?;

        self.repo
            .get_instance_detail(principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)
    }

    /// Update DB-authoritative tags, notes, alias, and protection metadata.
    pub async fn update_instance_metadata(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        input: &UpdateInstanceMetadataInput,
    ) -> CoreResult<InstanceDetailRecord> {
        let snap = self
            .repo
            .load_instance_authz_snapshot(principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;

        let res_ctx = snapshot_to_resource_authz_ctx(&snap);
        let grant = if principal.role.is_super_admin() {
            None
        } else {
            self.c02_repo
                .find_active_grant(principal, principal.user_id, snap.entity.cloud_account_id)
                .await?
        };
        let principal_state = PrincipalAuthzState {
            principal: principal.clone(),
            expires_at: None,
        };
        let action = if input.protection_locked.is_some() || input.auto_destroy_authorized.is_some()
        {
            AuthzAction::ManageProtectionLock
        } else {
            AuthzAction::StopInstance
        };
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot update instance metadata",
            ));
        }
        if action == AuthzAction::ManageProtectionLock {
            authorize_resource_action(
                &principal_state,
                grant.as_ref(),
                Some(&res_ctx),
                AuthzAction::ManageProtectionLock,
                self.clock.now_utc(),
            )?;
        } else if !principal.role.is_super_admin() {
            if snap.entity.tenant_user_id != Some(principal.user_id) {
                return Err(not_found_no_oracle());
            }
            if grant.is_none() {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "No active account grant authorizes this operation",
                ));
            }
        }

        self.repo
            .update_instance_metadata(principal, instance_id, input)
            .await
    }

    /// Remove instance from CloudPilot monitoring WITHOUT calling AWS `DeleteInstance`.
    pub async fn unmonitor_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        expected_generation: Option<i64>,
        reason: Option<&str>,
        request_id: RequestId,
    ) -> CoreResult<UnmonitorResult> {
        let snap = self
            .repo
            .load_instance_authz_snapshot(principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        let res_ctx = snapshot_to_resource_authz_ctx(&snap);
        let principal_state = PrincipalAuthzState {
            principal: principal.clone(),
            expires_at: None,
        };
        authorize_resource_action(
            &principal_state,
            None,
            Some(&res_ctx),
            AuthzAction::RemoveMonitoring,
            self.clock.now_utc(),
        )?;

        self.repo
            .unmonitor_instance(
                principal,
                instance_id,
                expected_generation,
                reason,
                Some(&request_id.0),
            )
            .await
    }

    pub async fn re_monitor_instance(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        expected_generation: Option<i64>,
        request_id: RequestId,
    ) -> CoreResult<InstanceDetailRecord> {
        let snap = self
            .repo
            .load_instance_authz_snapshot(principal, instance_id)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        let res_ctx = snapshot_to_resource_authz_ctx(&snap);
        let principal_state = PrincipalAuthzState {
            principal: principal.clone(),
            expires_at: None,
        };
        authorize_resource_action(
            &principal_state,
            None,
            Some(&res_ctx),
            AuthzAction::ReMonitor,
            self.clock.now_utc(),
        )?;

        self.repo
            .re_monitor_instance(
                principal,
                instance_id,
                expected_generation,
                Some(&request_id.0),
            )
            .await
    }
}

fn snapshot_to_resource_authz_ctx(snap: &InstanceAuthzSnapshot) -> ResourceAuthzContext {
    let e = &snap.entity;
    ResourceAuthzContext {
        resource_id: e.id.0,
        resource_kind: ResourceKind::Instance,
        cloud_account_id: e.cloud_account_id,
        tenant_user_id: e.tenant_user_id,
        region: e.region.clone(),
        bundle_id: Some(e.bundle_id.clone()),
        blueprint_id: Some(e.blueprint_id.clone()),
        resource_generation: e.resource_generation,
        lifecycle_state: e.lifecycle_state,
        ownership_status: e.ownership_status,
        destroy_protected: e.destroy_protected,
        manual_lock: e.manual_lock,
        circuit_breaker_locked: e.circuit_breaker_locked,
        monitoring_excluded: e.monitoring_excluded,
    }
}

fn op_matches_power_action(op: &LightsailOperationInfo, action: PowerActionKind) -> bool {
    let op_type = op.operation_type.to_ascii_lowercase();
    match action {
        PowerActionKind::Start => op_type.contains("start"),
        PowerActionKind::Stop => op_type.contains("stop"),
        PowerActionKind::Reboot => op_type.contains("reboot"),
    }
}

fn build_reconcile_patch(
    cloud_inst: &LightsailInstanceInfo,
    mark_breaker: bool,
    synced_at: chrono::DateTime<Utc>,
) -> InstanceCloudReconcilePatch {
    InstanceCloudReconcilePatch {
        power_state: cloud_inst.state,
        public_ipv4: cloud_inst.public_ipv4,
        private_ipv4: cloud_inst.private_ipv4,
        ipv6_addresses: cloud_inst.ipv6_addresses.clone(),
        is_static_ip: Some(cloud_inst.is_static_ip),
        availability_zone: Some(cloud_inst.availability_zone.clone()),
        arn: if cloud_inst.arn.is_empty() {
            None
        } else {
            Some(cloud_inst.arn.clone())
        },
        circuit_breaker_locked: if mark_breaker { Some(true) } else { None },
        manual_lock: None,
        synced_at,
    }
}
