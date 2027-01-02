use crate::jobs::queue::PgJobQueue;
use crate::jobs::retry::{compute_backoff_with_jitter, RetryPolicy};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AwsAccountId, CloudCallContext, CoreError, CoreResult, CredentialId, ErrorCode, InstanceId,
    InstancePlatform, InstancePowerState, IpAddressType, JobEntity, JobQueue, JobState,
    LightsailClient, LightsailInstanceInfo, LightsailOperationInfo, ReconciliationState, RequestId,
    SnapshotId, UserId,
};
use cp_db::db::DbContext;
use cp_db::repos::c06::JobTargetContext;
use cp_db::repos::d01::{D01Repo, PersistProvisionedInstanceInput};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconcileOutcome {
    ConfirmedSucceeded {
        cloud_operation_id: Option<String>,
        cloud_result: Value,
    },
    ConfirmedNotApplied {
        reason: String,
    },
    Inconclusive {
        reason: String,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemReconcileReport {
    pub inspected: u64,
    pub resolved_succeeded: u64,
    pub resolved_failed: u64,
    pub escalated_unknown: u64,
}

fn build_cloud_call_ctx(job: &JobEntity, target: &JobTargetContext) -> CloudCallContext {
    let cred_id = job
        .input_ref
        .get("credential_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .map(CredentialId)
        .unwrap_or_else(|| CredentialId(Uuid::nil()));

    let cred_ver = job
        .input_ref
        .get("credential_version")
        .and_then(Value::as_i64)
        .unwrap_or(1);

    let aws_acc = AwsAccountId::parse(&target.aws_account_id)
        .unwrap_or_else(|_| AwsAccountId("000000000000".to_string()));

    let req_id = job.request_id.clone().map(RequestId).unwrap_or_default();

    CloudCallContext {
        account_id: target.cloud_account_id,
        aws_account_id: aws_acc,
        region: target.region.clone(),
        credential_id: cred_id,
        credential_version: cred_ver,
        request_id: req_id,
    }
}

fn operation_matches_action(op: &LightsailOperationInfo, action_type: &str) -> bool {
    let op_type = op.operation_type.to_ascii_lowercase();
    match action_type {
        "stop" | "stop_instance" => op_type.contains("stop"),
        "start" | "start_instance" => op_type.contains("start"),
        "reboot" | "reboot_instance" => op_type.contains("reboot"),
        "delete" | "destroy" | "delete_instance" => op_type.contains("delete"),
        "create" | "create_instance" | "clone_instance" | "restore_snapshot" => {
            op_type.contains("create")
        }
        "rotate_ip" => op_type.contains("start") || op_type.contains("stop"),
        _ => true,
    }
}

fn instance_matches_job(
    inst: &LightsailInstanceInfo,
    job: &JobEntity,
    target: &JobTargetContext,
) -> bool {
    if let Some(ref arn) = target.instance_arn {
        if &inst.arn == arn {
            return true;
        }
    }
    if let Some(ref cname) = target.cloud_name {
        if &inst.name == cname {
            return true;
        }
    }
    if let Some(inst_id) = job.instance_id {
        if inst
            .tags
            .get("ResourceID")
            .is_some_and(|v| v == &inst_id.0.to_string())
        {
            return true;
        }
    }
    inst.tags
        .get("JobID")
        .is_some_and(|v| v == &job.id.0.to_string())
}

fn is_op_succeeded(op: &LightsailOperationInfo) -> bool {
    op.status.eq_ignore_ascii_case("succeeded")
}

fn is_op_failed(op: &LightsailOperationInfo) -> bool {
    op.status.eq_ignore_ascii_case("failed")
}

async fn call_read_only<F, Fut, T>(policy: &RetryPolicy, seed: u64, mut op: F) -> CoreResult<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = CoreResult<T>>,
{
    let max_attempts = policy.read_only_max_attempts.max(1);
    let mut last_err = CoreError::new(
        ErrorCode::ProviderTimeout,
        "read-only reconciliation timed out",
    );

    for attempt in 1..=max_attempts {
        match tokio::time::timeout(policy.read_only_timeout, op()).await {
            Ok(Ok(val)) => return Ok(val),
            Ok(Err(err)) => {
                if matches!(
                    err.code,
                    ErrorCode::ProviderAccessDenied
                        | ErrorCode::Forbidden
                        | ErrorCode::Unauthorized
                        | ErrorCode::NotFound
                ) {
                    return Err(err);
                }
                last_err = err;
            }
            Err(_) => {
                last_err = CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "read-only AWS reconciliation call timed out",
                );
            }
        }

        if attempt < max_attempts {
            let backoff = compute_backoff_with_jitter(
                attempt,
                policy
                    .base_backoff
                    .min(std::time::Duration::from_millis(250)),
                policy.max_backoff.min(std::time::Duration::from_secs(2)),
                seed.wrapping_add(attempt as u64),
            );
            tokio::time::sleep(backoff).await;
        }
    }

    Err(last_err)
}

/// Reconcile a single job's uncertain outcome using strictly read-only AWS calls
/// (`get_operation`, `get_operations_for_resource`, `get_instance`, `get_instances`)
/// matching by operation ID, tags, ARN, and current cloud state (`JOB-01`).
pub async fn reconcile_job_read_only(
    job: &JobEntity,
    target: &JobTargetContext,
    lightsail: &dyn LightsailClient,
    policy: &RetryPolicy,
) -> ReconcileOutcome {
    reconcile_job_read_only_with_started(job, None, target, lightsail, policy).await
}

/// Reconcile a single job with an explicit `started_at` lower-bound for operation matching.
pub async fn reconcile_job_read_only_with_started(
    job: &JobEntity,
    started_at: Option<DateTime<Utc>>,
    target: &JobTargetContext,
    lightsail: &dyn LightsailClient,
    policy: &RetryPolicy,
) -> ReconcileOutcome {
    let ctx = build_cloud_call_ctx(job, target);
    let seed = job.id.0.as_u128() as u64;
    let op_lower_bound = started_at.unwrap_or(job.created_at) - ChronoDuration::seconds(5);

    // 1. Inspect current instance state first when cloud_name is available, or via get_operation.
    if let Some(ref op_id) = job.cloud_operation_id {
        match call_read_only(policy, seed, || lightsail.get_operation(&ctx, op_id)).await {
            Ok(op) => {
                if is_op_failed(&op) {
                    return ReconcileOutcome::ConfirmedNotApplied {
                        reason: format!(
                            "cloud operation {} failed: {}",
                            op.id,
                            op.error_details.as_deref().unwrap_or("unknown")
                        ),
                    };
                }
                if is_op_succeeded(&op) {
                    // Cross-check instance state when cloud_name is present so contradictory state is caught.
                    if let Some(ref cname) = target.cloud_name {
                        if let Ok(inst_opt) = call_read_only(policy, seed ^ 10, || {
                            lightsail.get_instance(&ctx, cname)
                        })
                        .await
                        {
                            let action = job.action_type.as_str();
                            let state_ok = match action {
                                "stop" | "stop_instance" => inst_opt.as_ref().is_some_and(|i| {
                                    matches!(
                                        i.state,
                                        InstancePowerState::Stopped | InstancePowerState::Stopping
                                    )
                                }),
                                "start" | "start_instance" => inst_opt.as_ref().is_some_and(|i| {
                                    matches!(
                                        i.state,
                                        InstancePowerState::Running | InstancePowerState::Pending
                                    )
                                }),
                                "delete" | "destroy" | "delete_instance" => inst_opt
                                    .as_ref()
                                    .is_none_or(|i| matches!(i.state, InstancePowerState::Deleted)),
                                _ => true,
                            };
                            if !state_ok {
                                return ReconcileOutcome::Inconclusive {
                                    reason: format!(
                                        "operation {} reported succeeded but current instance state contradicts action '{}'",
                                        op.id, action
                                    ),
                                };
                            }
                        }
                    }
                    return ReconcileOutcome::ConfirmedSucceeded {
                        cloud_operation_id: Some(op.id.clone()),
                        cloud_result: json!({
                            "reconciled_via": "get_operation",
                            "operation": op,
                        }),
                    };
                }
            }
            Err(err)
                if matches!(
                    err.code,
                    ErrorCode::ProviderAccessDenied | ErrorCode::Forbidden
                ) =>
            {
                return ReconcileOutcome::Inconclusive {
                    reason: format!(
                        "access denied during get_operation reconciliation: {}",
                        err.message
                    ),
                };
            }
            Err(_) => {
                // Fall through to resource-level inspection if op_id lookup failed/timed out.
            }
        }
    }

    // 2. Inspect resource operations & current instance state by cloud_name / ARN / tags.
    // Ignore stale historical operations created before this job started/was created.
    let cloud_name_opt = target.cloud_name.clone();
    let ops = if let Some(ref cname) = cloud_name_opt {
        match call_read_only(policy, seed ^ 1, || {
            lightsail.get_operations_for_resource(&ctx, cname)
        })
        .await
        {
            Ok(list) => list,
            Err(err) => {
                return ReconcileOutcome::Inconclusive {
                    reason: format!(
                        "read-only get_operations_for_resource failed: {}",
                        err.message
                    ),
                };
            }
        }
    } else {
        Vec::new()
    };

    let matched_op = ops
        .iter()
        .filter(|op| {
            operation_matches_action(op, &job.action_type) && op.created_at >= op_lower_bound
        })
        .max_by_key(|op| op.created_at)
        .cloned();

    let instance_info = if let Some(ref cname) = cloud_name_opt {
        match call_read_only(policy, seed ^ 2, || lightsail.get_instance(&ctx, cname)).await {
            Ok(Some(inst)) => Some(inst),
            Ok(None) => {
                // Also try listing all instances in region to match by ARN / tags if renamed/tag-matched.
                match call_read_only(policy, seed ^ 3, || lightsail.get_instances(&ctx)).await {
                    Ok(all) => all
                        .into_iter()
                        .find(|inst| instance_matches_job(inst, job, target)),
                    Err(_) => None,
                }
            }
            Err(err) => {
                return ReconcileOutcome::Inconclusive {
                    reason: format!("read-only get_instance failed: {}", err.message),
                };
            }
        }
    } else {
        match call_read_only(policy, seed ^ 4, || lightsail.get_instances(&ctx)).await {
            Ok(all) => all
                .into_iter()
                .find(|inst| instance_matches_job(inst, job, target)),
            Err(err) => {
                return ReconcileOutcome::Inconclusive {
                    reason: format!("read-only get_instances failed: {}", err.message),
                };
            }
        }
    };

    // 3. Evaluate action-specific convergence, strictly cross-checking current cloud instance state.
    let action = job.action_type.as_str();
    match action {
        "stop" | "stop_instance" => {
            if let Some(ref inst) = instance_info {
                if matches!(
                    inst.state,
                    InstancePowerState::Stopped | InstancePowerState::Stopping
                ) {
                    if let Some(ref op) = matched_op {
                        if is_op_failed(op) {
                            return ReconcileOutcome::Inconclusive {
                                reason: format!(
                                    "stop operation {} failed despite instance state {:?}",
                                    op.id, inst.state
                                ),
                            };
                        }
                    }
                    return ReconcileOutcome::ConfirmedSucceeded {
                        cloud_operation_id: matched_op.map(|o| o.id),
                        cloud_result: json!({
                            "reconciled_via": "instance_state_and_recent_ops",
                            "power_state": inst.state,
                            "arn": inst.arn,
                        }),
                    };
                }
                if matches!(
                    inst.state,
                    InstancePowerState::Running
                        | InstancePowerState::Pending
                        | InstancePowerState::Rebooting
                ) {
                    if let Some(ref op) = matched_op {
                        if is_op_failed(op) {
                            return ReconcileOutcome::ConfirmedNotApplied {
                                reason: format!(
                                    "stop operation {} failed and instance is {:?}",
                                    op.id, inst.state
                                ),
                            };
                        }
                        if is_op_succeeded(op) {
                            return ReconcileOutcome::Inconclusive {
                                reason: format!(
                                    "stop operation {} succeeded but instance is currently {:?}",
                                    op.id, inst.state
                                ),
                            };
                        }
                    }
                    return ReconcileOutcome::ConfirmedNotApplied {
                        reason: format!(
                            "instance is currently {:?} and no recent stop operation recorded",
                            inst.state
                        ),
                    };
                }
            }
        }
        "start" | "start_instance" => {
            if let Some(ref inst) = instance_info {
                if matches!(
                    inst.state,
                    InstancePowerState::Running | InstancePowerState::Pending
                ) {
                    if let Some(ref op) = matched_op {
                        if is_op_failed(op) {
                            return ReconcileOutcome::Inconclusive {
                                reason: format!(
                                    "start operation {} failed despite instance state {:?}",
                                    op.id, inst.state
                                ),
                            };
                        }
                    }
                    return ReconcileOutcome::ConfirmedSucceeded {
                        cloud_operation_id: matched_op.map(|o| o.id),
                        cloud_result: json!({
                            "reconciled_via": "instance_state_and_recent_ops",
                            "power_state": inst.state,
                            "arn": inst.arn,
                        }),
                    };
                }
                if matches!(
                    inst.state,
                    InstancePowerState::Stopped | InstancePowerState::Stopping
                ) {
                    if let Some(ref op) = matched_op {
                        if is_op_failed(op) {
                            return ReconcileOutcome::ConfirmedNotApplied {
                                reason: format!(
                                    "start operation {} failed and instance is {:?}",
                                    op.id, inst.state
                                ),
                            };
                        }
                        if is_op_succeeded(op) {
                            return ReconcileOutcome::Inconclusive {
                                reason: format!(
                                    "start operation {} succeeded but instance is currently {:?}",
                                    op.id, inst.state
                                ),
                            };
                        }
                    }
                    return ReconcileOutcome::ConfirmedNotApplied {
                        reason: format!(
                            "instance is currently {:?} and no recent start operation recorded",
                            inst.state
                        ),
                    };
                }
            }
        }
        "reboot" | "reboot_instance" => {
            if let Some(ref op) = matched_op {
                if is_op_succeeded(op)
                    && instance_info.as_ref().is_some_and(|i| {
                        matches!(
                            i.state,
                            InstancePowerState::Running
                                | InstancePowerState::Rebooting
                                | InstancePowerState::Pending
                        )
                    })
                {
                    return ReconcileOutcome::ConfirmedSucceeded {
                        cloud_operation_id: Some(op.id.clone()),
                        cloud_result: json!({
                            "reconciled_via": "get_operations_and_instance",
                            "operation_id": op.id,
                            "power_state": instance_info.as_ref().map(|i| i.state),
                        }),
                    };
                }
                if is_op_failed(op) {
                    return ReconcileOutcome::ConfirmedNotApplied {
                        reason: format!("reboot operation {} failed", op.id),
                    };
                }
            }
        }
        "delete" | "destroy" | "delete_instance" => {
            if instance_info
                .as_ref()
                .is_none_or(|i| matches!(i.state, InstancePowerState::Deleted))
            {
                return ReconcileOutcome::ConfirmedSucceeded {
                    cloud_operation_id: matched_op.map(|o| o.id),
                    cloud_result: json!({
                        "reconciled_via": "instance_absent_or_deleted",
                    }),
                };
            }
            if let Some(ref op) = matched_op {
                if is_op_failed(op) {
                    return ReconcileOutcome::ConfirmedNotApplied {
                        reason: format!("delete operation {} failed", op.id),
                    };
                }
            }
            if let Some(ref inst) = instance_info {
                return ReconcileOutcome::Inconclusive {
                    reason: format!(
                        "delete job target '{}' still present in cloud (state {:?})",
                        inst.name, inst.state
                    ),
                };
            }
        }
        "create" | "create_instance" | "clone_instance" | "restore_snapshot" => {
            if let Some(ref inst) = instance_info {
                if !matches!(inst.state, InstancePowerState::Deleted) {
                    return ReconcileOutcome::ConfirmedSucceeded {
                        cloud_operation_id: matched_op.map(|o| o.id),
                        cloud_result: json!({
                            "reconciled_via": "instance_found_by_identity",
                            "cloud_name": inst.name,
                            "arn": inst.arn,
                            "public_ipv4": inst.public_ipv4,
                        }),
                    };
                }
            }
            if let Some(ref op) = matched_op {
                if is_op_failed(op) {
                    return ReconcileOutcome::ConfirmedNotApplied {
                        reason: format!("create operation {} failed", op.id),
                    };
                }
            }
        }
        "rotate_ip" => {
            if let Some(ref op) = matched_op {
                if is_op_succeeded(op)
                    && instance_info
                        .as_ref()
                        .is_some_and(|i| matches!(i.state, InstancePowerState::Running))
                {
                    return ReconcileOutcome::ConfirmedSucceeded {
                        cloud_operation_id: Some(op.id.clone()),
                        cloud_result: json!({
                            "reconciled_via": "rotate_ip_verified",
                            "public_ipv4": instance_info.as_ref().and_then(|i| i.public_ipv4),
                        }),
                    };
                }
            }
        }
        _ => {
            if let Some(ref op) = matched_op {
                if is_op_succeeded(op) {
                    return ReconcileOutcome::ConfirmedSucceeded {
                        cloud_operation_id: Some(op.id.clone()),
                        cloud_result: json!({ "reconciled_via": "operation_succeeded", "operation_id": op.id }),
                    };
                }
            }
        }
    }

    ReconcileOutcome::Inconclusive {
        reason: "cloud state and operations inconclusive; manual admin resolution required"
            .to_string(),
    }
}

/// Execute read-only system reconciliation sweep (`reconcile_only` mode, `BR-02`).
/// Inspects `running`, `waiting_cloud`, and `waiting_verification` jobs without performing
/// any cloud mutations, resolving confirmed outcomes or escalating ambiguous ones to `unknown_outcome`.
pub async fn reconcile_system_read_only(
    queue: &PgJobQueue,
    lightsail: &dyn LightsailClient,
    policy: &RetryPolicy,
) -> CoreResult<SystemReconcileReport> {
    let candidates = queue.list_jobs_needing_reconciliation().await?;
    let mut report = SystemReconcileReport::default();

    for rec in candidates {
        let job = rec.entity;
        if job.status == JobState::UnknownOutcome {
            continue;
        }
        report.inspected += 1;

        let target = match queue.get_job_target_context(&job).await? {
            Some(ctx) => ctx,
            None => {
                queue
                    .mark_unknown_outcome(
                        job.id,
                        job.execution_version,
                        "missing cloud account or instance metadata during reconciliation",
                    )
                    .await?;
                report.escalated_unknown += 1;
                continue;
            }
        };

        if !job.action_intent_written && matches!(job.status, JobState::Running) {
            // No cloud mutation could have occurred before action_intent_written.
            queue
                .fail_or_retry(
                    job.id,
                    job.execution_version,
                    "RECONCILE_PRE_INTENT_ABORT",
                    "job interrupted before action intent during recovery reconciliation",
                    None,
                )
                .await?;
            report.resolved_failed += 1;
            continue;
        }

        match reconcile_job_read_only_with_started(&job, rec.started_at, &target, lightsail, policy)
            .await
        {
            ReconcileOutcome::ConfirmedSucceeded {
                mut cloud_result, ..
            } => {
                persist_reconciled_single_instance_if_applicable(
                    queue,
                    lightsail,
                    &job,
                    &target,
                    &mut cloud_result,
                )
                .await?;
                queue
                    .complete_succeeded(job.id, job.execution_version, Some(cloud_result))
                    .await?;
                report.resolved_succeeded += 1;
            }
            ReconcileOutcome::ConfirmedNotApplied { reason } => {
                queue
                    .fail_or_retry(
                        job.id,
                        job.execution_version,
                        "RECONCILE_NOT_APPLIED",
                        &reason,
                        None,
                    )
                    .await?;
                report.resolved_failed += 1;
            }
            ReconcileOutcome::Inconclusive { reason } => {
                queue
                    .mark_unknown_outcome(job.id, job.execution_version, &reason)
                    .await?;
                report.escalated_unknown += 1;
            }
        }
    }

    queue.mark_reconciled_timestamp().await?;
    Ok(report)
}

/// Complete `reconcile_only` mode (`BR-03`) once no uninspected `running`/`waiting_cloud`
/// jobs remain and reconciliation has run.
pub async fn clear_reconcile_only_mode(
    queue: &PgJobQueue,
    reason: Option<&str>,
) -> CoreResult<ReconciliationState> {
    let pending = queue.list_jobs_needing_reconciliation().await?;
    let active_unreconciled = pending
        .iter()
        .any(|j| matches!(j.entity.status, JobState::Running | JobState::WaitingCloud));

    if active_unreconciled {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "cannot resume mutations while running or waiting_cloud jobs remain unreconciled",
        ));
    }

    queue.set_mutations_paused(false, reason).await
}

#[must_use]
pub fn is_single_instance_provision_action(action_type: &str) -> bool {
    matches!(
        action_type,
        "create" | "create_instance" | "clone_instance" | "restore_snapshot"
    )
}

#[allow(clippy::too_many_arguments)]
pub async fn persist_provisioned_instance_for_job(
    app_pool: &sqlx::PgPool,
    system_pool: &sqlx::PgPool,
    lightsail: &dyn LightsailClient,
    job: &JobEntity,
    cloud_ctx: &CloudCallContext,
    cloud_name: &str,
    fallback_owner: Option<UserId>,
    enforce_dualstack_and_tag: bool,
    now: DateTime<Utc>,
) -> CoreResult<Option<InstanceId>> {
    if !is_single_instance_provision_action(&job.action_type)
        || job.batch_id.is_some()
        || cloud_name.trim().is_empty()
    {
        return Ok(None);
    }

    let mut info_opt = match lightsail.get_instance(cloud_ctx, cloud_name).await {
        Ok(Some(inst)) => Some(inst),
        Ok(None) => lightsail
            .get_instances(cloud_ctx)
            .await
            .ok()
            .and_then(|all| {
                let job_id_str = job.id.0.to_string();
                all.into_iter().find(|inst| {
                    inst.name == cloud_name
                        || inst.tags.get("JobID").is_some_and(|v| v == &job_id_str)
                })
            }),
        Err(_) => None,
    };

    let requested_ip_type = job
        .input_ref
        .get("ip_address_type")
        .and_then(|v| serde_json::from_value::<IpAddressType>(v.clone()).ok())
        .unwrap_or(IpAddressType::Dualstack);

    if enforce_dualstack_and_tag && requested_ip_type == IpAddressType::Dualstack {
        let needs_dualstack = info_opt.as_ref().is_some_and(|info| {
            info.ip_address_type != IpAddressType::Dualstack || info.ipv6_addresses.is_empty()
        });
        if needs_dualstack
            && lightsail
                .set_ip_address_type(cloud_ctx, cloud_name, IpAddressType::Dualstack)
                .await
                .is_ok()
        {
            if let Ok(Some(refreshed)) = lightsail.get_instance(cloud_ctx, cloud_name).await {
                info_opt = Some(refreshed);
            }
        }
    }

    let tenant_user_id = job
        .tenant_user_id
        .or_else(|| {
            job.input_ref
                .get("owner_user_id")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
                .map(UserId)
        })
        .or(fallback_owner)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::Unauthorized,
                "missing owner user_id for provisioned instance",
            )
        })?;
    let actor_user_id = job.actor_user_id.unwrap_or(tenant_user_id);

    let resolved_cloud_name = info_opt
        .as_ref()
        .map(|i| i.name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(cloud_name)
        .to_string();

    let blueprint_id = info_opt
        .as_ref()
        .map(|i| i.blueprint_id.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            job.input_ref
                .get("blueprint_id")
                .and_then(Value::as_str)
                .unwrap_or("ubuntu_24_04")
                .to_string()
        });

    let bundle_id = info_opt
        .as_ref()
        .map(|i| i.bundle_id.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            job.input_ref
                .get("bundle_id")
                .and_then(Value::as_str)
                .unwrap_or("nano_3_0")
                .to_string()
        });

    let platform = if blueprint_id.to_ascii_lowercase().contains("windows") {
        InstancePlatform::Windows
    } else {
        InstancePlatform::Linux
    };

    let availability_zone = info_opt
        .as_ref()
        .map(|i| i.availability_zone.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            job.input_ref
                .get("availability_zone")
                .and_then(Value::as_str)
                .unwrap_or("us-east-1a")
                .to_string()
        });

    let display_alias = job
        .input_ref
        .get("display_alias")
        .and_then(Value::as_str)
        .or_else(|| job.input_ref.get("name_prefix").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&resolved_cloud_name)
        .to_string();

    let equivalence_group_key = job
        .input_ref
        .get("equivalence_group_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let destroy_protected = job
        .input_ref
        .get("protection_locked")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let restored_from_snapshot_id = job
        .input_ref
        .get("snapshot_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .map(SnapshotId);

    let ownership_reason = if job.action_type == "restore_snapshot" {
        "restored from snapshot".to_string()
    } else {
        format!("created via {}", job.action_type)
    };

    let tags = info_opt
        .as_ref()
        .map(|i| i.tags.clone())
        .unwrap_or_default();

    let persist_input = PersistProvisionedInstanceInput {
        actor_user_id,
        tenant_user_id,
        cloud_account_id: cloud_ctx.account_id,
        aws_account_id: cloud_ctx.aws_account_id.clone(),
        region: cloud_ctx.region.clone(),
        availability_zone,
        cloud_name: resolved_cloud_name.clone(),
        display_alias,
        arn: info_opt
            .as_ref()
            .map(|i| i.arn.clone())
            .filter(|s| !s.is_empty()),
        cloud_created_at: info_opt.as_ref().map(|i| i.created_at),
        platform,
        blueprint_id,
        bundle_id,
        equivalence_group_key,
        power_state: info_opt
            .as_ref()
            .map_or(InstancePowerState::Pending, |i| i.state),
        ip_address_type: info_opt
            .as_ref()
            .map_or(requested_ip_type, |i| i.ip_address_type),
        public_ipv4: info_opt.as_ref().and_then(|i| i.public_ipv4),
        private_ipv4: info_opt.as_ref().and_then(|i| i.private_ipv4),
        ipv6_addresses: info_opt
            .as_ref()
            .map(|i| i.ipv6_addresses.clone())
            .unwrap_or_default(),
        is_static_ip: info_opt.as_ref().is_some_and(|i| i.is_static_ip),
        static_ip_name: None,
        destroy_protected,
        tags,
        job_id: Some(job.id),
        restored_from_snapshot_id,
        ownership_reason,
    };

    let repo = D01Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
    let inst_id = repo
        .persist_provisioned_instance(DbContext::worker_scope(), persist_input, now)
        .await?;

    if enforce_dualstack_and_tag {
        let mut res_tag = BTreeMap::new();
        res_tag.insert("ResourceID".to_string(), inst_id.0.to_string());
        let _ = lightsail
            .tag_resource(cloud_ctx, &resolved_cloud_name, &res_tag)
            .await;
    }

    Ok(Some(inst_id))
}

pub async fn persist_reconciled_single_instance_if_applicable(
    queue: &PgJobQueue,
    lightsail: &dyn LightsailClient,
    job: &JobEntity,
    target: &JobTargetContext,
    cloud_result: &mut Value,
) -> CoreResult<Option<InstanceId>> {
    if !is_single_instance_provision_action(&job.action_type) || job.batch_id.is_some() {
        return Ok(None);
    }

    let cloud_name = target
        .cloud_name
        .clone()
        .or_else(|| {
            cloud_result
                .get("cloud_name")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .or_else(|| {
            job.input_ref
                .get("cloud_name")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .unwrap_or_default();
    if cloud_name.trim().is_empty() {
        return Ok(None);
    }

    let cloud_ctx = build_cloud_call_ctx(job, target);
    let inst_id_opt = persist_provisioned_instance_for_job(
        queue.repo().app_pool(),
        queue.repo().pool(),
        lightsail,
        job,
        &cloud_ctx,
        &cloud_name,
        job.tenant_user_id,
        false,
        Utc::now(),
    )
    .await?;

    if let Some(inst_id) = inst_id_opt {
        if let Some(obj) = cloud_result.as_object_mut() {
            obj.insert("instance_id".to_string(), json!(inst_id.0));
            obj.entry("cloud_name".to_string())
                .or_insert_with(|| json!(cloud_name));
        }
    }

    Ok(inst_id_opt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use cp_core::{
        AccountId, CreateLightsailInstanceSpec, JobId, JobPriorityLane, LightsailAccessDetails,
        LightsailBlueprintInfo, LightsailBundleInfo, LightsailMetricDatapoint, LightsailPortInfo,
        LightsailRegionInfo, TriggerSource,
    };
    use cp_domain::identity::Zeroizing;

    struct MockReconcileLightsail {
        instance: Option<LightsailInstanceInfo>,
        ops: Vec<LightsailOperationInfo>,
    }

    #[async_trait]
    impl LightsailClient for MockReconcileLightsail {
        async fn get_regions(
            &self,
            _ctx: &CloudCallContext,
        ) -> CoreResult<Vec<LightsailRegionInfo>> {
            Ok(Vec::new())
        }
        async fn get_bundles(
            &self,
            _ctx: &CloudCallContext,
        ) -> CoreResult<Vec<LightsailBundleInfo>> {
            Ok(Vec::new())
        }
        async fn get_blueprints(
            &self,
            _ctx: &CloudCallContext,
        ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
            Ok(Vec::new())
        }
        async fn get_instances(
            &self,
            _ctx: &CloudCallContext,
        ) -> CoreResult<Vec<LightsailInstanceInfo>> {
            Ok(self.instance.clone().into_iter().collect())
        }
        async fn get_instance(
            &self,
            _ctx: &CloudCallContext,
            _name: &str,
        ) -> CoreResult<Option<LightsailInstanceInfo>> {
            Ok(self.instance.clone())
        }
        async fn get_instance_state(
            &self,
            _ctx: &CloudCallContext,
            _name: &str,
        ) -> CoreResult<InstancePowerState> {
            Ok(self
                .instance
                .as_ref()
                .map_or(InstancePowerState::Unknown, |i| i.state))
        }
        async fn get_instance_port_states(
            &self,
            _ctx: &CloudCallContext,
            _name: &str,
        ) -> CoreResult<Vec<LightsailPortInfo>> {
            Ok(Vec::new())
        }
        async fn get_instance_metric_data(
            &self,
            _ctx: &CloudCallContext,
            _instance_name: &str,
            _metric_name: &str,
            _start_time: DateTime<Utc>,
            _end_time: DateTime<Utc>,
            _period_seconds: i32,
        ) -> CoreResult<Vec<LightsailMetricDatapoint>> {
            Ok(Vec::new())
        }
        async fn get_operations_for_resource(
            &self,
            _ctx: &CloudCallContext,
            _resource_name: &str,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(self.ops.clone())
        }
        async fn get_operation(
            &self,
            _ctx: &CloudCallContext,
            _operation_id: &str,
        ) -> CoreResult<LightsailOperationInfo> {
            Err(CoreError::new(ErrorCode::NotFound, "no op"))
        }
        async fn get_instance_access_details(
            &self,
            _ctx: &CloudCallContext,
            _instance_name: &str,
            _protocol: &str,
        ) -> CoreResult<LightsailAccessDetails> {
            Err(CoreError::new(ErrorCode::NotFound, "unused"))
        }
        async fn create_instances(
            &self,
            _ctx: &CloudCallContext,
            _spec: &CreateLightsailInstanceSpec,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn delete_instance(
            &self,
            _ctx: &CloudCallContext,
            _instance_name: &str,
            _force_delete_add_ons: bool,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn start_instance(
            &self,
            _ctx: &CloudCallContext,
            _instance_name: &str,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn stop_instance(
            &self,
            _ctx: &CloudCallContext,
            _instance_name: &str,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn reboot_instance(
            &self,
            _ctx: &CloudCallContext,
            _instance_name: &str,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn set_ip_address_type(
            &self,
            _ctx: &CloudCallContext,
            _resource_name: &str,
            _ip_address_type: IpAddressType,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn put_instance_public_ports(
            &self,
            _ctx: &CloudCallContext,
            _instance_name: &str,
            _ports: &[LightsailPortInfo],
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn allocate_static_ip(
            &self,
            _ctx: &CloudCallContext,
            _static_ip_name: &str,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn attach_static_ip(
            &self,
            _ctx: &CloudCallContext,
            _static_ip_name: &str,
            _instance_name: &str,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn detach_static_ip(
            &self,
            _ctx: &CloudCallContext,
            _static_ip_name: &str,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn release_static_ip(
            &self,
            _ctx: &CloudCallContext,
            _static_ip_name: &str,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn create_key_pair(
            &self,
            _ctx: &CloudCallContext,
            _key_pair_name: &str,
            _tags: &BTreeMap<String, String>,
        ) -> CoreResult<(String, Option<Zeroizing<String>>)> {
            Ok((String::new(), None))
        }
        async fn delete_key_pair(
            &self,
            _ctx: &CloudCallContext,
            _key_pair_name: &str,
        ) -> CoreResult<()> {
            Ok(())
        }
        async fn create_instance_snapshot(
            &self,
            _ctx: &CloudCallContext,
            _instance_name: &str,
            _snapshot_name: &str,
            _tags: &BTreeMap<String, String>,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn delete_instance_snapshot(
            &self,
            _ctx: &CloudCallContext,
            _snapshot_name: &str,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
        async fn tag_resource(
            &self,
            _ctx: &CloudCallContext,
            _resource_name: &str,
            _tags: &BTreeMap<String, String>,
        ) -> CoreResult<Vec<LightsailOperationInfo>> {
            Ok(Vec::new())
        }
    }

    fn make_reconcile_job(action_type: &str, now: DateTime<Utc>) -> (JobEntity, JobTargetContext) {
        let account_id = AccountId(Uuid::new_v4());
        let inst_id = InstanceId(Uuid::new_v4());
        let job = JobEntity {
            id: JobId(Uuid::new_v4()),
            external_id: Uuid::new_v4(),
            batch_id: None,
            tenant_user_id: Some(UserId(Uuid::new_v4())),
            actor_user_id: Some(UserId(Uuid::new_v4())),
            cloud_account_id: Some(account_id),
            instance_id: Some(inst_id),
            target_resource_generation: Some(1),
            policy_version: None,
            action_type: action_type.to_string(),
            trigger_source: TriggerSource::Ui,
            dedupe_key: None,
            status: JobState::WaitingVerification,
            priority_lane: JobPriorityLane::Interactive,
            priority: 100,
            execution_version: 1,
            lease_owner: None,
            lease_expires_at: None,
            step_name: None,
            action_intent_written: true,
            action_intent_id: None,
            attempt_count: 1,
            max_attempts: 4,
            next_run_at: now,
            deadline_at: None,
            input_ref: json!({}),
            checkpoint: json!({}),
            cloud_operation_id: None,
            aws_request_id: None,
            last_error_code: None,
            last_error_message: None,
            request_id: None,
            created_at: now,
            updated_at: now,
        };
        let target = JobTargetContext {
            cloud_account_id: account_id,
            aws_account_id: "123456789012".to_string(),
            region: "us-east-1".to_string(),
            cloud_name: Some("cp-test-inst".to_string()),
            instance_arn: Some(
                "arn:aws:lightsail:us-east-1:123456789012:Instance/11111111-2222-3333-4444-555555555555"
                    .to_string(),
            ),
            resource_generation: Some(1),
        };
        (job, target)
    }

    fn make_instance_info(state: InstancePowerState, now: DateTime<Utc>) -> LightsailInstanceInfo {
        LightsailInstanceInfo {
            name: "cp-test-inst".to_string(),
            arn: "arn:aws:lightsail:us-east-1:123456789012:Instance/11111111-2222-3333-4444-555555555555"
                .to_string(),
            created_at: now,
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            blueprint_id: "amazon_linux_2023".to_string(),
            bundle_id: "nano_3_0".to_string(),
            state,
            ip_address_type: IpAddressType::Dualstack,
            public_ipv4: None,
            private_ipv4: None,
            ipv6_addresses: Vec::new(),
            is_static_ip: false,
            monthly_transfer_gb: Some(1024),
            tags: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn start_reconcile_returns_confirmed_not_applied_when_stopping_without_start_op() {
        let now = Utc::now();
        let (job, target) = make_reconcile_job("start_instance", now);
        let client = MockReconcileLightsail {
            instance: Some(make_instance_info(InstancePowerState::Stopping, now)),
            ops: Vec::new(),
        };
        let outcome = reconcile_job_read_only_with_started(
            &job,
            Some(now),
            &target,
            &client,
            &RetryPolicy::default(),
        )
        .await;
        assert!(
            matches!(outcome, ReconcileOutcome::ConfirmedNotApplied { .. }),
            "expected ConfirmedNotApplied when instance is Stopping with no start op, got {outcome:?}"
        );
    }

    #[tokio::test]
    async fn stop_reconcile_returns_confirmed_not_applied_when_pending_or_rebooting_without_stop_op(
    ) {
        let now = Utc::now();
        let (job, target) = make_reconcile_job("stop_instance", now);
        for state in [InstancePowerState::Pending, InstancePowerState::Rebooting] {
            let client = MockReconcileLightsail {
                instance: Some(make_instance_info(state, now)),
                ops: Vec::new(),
            };
            let outcome = reconcile_job_read_only_with_started(
                &job,
                Some(now),
                &target,
                &client,
                &RetryPolicy::default(),
            )
            .await;
            assert!(
                matches!(outcome, ReconcileOutcome::ConfirmedNotApplied { .. }),
                "expected ConfirmedNotApplied for {state:?} with no stop op, got {outcome:?}"
            );
        }
    }
}
