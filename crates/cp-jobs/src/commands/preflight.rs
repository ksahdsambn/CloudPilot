use crate::commands::bus::PgCommandBus;
use crate::commands::types::{
    CommandKind, PreflightExecutionOutcome, ReconcileWithQuotaOutcome, SdkMutationPolicy,
};
use crate::jobs::{
    classify_error, persist_provisioned_instance_for_job,
    persist_reconciled_single_instance_if_applicable, reconcile_job_read_only_with_started,
    ErrorDisposition, ExecutorOutcome, JobExecutionContext, JobExecutor, PgJobQueue,
    ReconcileOutcome, RetryPolicy,
};
use crate::operations::ensure_mutations_allowed;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, BreakerLockId, CloudCallContext,
    CoreError, CoreResult, CreateLightsailInstanceSpec, CredentialId, Currency, DiskId, ErrorCode,
    InstancePlatform, InstancePowerState, IpAddressType, JobCheckpointUpdate, JobEntity, JobId,
    JobQueue, JobState, LightsailClient, QuotaReservationId, RequestId, Role, TriggerSource,
    UserId, UserStatus,
};
use cp_db::db::begin_worker_tx;
use cp_db::repos::c06::{JobPreflightState, JobTargetContext};
use cp_db::repos::c11::{UserAuthzSnapshot, UserGrantSnapshot};
use cp_db::repos::d02::D02Repo;
use cp_db::repos::d28::D28Repo;
use cp_domain::access::{verify_scheduled_policy_execution, ScheduledPolicyExecutionInput};
use cp_domain::authz::{AuthzAction, ExecutionRecheckRequest};
use cp_domain::compute::create::{ComputeCreateService, PreparedCreateCommand};
use cp_domain::compute::destroy::{ComputeDestroyService, DestroyInstanceCommand};
use cp_domain::compute::rotate::{IpRotationRequest, IpRotationService, RotationTriggerKind};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

/// Verify that the non-idempotent AWS mutation SDK retry policy is strictly disabled (`max_attempts = 1`).
#[must_use]
pub fn mutation_sdk_max_attempts() -> u32 {
    cp_providers::aws::credentials::mutation_retry_config().max_attempts()
}

/// Verified preflight snapshot returned before writing `action_intent_written = true`.
#[derive(Clone, Debug)]
pub struct VerifiedPreflightContext {
    pub preflight: JobPreflightState,
    pub cloud_ctx: CloudCallContext,
    pub cloud_name: String,
    pub owner_principal: AuthPrincipal,
    pub quota_reservation_id: Option<QuotaReservationId>,
}

/// Run full execution-time preflight checks (`C09` gate + credential check + `C02` recheck
/// + `C11` scheduled policy check + `C06` locks/generation/ARN) with zero AWS calls.
pub async fn run_execution_preflight(
    bus: &PgCommandBus,
    queue: &PgJobQueue,
    job: &JobEntity,
    now: DateTime<Utc>,
) -> CoreResult<VerifiedPreflightContext> {
    // 1. System reconciliation & maintenance gate (`mutations_paused = false`, `maintenance_mode = false`).
    if let Err(err) = ensure_mutations_allowed(bus.c09_repo()).await {
        return Err(match err.code {
            ErrorCode::ResourceConflict => CoreError::new(ErrorCode::MaintenanceMode, err.message),
            _ => err,
        });
    }

    // 2. Deadline check before execution.
    if let Some(deadline) = job.deadline_at {
        if now >= deadline && !job.action_intent_written {
            return Err(CoreError::new(
                ErrorCode::ProviderTimeout,
                "job deadline expired before execution",
            ));
        }
    }

    // 3. Verify cloud account enabled & credential binding active/unrevoked.
    let account_id = job.cloud_account_id.or_else(|| {
        job.input_ref
            .get("cloud_account_id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(AccountId)
    });
    if let Some(acc_id) = account_id {
        let expected_cred_id = job
            .input_ref
            .get("credential_id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok());
        let expected_cred_ver = job
            .input_ref
            .get("credential_version")
            .and_then(Value::as_i64);
        verify_credential_active_in_db(
            bus.system_pool(),
            acc_id,
            expected_cred_id,
            expected_cred_ver,
        )
        .await?;
    }

    let kind = CommandKind::parse(&job.action_type)?;
    let authz_action = kind.authz_action();
    let effective_user_id = job
        .actor_user_id
        .or(job.tenant_user_id)
        .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "job has no actor/tenant user"))?;

    let expected_token_version = job
        .input_ref
        .get("expected_token_version")
        .and_then(Value::as_i64);
    let expected_owner_user_id = job
        .input_ref
        .get("expected_owner_user_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .map(UserId)
        .or(job.tenant_user_id);

    // 4. Load user snapshot for owner principal construction and scheduled policy checks.
    let user_snap = load_user_authz_snapshot(bus.system_pool(), effective_user_id).await?;

    // 5. Scheduled/policy-driven jobs: enforce C11 `verify_scheduled_policy_execution`.
    if matches!(
        job.trigger_source,
        TriggerSource::Schedule | TriggerSource::TrafficPolicy | TriggerSource::CostPolicy
    ) {
        let persisted_pv = job.policy_version.unwrap_or(0);
        let (current_pv, policy_enabled) =
            load_current_policy_state(bus.system_pool(), job, persisted_pv).await?;
        let target_acc = account_id.map(|a| a.0).ok_or_else(|| {
            CoreError::new(ErrorCode::NotFound, "missing target cloud_account_id")
        })?;
        let expected_gv = job
            .input_ref
            .get("expected_grant_version")
            .and_then(Value::as_i64);
        let interactive_tok = job
            .input_ref
            .get("confirmation_token")
            .and_then(Value::as_str);

        verify_scheduled_policy_execution(&ScheduledPolicyExecutionInput {
            execution_identity: AuthIdentityType::Scheduler,
            interactive_confirmation_token: interactive_tok,
            persisted_policy_version: persisted_pv,
            current_policy_version: current_pv,
            policy_enabled,
            user: &user_snap,
            required_action: authz_action,
            target_account_id: target_acc,
            expected_grant_version: expected_gv,
            now,
        })?;
    }

    // 6. C02 execution-time authorization re-check (principal active, token_version, grant,
    //    transfer freeze, generation, locks).
    let is_transfer_system_job = job
        .input_ref
        .get("is_transfer_system_job")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let is_breaker_emergency_stop = kind == CommandKind::StopInstance
        && job.input_ref.get("safety_policy").and_then(Value::as_str)
            == Some("breaker_emergency_force_stop")
        && matches!(
            job.trigger_source,
            TriggerSource::TrafficPolicy | TriggerSource::Schedule
        );
    let is_controlled_start_permit = kind == CommandKind::StartInstance
        && job.input_ref.get("safety_policy").and_then(Value::as_str)
            == Some("controlled_start_permit");

    if is_controlled_start_permit {
        let bid = job
            .input_ref
            .get("breaker_lock_id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::BreakerLocked,
                    "controlled_start_permit job missing breaker_lock_id",
                )
            })?;
        let mut tx = begin_worker_tx(bus.system_pool()).await?;
        let status: Option<String> =
            sqlx::query_scalar("SELECT lock_status FROM circuit_breaker_locks WHERE id = $1")
                .bind(bid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| {
                    CoreError::new(ErrorCode::DatabaseError, format!("query breaker lock: {e}"))
                })?;
        tx.commit().await.ok();
        if status.as_deref() != Some("controlled_start_pending") {
            return Err(CoreError::new(
                ErrorCode::BreakerLocked,
                "circuit breaker is not in controlled_start_pending state",
            ));
        }
    }

    if let Some(inst_id) = job.instance_id {
        let recheck_res = bus
            .c02_authz()
            .recheck_execution_authz_db(&ExecutionRecheckRequest {
                user_id: effective_user_id,
                hint_role: Some(user_snap.role),
                account_id,
                instance_id: inst_id,
                action: authz_action,
                expected_token_version,
                expected_owner_user_id,
                expected_resource_generation: job.target_resource_generation,
                is_transfer_system_job,
                now,
            })
            .await;
        match recheck_res {
            Ok(_) => {}
            Err(err)
                if (is_breaker_emergency_stop && err.code == ErrorCode::ProtectionLocked)
                    || (is_controlled_start_permit && err.code == ErrorCode::BreakerLocked) => {}
            Err(err) => return Err(err),
        }
    } else {
        recheck_non_instance_authz(
            bus,
            effective_user_id,
            &user_snap,
            account_id,
            authz_action,
            expected_token_version,
            job,
            now,
        )
        .await?;
    }

    // 7. C06 preflight state check (locks, maintenance_locks, generation, ARN match).
    let preflight = queue.get_job_preflight_state(job).await?.ok_or_else(|| {
        CoreError::new(
            ErrorCode::NotFound,
            "target cloud account or instance metadata not found",
        )
    })?;

    if preflight.deleted_at.is_some()
        || preflight.lifecycle_state == "deleting"
        || preflight.lifecycle_state == "deleted"
    {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "target instance is deleted or deleting",
        ));
    }
    if matches!(kind, CommandKind::DestroyInstance) && preflight.destroy_protected {
        return Err(CoreError::new(
            ErrorCode::ProtectionLocked,
            "target instance has destroy_protected enabled",
        ));
    }
    if matches!(kind, CommandKind::StartInstance | CommandKind::RotateIp)
        && preflight.circuit_breaker_locked
        && !is_controlled_start_permit
    {
        return Err(CoreError::new(
            ErrorCode::BreakerLocked,
            "target instance is locked by traffic circuit breaker",
        ));
    }
    if matches!(
        kind,
        CommandKind::StartInstance
            | CommandKind::StopInstance
            | CommandKind::RebootInstance
            | CommandKind::RotateIp
            | CommandKind::DestroyInstance
    ) && (preflight.manual_lock || preflight.has_active_maintenance_lock)
        && !is_breaker_emergency_stop
    {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "target instance has manual_lock or active maintenance lock",
        ));
    }

    if let (Some(expected_gen), Some(actual_gen)) = (
        job.target_resource_generation,
        preflight.target.resource_generation,
    ) {
        if expected_gen != actual_gen {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "resource_generation mismatch: expected {expected_gen}, found {actual_gen}"
                ),
            ));
        }
    }

    if let Some(expected_arn) = job.input_ref.get("expected_arn").and_then(Value::as_str) {
        if preflight.target.instance_arn.as_deref() != Some(expected_arn) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "target instance ARN does not match expected ARN",
            ));
        }
    }

    let cloud_ctx = build_cloud_ctx(job, &preflight.target);
    let cloud_name = preflight
        .target
        .cloud_name
        .clone()
        .or_else(|| {
            job.input_ref
                .get("cloud_name")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .unwrap_or_default();

    let owner_principal = AuthPrincipal {
        user_id: user_snap.user_id,
        external_id: user_snap.external_id,
        username: user_snap.username,
        role: user_snap.role,
        status: user_snap.status,
        token_version: user_snap.token_version,
        identity_type: AuthIdentityType::System,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: user_snap.iana_timezone,
        mfa_verified: true,
        last_reauth_at: None,
    };

    let quota_reservation_id = parse_quota_reservation_id(job);

    Ok(VerifiedPreflightContext {
        preflight,
        cloud_ctx,
        cloud_name,
        owner_principal,
        quota_reservation_id,
    })
}

/// Execute a queued job with full execution-time preflight re-check, durable
/// `action_intent_written = true` checkpoint, SDK `RetryConfig::disabled()` (`max_attempts = 1`),
/// and quota-preserving `waiting_verification` parking on timeout/unknown outcome.
pub async fn execute_with_preflight(
    bus: &PgCommandBus,
    worker_id: &str,
    lightsail: &dyn LightsailClient,
    policy: SdkMutationPolicy,
) -> CoreResult<Option<PreflightExecutionOutcome>> {
    assert_eq!(
        mutation_sdk_max_attempts(),
        1,
        "non-idempotent AWS SDK mutations must disable implicit SDK retries"
    );

    let queue = PgJobQueue::new(bus.c06_repo().clone());
    let Some(job) = queue.claim_next(worker_id, 60).await? else {
        return Ok(None);
    };

    let outcome = execute_claimed_job_with_preflight(bus, &queue, &job, lightsail, policy).await?;
    Ok(Some(outcome))
}

/// Execute an already-claimed [`JobEntity`] through the full C12 preflight & single-shot cloud gate.
pub async fn execute_claimed_job_with_preflight(
    bus: &PgCommandBus,
    queue: &PgJobQueue,
    job: &JobEntity,
    lightsail: &dyn LightsailClient,
    policy: SdkMutationPolicy,
) -> CoreResult<PreflightExecutionOutcome> {
    assert_eq!(
        mutation_sdk_max_attempts(),
        1,
        "non-idempotent AWS SDK mutations must disable implicit SDK retries"
    );

    let quota_reservation_id = parse_quota_reservation_id(job);
    let system_principal = system_principal_for_job(job);

    // Never re-submit an external cloud mutation if action_intent_written is already persisted.
    if job.action_intent_written {
        let err = CoreError::new(
            ErrorCode::ProviderTimeout,
            "resumed job past action_intent_written requires read-only verification",
        );
        let new_ver = if matches!(
            job.status,
            JobState::WaitingVerification | JobState::UnknownOutcome
        ) {
            job.execution_version
        } else {
            queue
                .enter_waiting_verification(
                    job.id,
                    job.execution_version,
                    "waiting_verification",
                    err.code.as_str(),
                    &err.message,
                    &job.checkpoint,
                )
                .await?
        };
        if let Some(qres_id) = quota_reservation_id {
            let _ = bus
                .quota_service_for_principal(&system_principal)
                .mark_reconciling_unknown(&system_principal, qres_id)
                .await;
        }
        return Ok(PreflightExecutionOutcome::ParkedWaitingVerification {
            job_id: job.id,
            execution_version: new_ver,
            quota_reservation_id,
            error: err,
        });
    }

    let now = bus.clock().now_utc();
    let verified = match run_execution_preflight(bus, queue, job, now).await {
        Ok(v) => v,
        Err(err) => {
            // Zero AWS calls were made! Fail job and release any reserved quota.
            queue
                .fail_or_retry(
                    job.id,
                    job.execution_version,
                    err.code.as_str(),
                    &err.message,
                    None,
                )
                .await?;
            if let Some(qres_id) = quota_reservation_id {
                let _ = bus
                    .quota_service_for_principal(&system_principal)
                    .release(&system_principal, qres_id)
                    .await;
            }
            return Ok(PreflightExecutionOutcome::FailedPreIntent {
                job_id: job.id,
                error: err,
                quota_reservation_id,
            });
        }
    };

    // Write durable action_intent_written = true + action_intent_id BEFORE calling AWS SDK!
    let intent_id = format!("intent_{}_{}", job.id.0, job.execution_version);
    let submit_cp = json!({
        "preflight_done": true,
        "cloud_name": verified.cloud_name,
        "region": verified.preflight.target.region,
        "action_intent_id": intent_id,
        "sdk_max_attempts": policy.max_attempts.min(1),
    });
    queue
        .checkpoint(
            job.id,
            job.execution_version,
            &JobCheckpointUpdate {
                step_name: "aws_submit".to_string(),
                action_intent_written: true,
                action_intent_id: Some(intent_id),
                cloud_operation_id: None,
                aws_request_id: None,
                checkpoint: submit_cp.clone(),
            },
        )
        .await?;

    // Single-attempt AWS mutation with strict timeout (max_attempts = 1, RetryConfig::disabled()).
    let call_res = tokio::time::timeout(
        policy.mutation_timeout,
        dispatch_single_lightsail_mutation(job, &verified, lightsail),
    )
    .await;

    let ops = match call_res {
        Ok(Ok(ops)) => ops,
        Ok(Err(err)) => {
            return match classify_error(&err, true) {
                ErrorDisposition::TimeoutOrAmbiguous => {
                    let new_ver = queue
                        .enter_waiting_verification(
                            job.id,
                            job.execution_version,
                            "aws_submit",
                            err.code.as_str(),
                            &err.message,
                            &submit_cp,
                        )
                        .await?;
                    if let Some(qres_id) = verified.quota_reservation_id {
                        let _ = bus
                            .quota_service_for_principal(&verified.owner_principal)
                            .mark_reconciling_unknown(&verified.owner_principal, qres_id)
                            .await;
                    }
                    Ok(PreflightExecutionOutcome::ParkedWaitingVerification {
                        job_id: job.id,
                        execution_version: new_ver,
                        quota_reservation_id: verified.quota_reservation_id,
                        error: err,
                    })
                }
                ErrorDisposition::PermanentFail | ErrorDisposition::TransientRetry => {
                    queue
                        .fail_or_retry(
                            job.id,
                            job.execution_version,
                            err.code.as_str(),
                            &err.message,
                            None,
                        )
                        .await?;
                    if let Some(qres_id) = verified.quota_reservation_id {
                        let _ = bus
                            .quota_service_for_principal(&verified.owner_principal)
                            .release(&verified.owner_principal, qres_id)
                            .await;
                    }
                    Ok(PreflightExecutionOutcome::FailedPostIntent {
                        job_id: job.id,
                        error: err,
                        quota_reservation_id: verified.quota_reservation_id,
                    })
                }
            };
        }
        Err(_) => {
            let err = CoreError::new(
                ErrorCode::ProviderTimeout,
                "mutating AWS API call exceeded 30s mutation_timeout",
            );
            let new_ver = queue
                .enter_waiting_verification(
                    job.id,
                    job.execution_version,
                    "aws_submit",
                    err.code.as_str(),
                    &err.message,
                    &submit_cp,
                )
                .await?;
            if let Some(qres_id) = verified.quota_reservation_id {
                let _ = bus
                    .quota_service_for_principal(&verified.owner_principal)
                    .mark_reconciling_unknown(&verified.owner_principal, qres_id)
                    .await;
            }
            return Ok(PreflightExecutionOutcome::ParkedWaitingVerification {
                job_id: job.id,
                execution_version: new_ver,
                quota_reservation_id: verified.quota_reservation_id,
                error: err,
            });
        }
    };

    let first_op_id = ops.first().map(|o| o.id.clone());
    let persist_now = bus.clock().now_utc();
    let persisted_inst_id = match persist_provisioned_instance_for_job(
        bus.app_pool(),
        bus.system_pool(),
        lightsail,
        job,
        &verified.cloud_ctx,
        &verified.cloud_name,
        Some(verified.owner_principal.user_id),
        true,
        persist_now,
    )
    .await
    {
        Ok(inst_id) => inst_id,
        Err(err) => {
            let new_ver = queue
                .enter_waiting_verification(
                    job.id,
                    job.execution_version,
                    "db_persist",
                    err.code.as_str(),
                    &err.message,
                    &submit_cp,
                )
                .await?;
            if let Some(qres_id) = verified.quota_reservation_id {
                let _ = bus
                    .quota_service_for_principal(&verified.owner_principal)
                    .mark_reconciling_unknown(&verified.owner_principal, qres_id)
                    .await;
            }
            return Ok(PreflightExecutionOutcome::ParkedWaitingVerification {
                job_id: job.id,
                execution_version: new_ver,
                quota_reservation_id: verified.quota_reservation_id,
                error: err,
            });
        }
    };

    let mut result_val = json!({
        "cloud_operation_id": first_op_id,
        "operations": ops,
    });
    if let Some(inst_id) = persisted_inst_id {
        if let Some(obj) = result_val.as_object_mut() {
            obj.insert("instance_id".to_string(), json!(inst_id.0));
            obj.insert("cloud_name".to_string(), json!(verified.cloud_name));
        }
    }
    queue
        .complete_succeeded(job.id, job.execution_version, Some(result_val.clone()))
        .await?;

    if let Some(qres_id) = verified.quota_reservation_id {
        bus.quota_service_for_principal(&verified.owner_principal)
            .commit(&verified.owner_principal, qres_id)
            .await?;
    } else if matches!(
        CommandKind::parse(&job.action_type).ok(),
        Some(CommandKind::DestroyInstance)
    ) && job.instance_id.is_some()
    {
        let _ = bus
            .quota_service_for_principal(&verified.owner_principal)
            .confirm_instance_deleted(
                &verified.owner_principal,
                verified.owner_principal.user_id,
                1,
            )
            .await;
    }

    Ok(PreflightExecutionOutcome::Succeeded {
        job_id: job.id,
        cloud_result: Some(result_val),
        quota_reservation_id: verified.quota_reservation_id,
    })
}

/// Run read-only reconciliation on a `waiting_verification` or `unknown_outcome` job and
/// resolve (commit or release) its held `quota_reservations` row accordingly.
pub async fn reconcile_waiting_job_with_quota(
    bus: &PgCommandBus,
    job_id: JobId,
    lightsail: &dyn LightsailClient,
) -> CoreResult<ReconcileWithQuotaOutcome> {
    let queue = PgJobQueue::new(bus.c06_repo().clone());
    let rec = queue
        .find_job_system(job_id)
        .await?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "job not found"))?;
    let job = rec.entity;
    if !matches!(
        job.status,
        JobState::WaitingVerification | JobState::UnknownOutcome
    ) {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            format!(
                "job {} is in state {:?}, not waiting_verification/unknown_outcome",
                job.id.0, job.status
            ),
        ));
    }

    let target = queue
        .get_job_target_context(&job)
        .await?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "missing target context for job"))?;
    let quota_reservation_id = parse_quota_reservation_id(&job);
    let system_principal = system_principal_for_job(&job);
    let quota_svc = bus.quota_service_for_principal(&system_principal);

    match reconcile_job_read_only_with_started(
        &job,
        rec.started_at,
        &target,
        lightsail,
        &RetryPolicy::default(),
    )
    .await
    {
        ReconcileOutcome::ConfirmedSucceeded {
            mut cloud_result, ..
        } => {
            persist_reconciled_single_instance_if_applicable(
                &queue,
                lightsail,
                &job,
                &target,
                &mut cloud_result,
            )
            .await?;
            queue
                .complete_succeeded(job.id, job.execution_version, Some(cloud_result.clone()))
                .await?;
            if let Some(qres_id) = quota_reservation_id {
                quota_svc
                    .reconcile_unknown_confirmed_exists(&system_principal, qres_id)
                    .await?;
            }
            Ok(ReconcileWithQuotaOutcome::ConfirmedSucceeded {
                job_id: job.id,
                cloud_result,
                quota_reservation_id,
            })
        }
        ReconcileOutcome::ConfirmedNotApplied { reason } => {
            queue
                .fail_or_retry(
                    job.id,
                    job.execution_version,
                    "RECONCILED_NOT_APPLIED",
                    &reason,
                    None,
                )
                .await?;
            if let Some(qres_id) = quota_reservation_id {
                quota_svc
                    .reconcile_unknown_confirmed_absent(&system_principal, qres_id)
                    .await?;
            }
            Ok(ReconcileWithQuotaOutcome::ConfirmedFailed {
                job_id: job.id,
                reason,
                quota_reservation_id,
            })
        }
        ReconcileOutcome::Inconclusive { reason } => {
            if job.status == JobState::WaitingVerification {
                queue
                    .mark_unknown_outcome(job.id, job.execution_version, &reason)
                    .await?;
            }
            Ok(ReconcileWithQuotaOutcome::StillUnknown {
                job_id: job.id,
                reason,
                quota_reservation_id,
            })
        }
    }
}

/// [`JobExecutor`] implementation backed by [`PgCommandBus`] preflight checks & single-attempt SDK dispatch.
#[derive(Clone)]
pub struct PreflightJobExecutor {
    pub bus: Arc<PgCommandBus>,
    pub lightsail: Arc<dyn LightsailClient>,
    pub sdk_policy: SdkMutationPolicy,
    pub d01_service: Option<Arc<ComputeCreateService>>,
    pub d02_repo: Option<D02Repo>,
    pub d03_service: Option<Arc<ComputeDestroyService>>,
    pub d28_repo: Option<D28Repo>,
    pub d29_service: Option<Arc<IpRotationService>>,
}

impl PreflightJobExecutor {
    #[must_use]
    pub fn new(bus: Arc<PgCommandBus>, lightsail: Arc<dyn LightsailClient>) -> Self {
        Self {
            bus,
            lightsail,
            sdk_policy: SdkMutationPolicy::default(),
            d01_service: None,
            d02_repo: None,
            d03_service: None,
            d28_repo: None,
            d29_service: None,
        }
    }

    #[must_use]
    pub fn with_d01_service(mut self, service: Arc<ComputeCreateService>) -> Self {
        self.d01_service = Some(service);
        self
    }

    #[must_use]
    pub fn with_d02_repo(mut self, repo: D02Repo) -> Self {
        self.d02_repo = Some(repo);
        self
    }

    #[must_use]
    pub fn with_d03_service(mut self, service: Arc<ComputeDestroyService>) -> Self {
        self.d03_service = Some(service);
        self
    }

    #[must_use]
    pub fn with_d28_repo(mut self, repo: D28Repo) -> Self {
        self.d28_repo = Some(repo);
        self
    }

    #[must_use]
    pub fn with_d29_service(mut self, service: Arc<IpRotationService>) -> Self {
        self.d29_service = Some(service);
        self
    }
}

#[async_trait]
impl JobExecutor for PreflightJobExecutor {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
        let job = &ctx.job;
        if ctx.is_cancelled() {
            return ExecutorOutcome::Yielded {
                step_name: job
                    .step_name
                    .clone()
                    .unwrap_or_else(|| "preflight".to_string()),
                checkpoint: job.checkpoint.clone(),
            };
        }

        if job.action_intent_written {
            let mut cp = job.checkpoint.clone();
            if let Some(obj) = cp.as_object_mut() {
                obj.insert("resumed_from_checkpoint".to_string(), json!(true));
            }
            return ExecutorOutcome::NeedsVerification {
                step_name: "waiting_verification".to_string(),
                error: CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "resumed job past action_intent_written requires read-only verification",
                ),
                checkpoint: cp,
            };
        }

        let now = self.bus.clock().now_utc();
        let verified = match run_execution_preflight(&self.bus, &ctx.queue, job, now).await {
            Ok(v) => v,
            Err(error) => {
                if let Some(qres_id) = parse_quota_reservation_id(job) {
                    let sys = system_principal_for_job(job);
                    let _ = self
                        .bus
                        .quota_service_for_principal(&sys)
                        .release(&sys, qres_id)
                        .await;
                }
                return ExecutorOutcome::Failed { error };
            }
        };

        if ctx.is_cancelled() {
            return ExecutorOutcome::Yielded {
                step_name: "preflight".to_string(),
                checkpoint: job.checkpoint.clone(),
            };
        }

        // Delegate D01 multi-instance create batches to ComputeCreateService::execute_batch_plans.
        if job.action_type == "create_instance" {
            if let Some(ref d01) = self.d01_service {
                let mut detail_opt = None;
                if let Some(batch_id) = job.batch_id {
                    detail_opt = d01
                        .d01_repo()
                        .get_creation_batch(&verified.owner_principal, batch_id)
                        .await
                        .ok()
                        .flatten();
                } else if let Some(qres_id) = verified.quota_reservation_id {
                    if let Ok(Some(batch)) = d01
                        .d01_repo()
                        .find_batch_by_quota_reservation(&verified.owner_principal, qres_id)
                        .await
                    {
                        detail_opt = d01
                            .d01_repo()
                            .get_creation_batch(&verified.owner_principal, batch.id)
                            .await
                            .ok()
                            .flatten();
                    }
                }
                if let Some(detail) = detail_opt {
                    if !detail.plans.is_empty() && detail.batch.status != "succeeded" {
                        let qres_id = verified
                            .quota_reservation_id
                            .or(detail.batch.quota_reservation_id)
                            .unwrap_or_else(QuotaReservationId::new_v4);
                        let prepared = reconstruct_prepared_create_command(
                            job,
                            &verified,
                            detail.batch.requested_count.max(1) as u32,
                            detail.batch.template_id,
                        );
                        return match d01
                            .execute_batch_plans(
                                &verified.owner_principal,
                                self.lightsail.as_ref(),
                                &prepared,
                                &detail,
                                qres_id,
                            )
                            .await
                        {
                            Ok(res) => ExecutorOutcome::Succeeded {
                                result: serde_json::to_value(res).ok(),
                            },
                            Err(error) => ExecutorOutcome::Failed { error },
                        };
                    }
                }
            }
        }

        // Delegate D03 instance destruction to ComputeDestroyService::destroy_instance.
        if job.action_type == "destroy" {
            if let (Some(ref d03), Some(instance_id)) = (&self.d03_service, job.instance_id) {
                let cleanup_disk_ids: Vec<DiskId> = job
                    .input_ref
                    .get("cleanup_disk_ids")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().and_then(|s| Uuid::parse_str(s).ok()))
                            .map(DiskId)
                            .collect()
                    })
                    .unwrap_or_default();
                let cmd = DestroyInstanceCommand {
                    principal: system_principal_for_job(job),
                    instance_id,
                    request_id: verified.cloud_ctx.request_id.clone(),
                    expected_generation: job.target_resource_generation,
                    expected_arn: verified.preflight.target.instance_arn.clone(),
                    snapshot_before_destroy: job
                        .input_ref
                        .get("snapshot_before_destroy")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    snapshot_name: job
                        .input_ref
                        .get("snapshot_name")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    snapshot_retention_days: job
                        .input_ref
                        .get("snapshot_retention_days")
                        .and_then(Value::as_i64)
                        .and_then(|v| i32::try_from(v).ok()),
                    cleanup_dns: job
                        .input_ref
                        .get("cleanup_dns")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                    cleanup_static_ip: job
                        .input_ref
                        .get("cleanup_static_ip")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    release_static_ip: job
                        .input_ref
                        .get("release_static_ip")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    cleanup_disk_ids,
                    delete_detached_disks: job
                        .input_ref
                        .get("delete_detached_disks")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    force_auto_destroy: job
                        .input_ref
                        .get("force_auto_destroy")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    reason: job
                        .input_ref
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    confirmation_token: None,
                    policy_id: job
                        .input_ref
                        .get("policy_id")
                        .and_then(Value::as_str)
                        .and_then(|s| Uuid::parse_str(s).ok()),
                    policy_version: Some(job.policy_version.unwrap_or(1).max(1)),
                    trigger_source: job.trigger_source,
                    decrement_quota_slot: verified.quota_reservation_id.is_none(),
                };
                return match d03.destroy_instance(cmd).await {
                    Ok(out) => {
                        if let Some(qres_id) = verified.quota_reservation_id {
                            let _ = self
                                .bus
                                .quota_service_for_principal(&verified.owner_principal)
                                .commit(&verified.owner_principal, qres_id)
                                .await;
                        }
                        ExecutorOutcome::Succeeded {
                            result: serde_json::to_value(out).ok(),
                        }
                    }
                    Err(error) => {
                        if let Some(qres_id) = verified.quota_reservation_id {
                            let _ = self
                                .bus
                                .quota_service_for_principal(&verified.owner_principal)
                                .release(&verified.owner_principal, qres_id)
                                .await;
                        }
                        ExecutorOutcome::Failed { error }
                    }
                };
            }
        }

        // Delegate D29 IP rotation to IpRotationService::rotate_instance.
        if job.action_type == "rotate_ip" {
            if let (Some(ref d29), Some(instance_id)) = (&self.d29_service, job.instance_id) {
                let req = IpRotationRequest {
                    instance_id,
                    expected_generation: job.target_resource_generation,
                    trigger: if job.trigger_source == TriggerSource::Schedule {
                        RotationTriggerKind::Scheduled
                    } else if job.trigger_source == TriggerSource::TrafficPolicy {
                        RotationTriggerKind::TrafficPolicy
                    } else {
                        RotationTriggerKind::Manual
                    },
                    reason: job
                        .input_ref
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("job_worker_rotate_ip")
                        .to_string(),
                    job_id: Some(job.id),
                    policy_id: job
                        .input_ref
                        .get("policy_id")
                        .and_then(Value::as_str)
                        .and_then(|s| Uuid::parse_str(s).ok())
                        .map(cp_core::IpRotationPolicyId),
                    override_cooldown_seconds: None,
                };
                return match d29
                    .rotate_instance(
                        &verified.owner_principal,
                        req,
                        verified.cloud_ctx.request_id.clone(),
                    )
                    .await
                {
                    Ok(out) => ExecutorOutcome::Succeeded {
                        result: serde_json::to_value(out).ok(),
                    },
                    Err(error) => ExecutorOutcome::Failed { error },
                };
            }
        }

        let intent_id = format!("intent_{}_{}", job.id.0, job.execution_version);
        let submit_cp = json!({
            "preflight_done": true,
            "cloud_name": verified.cloud_name,
            "region": verified.preflight.target.region,
            "action_intent_id": intent_id,
            "sdk_max_attempts": self.sdk_policy.max_attempts.min(1),
        });
        if let Err(error) = ctx
            .record_action_intent("aws_submit", &intent_id, submit_cp.clone())
            .await
        {
            return ExecutorOutcome::Failed { error };
        }

        let call_res = tokio::time::timeout(
            self.sdk_policy.mutation_timeout,
            dispatch_single_lightsail_mutation(job, &verified, self.lightsail.as_ref()),
        )
        .await;

        match call_res {
            Ok(Ok(ops)) => {
                let sync_now = self.bus.clock().now_utc();
                let persisted_inst_id = match persist_provisioned_instance_for_job(
                    self.bus.app_pool(),
                    self.bus.system_pool(),
                    self.lightsail.as_ref(),
                    job,
                    &verified.cloud_ctx,
                    &verified.cloud_name,
                    Some(verified.owner_principal.user_id),
                    true,
                    sync_now,
                )
                .await
                {
                    Ok(inst_id) => inst_id,
                    Err(error) => {
                        if let Some(qres_id) = verified.quota_reservation_id {
                            let _ = self
                                .bus
                                .quota_service_for_principal(&verified.owner_principal)
                                .mark_reconciling_unknown(&verified.owner_principal, qres_id)
                                .await;
                        }
                        return ExecutorOutcome::NeedsVerification {
                            step_name: "db_persist".to_string(),
                            error,
                            checkpoint: submit_cp,
                        };
                    }
                };

                if let Some(qres_id) = verified.quota_reservation_id {
                    let _ = self
                        .bus
                        .quota_service_for_principal(&verified.owner_principal)
                        .commit(&verified.owner_principal, qres_id)
                        .await;
                }

                let safety_policy = job
                    .input_ref
                    .get("safety_policy")
                    .and_then(Value::as_str)
                    .unwrap_or_default();

                if let (Some(ref d02), Some(inst_id)) = (&self.d02_repo, job.instance_id) {
                    let next_power = match job.action_type.as_str() {
                        "start" | "start_instance" | "reboot" | "reboot_instance" => {
                            Some(InstancePowerState::Running)
                        }
                        "stop" | "stop_instance" => Some(InstancePowerState::Stopped),
                        _ => None,
                    };
                    if let Some(pw) = next_power {
                        let breaker_flag = if safety_policy == "breaker_emergency_force_stop" {
                            Some(true)
                        } else {
                            None
                        };
                        let _ = d02
                            .update_instance_power_and_lock_state(
                                inst_id,
                                pw,
                                breaker_flag,
                                None,
                                sync_now,
                            )
                            .await;
                    }
                }

                if safety_policy == "controlled_start_permit"
                    && matches!(job.action_type.as_str(), "start" | "start_instance")
                {
                    if let Some(ref d28) = self.d28_repo {
                        let bid_opt = job
                            .input_ref
                            .get("breaker_lock_id")
                            .and_then(Value::as_str)
                            .and_then(|s| Uuid::parse_str(s).ok());
                        let pid_opt = job
                            .input_ref
                            .get("permit_id")
                            .and_then(Value::as_str)
                            .and_then(|s| Uuid::parse_str(s).ok());
                        if let (Some(bid), Some(pid)) = (bid_opt, pid_opt) {
                            let _ = d28
                                .activate_controlled_start_monitoring(
                                    BreakerLockId(bid),
                                    pid,
                                    sync_now,
                                )
                                .await;
                        }
                    }
                }

                let mut res_val = json!({
                    "cloud_operation_id": ops.first().map(|o| o.id.clone()),
                    "operations": ops,
                });
                if let Some(inst_id) = persisted_inst_id {
                    if let Some(obj) = res_val.as_object_mut() {
                        obj.insert("instance_id".to_string(), json!(inst_id.0));
                        obj.insert("cloud_name".to_string(), json!(verified.cloud_name));
                    }
                }
                ExecutorOutcome::Succeeded {
                    result: Some(res_val),
                }
            }
            Ok(Err(error)) => match classify_error(&error, true) {
                ErrorDisposition::TimeoutOrAmbiguous => {
                    if let Some(qres_id) = verified.quota_reservation_id {
                        let _ = self
                            .bus
                            .quota_service_for_principal(&verified.owner_principal)
                            .mark_reconciling_unknown(&verified.owner_principal, qres_id)
                            .await;
                    }
                    ExecutorOutcome::NeedsVerification {
                        step_name: "aws_submit".to_string(),
                        error,
                        checkpoint: submit_cp,
                    }
                }
                ErrorDisposition::PermanentFail | ErrorDisposition::TransientRetry => {
                    if let Some(qres_id) = verified.quota_reservation_id {
                        let _ = self
                            .bus
                            .quota_service_for_principal(&verified.owner_principal)
                            .release(&verified.owner_principal, qres_id)
                            .await;
                    }
                    ExecutorOutcome::Failed { error }
                }
            },
            Err(_) => {
                if let Some(qres_id) = verified.quota_reservation_id {
                    let _ = self
                        .bus
                        .quota_service_for_principal(&verified.owner_principal)
                        .mark_reconciling_unknown(&verified.owner_principal, qres_id)
                        .await;
                }
                ExecutorOutcome::NeedsVerification {
                    step_name: "aws_submit".to_string(),
                    error: CoreError::new(
                        ErrorCode::ProviderTimeout,
                        "mutating AWS API call exceeded mutation_timeout",
                    ),
                    checkpoint: submit_cp,
                }
            }
        }
    }
}
async fn verify_credential_active_in_db(
    system_pool: &sqlx::PgPool,
    account_id: AccountId,
    expected_credential_id: Option<Uuid>,
    expected_credential_version: Option<i64>,
) -> CoreResult<()> {
    let mut tx = begin_worker_tx(system_pool).await?;
    let acc_row = sqlx::query("SELECT is_enabled, deleted_at FROM cloud_accounts WHERE id = $1")
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            CoreError::new(
                ErrorCode::DatabaseError,
                format!("query cloud_accounts: {e}"),
            )
        })?
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "cloud account not found"))?;

    let is_enabled: bool = acc_row.try_get("is_enabled").unwrap_or(false);
    let deleted_at: Option<DateTime<Utc>> = acc_row.try_get("deleted_at").unwrap_or(None);
    if deleted_at.is_some() || !is_enabled {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "cloud account is disabled or deleted at execution time",
        ));
    }

    let cred_row = if let Some(cid) = expected_credential_id {
        sqlx::query(
            "SELECT status, credential_version, deleted_at
             FROM cloud_credential_bindings
             WHERE id = $1 AND cloud_account_id = $2",
        )
        .bind(cid)
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            CoreError::new(
                ErrorCode::DatabaseError,
                format!("query cloud_credential_bindings: {e}"),
            )
        })?
    } else {
        sqlx::query(
            "SELECT status, credential_version, deleted_at
             FROM cloud_credential_bindings
             WHERE cloud_account_id = $1 AND status = 'active' AND deleted_at IS NULL
             ORDER BY created_at DESC
             LIMIT 1",
        )
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            CoreError::new(
                ErrorCode::DatabaseError,
                format!("query cloud_credential_bindings: {e}"),
            )
        })?
    };
    tx.commit().await.ok();

    let Some(cr) = cred_row else {
        return Err(CoreError::new(
            ErrorCode::ProviderAccessDenied,
            "cloud credential is missing or revoked at execution time",
        ));
    };
    let status: String = cr.try_get("status").unwrap_or_default();
    let cred_ver: i64 = cr.try_get("credential_version").unwrap_or(1);
    let cred_del: Option<DateTime<Utc>> = cr.try_get("deleted_at").unwrap_or(None);
    if cred_del.is_some() || status != "active" {
        return Err(CoreError::new(
            ErrorCode::ProviderAccessDenied,
            "cloud credential is disabled, invalid, or revoked at execution time",
        ));
    }
    if let Some(exp_ver) = expected_credential_version {
        if cred_ver != exp_ver {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cloud credential version changed since job enqueue",
            ));
        }
    }
    Ok(())
}

async fn load_user_authz_snapshot(
    system_pool: &sqlx::PgPool,
    user_id: UserId,
) -> CoreResult<UserAuthzSnapshot> {
    let mut tx = begin_worker_tx(system_pool).await?;
    let row = sqlx::query(
        "SELECT id, external_id, username, role, status, token_version,
                iana_timezone, mfa_required, mfa_enrolled, expires_at, deleted_at
         FROM users
         WHERE id = $1",
    )
    .bind(user_id.0)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("query users: {e}")))?
    .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "execution user not found"))?;

    let role_str: String = row.try_get("role").unwrap_or_else(|_| "member".to_string());
    let role = match role_str.as_str() {
        "super_admin" => Role::SuperAdmin,
        "readonly" => Role::Readonly,
        _ => Role::Member,
    };
    let status_str: String = row
        .try_get("status")
        .unwrap_or_else(|_| "disabled".to_string());
    let status = match status_str.as_str() {
        "active" => UserStatus::Active,
        "expired" => UserStatus::Expired,
        _ => UserStatus::Disabled,
    };

    let grant_rows = sqlx::query(
        "SELECT cloud_account_id, allowed_actions, allowed_regions, grant_version, expires_at
         FROM user_account_grants
         WHERE tenant_user_id = $1 AND status = 'active'",
    )
    .bind(user_id.0)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("query user_account_grants: {e}"),
        )
    })?;
    tx.commit().await.ok();

    let mut active_grants = Vec::with_capacity(grant_rows.len());
    for gr in &grant_rows {
        active_grants.push(UserGrantSnapshot {
            cloud_account_id: gr.try_get("cloud_account_id").unwrap_or_default(),
            allowed_actions: gr.try_get("allowed_actions").unwrap_or_default(),
            allowed_regions: gr.try_get("allowed_regions").unwrap_or(None),
            grant_version: gr.try_get("grant_version").unwrap_or(1),
            expires_at: gr.try_get("expires_at").unwrap_or(None),
        });
    }

    Ok(UserAuthzSnapshot {
        user_id,
        external_id: row.try_get("external_id").unwrap_or_default(),
        username: row.try_get("username").unwrap_or_default(),
        role,
        status,
        token_version: row.try_get("token_version").unwrap_or(1),
        iana_timezone: row
            .try_get("iana_timezone")
            .unwrap_or_else(|_| "UTC".to_string()),
        mfa_required: row.try_get("mfa_required").unwrap_or(false),
        mfa_enrolled: row.try_get("mfa_enrolled").unwrap_or(false),
        expires_at: row.try_get("expires_at").unwrap_or(None),
        deleted_at: row.try_get("deleted_at").unwrap_or(None),
        active_grants,
    })
}

async fn load_current_policy_state(
    system_pool: &sqlx::PgPool,
    job: &JobEntity,
    fallback_version: i64,
) -> CoreResult<(i64, bool)> {
    // Fail closed if a scheduled/policy-triggered job has no valid policy_id UUID.
    let Some(policy_id) = job
        .input_ref
        .get("policy_id")
        .or_else(|| job.input_ref.get("rule_id"))
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
    else {
        return Ok((0, false));
    };

    let mut tx = begin_worker_tx(system_pool).await?;
    if let Some(row) = sqlx::query(
        "SELECT schedule_version, is_paused, deleted_at
         FROM automation_schedules
         WHERE id = $1",
    )
    .bind(policy_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("query automation_schedules: {e}"),
        )
    })? {
        tx.commit().await.ok();
        let ver: i64 = row.try_get("schedule_version").unwrap_or(0);
        let paused: bool = row.try_get("is_paused").unwrap_or(true);
        let deleted: Option<DateTime<Utc>> = row.try_get("deleted_at").unwrap_or(None);
        return Ok((ver, !paused && deleted.is_none()));
    }

    if let Some(row) = sqlx::query(
        "SELECT policy_version, is_enabled
         FROM ip_rotation_policies
         WHERE id = $1",
    )
    .bind(policy_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("query ip_rotation_policies: {e}"),
        )
    })? {
        tx.commit().await.ok();
        let ver: i64 = row.try_get("policy_version").unwrap_or(0);
        let enabled: bool = row.try_get("is_enabled").unwrap_or(false);
        return Ok((ver, enabled));
    }

    if let Some(row) = sqlx::query(
        "SELECT policy_version, enabled
         FROM traffic_rules
         WHERE id = $1",
    )
    .bind(policy_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("query traffic_rules: {e}"),
        )
    })? {
        tx.commit().await.ok();
        let ver: i64 = row.try_get("policy_version").unwrap_or(0);
        let enabled: bool = row.try_get("enabled").unwrap_or(false);
        return Ok((ver, enabled));
    }

    if let Some(row) = sqlx::query(
        "SELECT enabled
         FROM snapshot_policies
         WHERE id = $1",
    )
    .bind(policy_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("query snapshot_policies: {e}"),
        )
    })? {
        tx.commit().await.ok();
        let enabled: bool = row.try_get("enabled").unwrap_or(false);
        return Ok((fallback_version.max(1), enabled));
    }

    tx.commit().await.ok();

    // Fail closed when an explicit policy_id is missing/deleted from all policy tables!
    Ok((0, false))
}

#[allow(clippy::too_many_arguments)]
async fn recheck_non_instance_authz(
    bus: &PgCommandBus,
    user_id: UserId,
    user_snap: &UserAuthzSnapshot,
    account_id: Option<AccountId>,
    action: AuthzAction,
    expected_token_version: Option<i64>,
    job: &JobEntity,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    let db_state = bus
        .c02_repo()
        .load_execution_authz_state(user_id, Some(user_snap.role), account_id, None)
        .await?;

    if db_state.status != UserStatus::Active {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "job cancelled: principal user is no longer active",
        ));
    }
    if db_state.expires_at.is_some_and(|exp| exp <= now) {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "job cancelled: principal user account has expired",
        ));
    }
    if let Some(exp_tv) = expected_token_version {
        if db_state.token_version != exp_tv {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "job cancelled: principal token_version changed",
            ));
        }
    }
    if action.is_mutating() && !db_state.role.can_mutate() {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "readonly principal cannot execute mutating job",
        ));
    }
    if !db_state.role.is_super_admin() {
        if let Some(req_action) = action.required_grant_action() {
            let Some(ref grant) = db_state.grant else {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "job cancelled: missing user_account_grant",
                ));
            };
            if grant.status != cp_core::GrantStatus::Active
                || grant.expires_at.is_some_and(|exp| exp <= now)
                || !grant.allowed_actions.iter().any(|a| a == req_action)
            {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "job cancelled: user_account_grant revoked, expired, or denies action",
                ));
            }
            if let Some(reg) = job.input_ref.get("region").and_then(Value::as_str) {
                if let Some(ref allowed) = grant.allowed_regions {
                    if !allowed.iter().any(|r| r == reg) {
                        return Err(CoreError::new(
                            ErrorCode::Forbidden,
                            "job cancelled: region no longer permitted by grant",
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

async fn dispatch_single_lightsail_mutation(
    job: &JobEntity,
    verified: &VerifiedPreflightContext,
    lightsail: &dyn LightsailClient,
) -> CoreResult<Vec<cp_core::LightsailOperationInfo>> {
    let cloud_ctx = &verified.cloud_ctx;
    let cloud_name = &verified.cloud_name;
    match job.action_type.as_str() {
        "stop" | "stop_instance" => lightsail.stop_instance(cloud_ctx, cloud_name).await,
        "start" | "start_instance" => lightsail.start_instance(cloud_ctx, cloud_name).await,
        "reboot" | "reboot_instance" => lightsail.reboot_instance(cloud_ctx, cloud_name).await,
        "delete" | "destroy" | "delete_instance" => {
            let force = job
                .input_ref
                .get("force_delete_add_ons")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            lightsail
                .delete_instance(cloud_ctx, cloud_name, force)
                .await
        }
        "create" | "create_instance" | "clone_instance" | "restore_snapshot" => {
            let owner_user_id = job
                .tenant_user_id
                .or_else(|| {
                    job.input_ref
                        .get("owner_user_id")
                        .and_then(Value::as_str)
                        .and_then(|s| Uuid::parse_str(s).ok())
                        .map(UserId)
                })
                .unwrap_or(verified.owner_principal.user_id);
            let mut tags = BTreeMap::new();
            tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
            tags.insert("OwnerID".to_string(), owner_user_id.0.to_string());
            tags.insert("AccountID".to_string(), cloud_ctx.account_id.0.to_string());
            tags.insert("JobID".to_string(), job.id.0.to_string());
            if job.action_type == "restore_snapshot" {
                if let Some(snap_id) = job.input_ref.get("snapshot_id").and_then(Value::as_str) {
                    tags.insert("RestoredFromSnapshot".to_string(), snap_id.to_string());
                }
            }
            if let Some(inst_id) = job.instance_id {
                tags.insert("ResourceID".to_string(), inst_id.0.to_string());
            }
            let ip_address_type = job
                .input_ref
                .get("ip_address_type")
                .and_then(|v| serde_json::from_value::<IpAddressType>(v.clone()).ok())
                .unwrap_or(IpAddressType::Dualstack);
            let spec = CreateLightsailInstanceSpec {
                instance_name: cloud_name.clone(),
                availability_zone: job
                    .input_ref
                    .get("availability_zone")
                    .and_then(Value::as_str)
                    .unwrap_or("us-east-1a")
                    .to_string(),
                blueprint_id: job
                    .input_ref
                    .get("blueprint_id")
                    .and_then(Value::as_str)
                    .unwrap_or("ubuntu_24_04")
                    .to_string(),
                bundle_id: job
                    .input_ref
                    .get("bundle_id")
                    .and_then(Value::as_str)
                    .unwrap_or("nano_3_0")
                    .to_string(),
                key_pair_name: job
                    .input_ref
                    .get("key_pair_name")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                user_data: None,
                ip_address_type,
                tags,
            };
            lightsail.create_instances(cloud_ctx, &spec).await
        }
        "snapshot" | "create_snapshot" => {
            let snap_name = job
                .input_ref
                .get("snapshot_name")
                .and_then(Value::as_str)
                .unwrap_or("snapshot-1");
            let mut tags = BTreeMap::new();
            tags.insert("ManagedBy".to_string(), "CloudPilot".to_string());
            lightsail
                .create_instance_snapshot(cloud_ctx, cloud_name, snap_name, &tags)
                .await
        }
        "delete_snapshot" => {
            let snap_name = job
                .input_ref
                .get("snapshot_name")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CoreError::new(ErrorCode::ValidationError, "missing snapshot_name")
                })?;
            lightsail
                .delete_instance_snapshot(cloud_ctx, snap_name)
                .await
        }
        "rotate_ip" => {
            // Single step of stop or start depending on current phase; default stop first.
            lightsail.stop_instance(cloud_ctx, cloud_name).await
        }
        other => Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unsupported Lightsail mutation action_type: {other}"),
        )),
    }
}

fn build_cloud_ctx(job: &JobEntity, target: &JobTargetContext) -> CloudCallContext {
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

fn parse_quota_reservation_id(job: &JobEntity) -> Option<QuotaReservationId> {
    job.input_ref
        .get("quota_reservation_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .map(QuotaReservationId)
}

fn reconstruct_prepared_create_command(
    job: &JobEntity,
    verified: &VerifiedPreflightContext,
    count: u32,
    template_id: Option<Uuid>,
) -> PreparedCreateCommand {
    let tags: BTreeMap<String, String> = job
        .input_ref
        .get("tags")
        .and_then(Value::as_object)
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let blueprint_id = job
        .input_ref
        .get("blueprint_id")
        .and_then(Value::as_str)
        .unwrap_or("ubuntu_24_04")
        .to_string();
    let platform = if blueprint_id.to_ascii_lowercase().contains("windows") {
        InstancePlatform::Windows
    } else {
        InstancePlatform::Linux
    };
    PreparedCreateCommand {
        account_id: verified.cloud_ctx.account_id,
        aws_account_id: verified.cloud_ctx.aws_account_id.clone(),
        effective_owner: verified.owner_principal.user_id,
        region: verified.cloud_ctx.region.clone(),
        availability_zone: job
            .input_ref
            .get("availability_zone")
            .and_then(Value::as_str)
            .unwrap_or("us-east-1a")
            .to_string(),
        blueprint_id,
        bundle_id: job
            .input_ref
            .get("bundle_id")
            .and_then(Value::as_str)
            .unwrap_or("nano_3_0")
            .to_string(),
        platform,
        equivalence_group_key: None,
        ip_address_type: IpAddressType::Dualstack,
        ssh_key_id: job
            .input_ref
            .get("ssh_key_id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok()),
        key_pair_name: job
            .input_ref
            .get("key_pair_name")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        generate_new_key: job
            .input_ref
            .get("generate_new_key")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        user_data_plaintext: None,
        user_data_sha256: job
            .input_ref
            .get("user_data_sha256")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        name_prefix: job
            .input_ref
            .get("name_prefix")
            .and_then(Value::as_str)
            .unwrap_or("cp-inst")
            .to_string(),
        alias_prefix: job
            .input_ref
            .get("alias_prefix")
            .and_then(Value::as_str)
            .unwrap_or("cp-inst")
            .to_string(),
        count,
        unit_monthly_price: None,
        currency: Currency::USD,
        sanitized_tags: tags,
        firewall_rules: Vec::new(),
        template_id,
        protection_locked: job
            .input_ref
            .get("protection_locked")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        ddns_binding_template: None,
        traffic_rule_id: None,
        schedule_id: None,
        expires_at: None,
        active_credential_id: Some(verified.cloud_ctx.credential_id.0),
    }
}

fn system_principal_for_job(job: &JobEntity) -> AuthPrincipal {
    let uid = job
        .tenant_user_id
        .or(job.actor_user_id)
        .unwrap_or_else(UserId::new_v4);
    AuthPrincipal {
        user_id: uid,
        external_id: Uuid::nil(),
        username: "system_worker".to_string(),
        role: Role::SuperAdmin,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::System,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: None,
    }
}
