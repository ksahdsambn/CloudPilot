//! Task D29: Dynamic IPv4 stop-start rotation state machine, preflight gating,
//! mid-flight lock re-check, cooldown/daily/concurrency limits, repeat-IP detection,
//! crash/timeout reconciliation, and independent `D10` DNS linkage & retry (`CF-03`, `DNS-02`, `JOB-03`).

use crate::authz::{
    authorize_principal_active, authorize_resource_action, not_found_no_oracle, AuthzAction,
    PrincipalAuthzState, ResourceAuthzContext,
};
use crate::schedule::cron::{validate_cron_expr, validate_iana_timezone};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use cp_core::{
    AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal, Clock,
    CloudCallContext, CoreError, CoreResult, CredentialId, DnsBindingId, DnsBindingStatus,
    DnsPropagationStatus, DnsProvider, DnsProviderId, DnsProviderKind, DnsRecordMode,
    DnsRecordType, DnsSyncState, ErrorCode, ErrorDetail, GrantRepo, InstanceEntity, InstanceId,
    InstanceLifecycleState, InstancePowerState, IpAddressType, IpRotationBatchId,
    IpRotationBatchItemId, IpRotationBatchItemStatus, IpRotationMode, IpRotationPhase,
    IpRotationPolicyId, JobId, LightsailClient, LightsailInstanceInfo, LightsailOperationInfo,
    OwnershipStatus, RequestId, ResourceKind, SecretCipher, UserStatus,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::d10::{
    D10Repo, DnsBindingSyncStateUpdate, DnsManagedRecordRow, UpsertManagedRecordInput,
};
use cp_db::repos::d29::{
    CreateIpRotationRunInput, D29Repo, IpRotationBatchItemRecord, IpRotationBatchRecord,
    IpRotationRunRecord, LinkedDnsBindingForRotation, RecordIpHistoryInput,
    RotationPreflightContext, UpdateIpRotationRunInput,
};
use cp_providers::dns::core::{
    verify_zone_grant, ConflictResolutionMode, DnsOperation, DnsOrchestrator, DnsProviderFactory,
    DnsProviderRegistry, DnsRetryPolicy, DualstackMissingIpPolicy, ManagedRecordExpectation,
    ReconcileBindingOutcome, ReconcileBindingRequest, ZoneGrantPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

pub fn _check_compute_contract(_state: InstanceLifecycleState) {}

const DNS_SECRET_AAD: &[u8] = b"dns_provider:credentials:v1";

pub const DEFAULT_MAX_CONCURRENT_ROTATIONS_PER_ACCOUNT_REGION: i64 = 2;
pub const DEFAULT_RECENT_IP_HISTORY_WINDOW: usize = 5;

#[derive(Clone, Debug)]
pub struct IpRotationConfig {
    pub default_cooldown_seconds: Option<i32>,
    pub max_concurrent_per_account_region: i64,
    pub recent_ip_history_window: usize,
    pub mutation_timeout: Duration,
    pub dns_retry_policy: DnsRetryPolicy,
    pub dns_dualstack_policy: DualstackMissingIpPolicy,
}

impl Default for IpRotationConfig {
    fn default() -> Self {
        Self {
            default_cooldown_seconds: None,
            max_concurrent_per_account_region: DEFAULT_MAX_CONCURRENT_ROTATIONS_PER_ACCOUNT_REGION,
            recent_ip_history_window: DEFAULT_RECENT_IP_HISTORY_WINDOW,
            mutation_timeout: cp_providers::aws::credentials::MUTATION_TIMEOUT,
            dns_retry_policy: DnsRetryPolicy {
                max_attempts: 1,
                base_delay: Duration::ZERO,
                max_delay: Duration::ZERO,
            },
            dns_dualstack_policy: DualstackMissingIpPolicy::WarnAndSkipMissing,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationTriggerKind {
    Manual,
    Scheduled,
    TrafficPolicy,
}

impl RotationTriggerKind {
    #[must_use]
    pub const fn trigger_source_str(self) -> &'static str {
        match self {
            Self::Manual => "api",
            Self::Scheduled => "schedule",
            Self::TrafficPolicy => "traffic_policy",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationRequest {
    pub instance_id: InstanceId,
    pub expected_generation: Option<i64>,
    pub trigger: RotationTriggerKind,
    pub reason: String,
    pub job_id: Option<JobId>,
    pub policy_id: Option<IpRotationPolicyId>,
    pub override_cooldown_seconds: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsBindingRotationResult {
    pub binding_id: DnsBindingId,
    pub fqdn: String,
    pub synced: bool,
    pub status: DnsBindingStatus,
    pub pending_retry: bool,
    pub message: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpRotationOutcome {
    pub run_id: Uuid,
    pub job_id: JobId,
    pub instance_id: InstanceId,
    pub phase: IpRotationPhase,
    pub old_public_ipv4: Option<IpAddr>,
    pub new_public_ipv4: Option<IpAddr>,
    pub new_ipv6_addresses: Vec<IpAddr>,
    pub ip_changed: bool,
    pub ip_unchanged: bool,
    pub repeated_recent_ip: bool,
    pub dns_sync_status: String,
    pub dns_results: Vec<DnsBindingRotationResult>,
    pub paused_reason: Option<String>,
    pub reconciled_after_timeout: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchItemExecutionResult {
    pub batch_id: IpRotationBatchId,
    pub item_id: IpRotationBatchItemId,
    pub sequence_no: i32,
    pub instance_id: InstanceId,
    pub status: IpRotationBatchItemStatus,
    pub outcome: Option<IpRotationOutcome>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PolicyScheduleSpec {
    pub is_enabled: bool,
    pub interval_mode: IpRotationMode,
    pub interval_hours: Option<i32>,
    pub time_of_day: Option<NaiveTime>,
    pub day_of_week: Option<i16>,
    pub cron_expr: Option<String>,
    pub iana_timezone: String,
    pub maintenance_window_start: Option<NaiveTime>,
    pub maintenance_window_end: Option<NaiveTime>,
    pub cooldown_seconds: i32,
    pub daily_limit: i32,
}

#[derive(Clone)]
pub struct IpRotationService {
    repo: D29Repo,
    c02_repo: C02Repo,
    d10_repo: Option<D10Repo>,
    lightsail: Arc<dyn LightsailClient>,
    dns_orchestrator: Arc<DnsOrchestrator>,
    dns_registry: Option<Arc<dyn DnsProviderRegistry>>,
    dns_cipher: Option<Arc<dyn SecretCipher>>,
    dns_factories: HashMap<DnsProviderKind, Arc<dyn DnsProviderFactory>>,
    clock: Arc<dyn Clock>,
    config: IpRotationConfig,
}

impl std::fmt::Debug for IpRotationService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpRotationService")
            .field("config", &self.config)
            .field("has_d10_repo", &self.d10_repo.is_some())
            .finish()
    }
}

impl IpRotationService {
    #[must_use]
    pub fn new(
        repo: D29Repo,
        c02_repo: C02Repo,
        lightsail: Arc<dyn LightsailClient>,
        dns_orchestrator: Arc<DnsOrchestrator>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            repo,
            c02_repo,
            d10_repo: None,
            lightsail,
            dns_orchestrator,
            dns_registry: None,
            dns_cipher: None,
            dns_factories: HashMap::new(),
            clock,
            config: IpRotationConfig::default(),
        }
    }

    #[must_use]
    pub fn with_d10_repo(mut self, d10_repo: D10Repo) -> Self {
        self.d10_repo = Some(d10_repo);
        self
    }

    #[must_use]
    pub fn with_dns_registry(mut self, registry: Arc<dyn DnsProviderRegistry>) -> Self {
        self.dns_registry = Some(registry);
        self
    }

    #[must_use]
    pub fn with_dns_factories(
        mut self,
        cipher: Arc<dyn SecretCipher>,
        factories: HashMap<DnsProviderKind, Arc<dyn DnsProviderFactory>>,
    ) -> Self {
        self.dns_cipher = Some(cipher);
        self.dns_factories = factories;
        self
    }

    #[must_use]
    pub fn with_config(mut self, config: IpRotationConfig) -> Self {
        self.config = config;
        self
    }

    #[must_use]
    pub fn repo(&self) -> &D29Repo {
        &self.repo
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Run HTTP / API preflight checks under Forced RLS before dispatching a rotation command.
    pub async fn preflight_check_for_principal(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        expected_generation: Option<i64>,
        trigger: RotationTriggerKind,
        override_cooldown_seconds: Option<i32>,
    ) -> CoreResult<RotationPreflightContext> {
        let now = self.clock.now_utc();
        authorize_principal_active(principal, None, now)?;

        let ctx = self
            .repo
            .load_rotation_preflight_context_principal(principal, instance_id, now)
            .await?
            .ok_or_else(not_found_no_oracle)?;

        let res_ctx = instance_to_resource_authz_ctx(&ctx.instance);
        let grant = if principal.role.is_super_admin() {
            None
        } else {
            self.c02_repo
                .find_active_grant(principal, principal.user_id, ctx.instance.cloud_account_id)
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
            AuthzAction::RotateIp,
            now,
        )?;

        self.validate_preflight_context(
            &ctx,
            expected_generation,
            trigger,
            override_cooldown_seconds,
            now,
        )?;
        Ok(ctx)
    }

    /// Execute the single-attempt Lightsail dynamic IPv4 `stop` -> `start` rotation flow (`IP-01`..`IP-11`).
    pub async fn rotate_instance(
        &self,
        principal: &AuthPrincipal,
        req: IpRotationRequest,
        request_id: RequestId,
    ) -> CoreResult<IpRotationOutcome> {
        let now = self.clock.now_utc();
        authorize_principal_active(principal, None, now)?;

        let ctx = self
            .repo
            .load_rotation_preflight_context_worker(req.instance_id, now)
            .await?
            .ok_or_else(not_found_no_oracle)?;

        if !principal.role.is_super_admin() {
            if ctx.instance.tenant_user_id != Some(principal.user_id) {
                return Err(not_found_no_oracle());
            }
            let grant = self
                .c02_repo
                .find_active_grant(principal, principal.user_id, ctx.instance.cloud_account_id)
                .await?;
            let res_ctx = instance_to_resource_authz_ctx(&ctx.instance);
            let pstate = PrincipalAuthzState {
                principal: principal.clone(),
                expires_at: None,
            };
            authorize_resource_action(
                &pstate,
                grant.as_ref(),
                Some(&res_ctx),
                AuthzAction::RotateIp,
                now,
            )?;
        }

        let owner_uid = ctx.instance.tenant_user_id.ok_or_else(|| {
            CoreError::new(
                ErrorCode::ResourceConflict,
                "unassigned instance cannot rotate IP",
            )
        })?;

        // IP-01: Acquire persistent job & per-instance mutex
        let job_id = self
            .repo
            .acquire_rotation_job_and_mutex_worker(
                req.job_id,
                req.instance_id,
                owner_uid,
                Some(principal.user_id),
                ctx.instance.cloud_account_id,
                ctx.instance.resource_generation,
                req.trigger.trigger_source_str(),
                now,
            )
            .await?;

        let run = self
            .repo
            .create_rotation_run_worker(&CreateIpRotationRunInput {
                job_id,
                instance_id: req.instance_id,
                tenant_user_id: owner_uid,
                cloud_account_id: ctx.instance.cloud_account_id,
                resource_generation: ctx.instance.resource_generation,
                actor_user_id: Some(principal.user_id),
                trigger_reason: req.reason.clone(),
                phase: IpRotationPhase::Precheck,
                old_power_state: ctx.instance.power_state,
                old_public_ipv4: ctx.instance.public_ipv4,
                started_at: now,
            })
            .await?;

        self.emit_audit(
            principal,
            &ctx.instance,
            &request_id,
            Some(job_id),
            req.policy_id.map(|p| p.0),
            "ip_rotation.started",
            None,
            Some(json!({
                "run_id": run.id,
                "old_public_ipv4": ctx.instance.public_ipv4,
                "old_power_state": ctx.instance.power_state,
            })),
            AuditOutcome::Succeeded,
            None,
        )
        .await;

        let exec_res = self
            .execute_rotation_with_mutex(principal, &ctx, &run, job_id, &req, &request_id)
            .await;

        // Always release per-instance mutex on exit (success, pause, or failure)
        let _ = self
            .repo
            .release_rotation_mutex_worker(req.instance_id, job_id)
            .await;

        exec_res
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_rotation_with_mutex(
        &self,
        principal: &AuthPrincipal,
        ctx: &RotationPreflightContext,
        run: &IpRotationRunRecord,
        job_id: JobId,
        req: &IpRotationRequest,
        request_id: &RequestId,
    ) -> CoreResult<IpRotationOutcome> {
        let now = self.clock.now_utc();
        if let Err(err) = self.validate_preflight_context(
            ctx,
            req.expected_generation,
            req.trigger,
            req.override_cooldown_seconds,
            now,
        ) {
            let _ = self
                .repo
                .update_rotation_run_phase_worker(
                    run.id,
                    &UpdateIpRotationRunInput {
                        phase: IpRotationPhase::Failed,
                        finished_at: Some(Some(now)),
                        error_message: Some(Some(err.message.clone())),
                        ..UpdateIpRotationRunInput::default()
                    },
                )
                .await;
            let _ = self
                .repo
                .checkpoint_rotation_job_worker(
                    job_id,
                    "failed",
                    "precheck_rejected",
                    false,
                    &json!({ "phase": "failed", "reason": err.message }),
                    None,
                    Some(err.code.as_str()),
                    Some(&err.message),
                    Some(now),
                )
                .await;
            self.emit_audit(
                principal,
                &ctx.instance,
                request_id,
                Some(job_id),
                req.policy_id.map(|p| p.0),
                "ip_rotation.rejected_preflight",
                None,
                Some(json!({ "run_id": run.id, "reason": err.message })),
                AuditOutcome::Denied,
                Some(err.code.as_str()),
            )
            .await;
            return Err(err);
        }

        let cloud_ctx = build_cloud_call_ctx(ctx, request_id);
        let cloud_name = &ctx.instance.cloud_name;
        let old_ipv4 = ctx.instance.public_ipv4;

        // IP-02: Persist StopInstance intent BEFORE calling cloud StopInstance
        self.repo
            .checkpoint_rotation_job_worker(
                job_id,
                "waiting_cloud",
                "stopping",
                true,
                &json!({
                    "phase": "stopping",
                    "old_public_ipv4": old_ipv4,
                    "stopped_by_rotation_job": false
                }),
                None,
                None,
                None,
                None,
            )
            .await?;

        self.repo
            .update_rotation_run_phase_worker(
                run.id,
                &UpdateIpRotationRunInput {
                    phase: IpRotationPhase::Stopping,
                    ..UpdateIpRotationRunInput::default()
                },
            )
            .await?;

        self.emit_audit(
            principal,
            &ctx.instance,
            request_id,
            Some(job_id),
            req.policy_id.map(|p| p.0),
            "ip_rotation.stopping_instance",
            None,
            Some(json!({ "run_id": run.id, "old_public_ipv4": old_ipv4 })),
            AuditOutcome::Succeeded,
            None,
        )
        .await;

        let stop_started = self.clock.now_utc();
        let stop_res = tokio::time::timeout(
            self.config.mutation_timeout,
            self.lightsail.stop_instance(&cloud_ctx, cloud_name),
        )
        .await;

        let mut reconciled_after_timeout = false;
        let stop_op_id = match stop_res {
            Ok(Ok(ops)) => ops.first().map(|o| o.id.clone()),
            Ok(Err(err)) if err.code != ErrorCode::ProviderTimeout => {
                self.fail_run(run.id, job_id, &err, self.clock.now_utc())
                    .await;
                return Err(err);
            }
            Ok(Err(_)) | Err(_) => {
                // IP-10: Single-attempt read-only reconciliation after StopInstance timeout
                reconciled_after_timeout = true;
                match self
                    .reconcile_power_step_read_only(
                        &cloud_ctx,
                        cloud_name,
                        "stop",
                        InstancePowerState::Stopped,
                        stop_started,
                    )
                    .await
                {
                    Ok(op_id) => op_id,
                    Err(err) => {
                        let status = if err.code == ErrorCode::UnknownOutcome {
                            "waiting_verification"
                        } else {
                            "failed"
                        };
                        let _ = self
                            .repo
                            .checkpoint_rotation_job_worker(
                                job_id,
                                status,
                                "stopping_reconcile",
                                true,
                                &json!({ "phase": "stopping", "reconcile_error": err.message }),
                                None,
                                Some(err.code.as_str()),
                                Some(&err.message),
                                if status == "failed" {
                                    Some(self.clock.now_utc())
                                } else {
                                    None
                                },
                            )
                            .await;
                        if status == "failed" {
                            let _ = self
                                .repo
                                .update_rotation_run_phase_worker(
                                    run.id,
                                    &UpdateIpRotationRunInput {
                                        phase: IpRotationPhase::Failed,
                                        finished_at: Some(Some(self.clock.now_utc())),
                                        error_message: Some(Some(err.message.clone())),
                                        ..UpdateIpRotationRunInput::default()
                                    },
                                )
                                .await;
                        }
                        return Err(err);
                    }
                }
            }
        };

        // IP-03: Verify instance reached stopped state
        let stopped_info = self
            .lightsail
            .get_instance(&cloud_ctx, cloud_name)
            .await?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::UnknownOutcome,
                    "instance vanished in cloud after StopInstance",
                )
            })?;
        if stopped_info.state != InstancePowerState::Stopped {
            let err = CoreError::new(
                ErrorCode::UnknownOutcome,
                format!(
                    "expected stopped state after StopInstance, observed {:?}",
                    stopped_info.state
                ),
            );
            self.fail_run(run.id, job_id, &err, self.clock.now_utc())
                .await;
            return Err(err);
        }

        self.repo
            .checkpoint_rotation_job_worker(
                job_id,
                "running",
                "stopped_verifying",
                true,
                &json!({
                    "phase": "stopped",
                    "old_public_ipv4": old_ipv4,
                    "stopped_by_rotation_job": true,
                    "stop_operation_id": stop_op_id
                }),
                stop_op_id.as_deref(),
                None,
                None,
                None,
            )
            .await?;

        self.repo
            .update_rotation_run_phase_worker(
                run.id,
                &UpdateIpRotationRunInput {
                    phase: IpRotationPhase::Stopped,
                    ..UpdateIpRotationRunInput::default()
                },
            )
            .await?;

        // IP-04 / IP-09: Mid-flight re-verification BEFORE calling StartInstance!
        let mid_now = self.clock.now_utc();
        let fresh_ctx = self
            .repo
            .load_rotation_preflight_context_worker(req.instance_id, mid_now)
            .await?
            .ok_or_else(not_found_no_oracle)?;

        if let Some(block_reason) =
            self.check_midflight_start_blockers(&fresh_ctx, principal, req.trigger, mid_now)
        {
            self.repo
                .update_instance_paused_stopped_worker(
                    req.instance_id,
                    fresh_ctx.instance.resource_generation,
                    mid_now,
                )
                .await?;
            self.repo
                .update_rotation_run_phase_worker(
                    run.id,
                    &UpdateIpRotationRunInput {
                        phase: IpRotationPhase::PausedForLock,
                        finished_at: Some(Some(mid_now)),
                        error_message: Some(Some(block_reason.clone())),
                        ..UpdateIpRotationRunInput::default()
                    },
                )
                .await?;
            self.repo
                .checkpoint_rotation_job_worker(
                    job_id,
                    "failed",
                    "paused_for_lock",
                    true,
                    &json!({
                        "phase": "paused_for_lock",
                        "stopped_by_rotation_job": true,
                        "block_reason": block_reason
                    }),
                    None,
                    Some("START_BLOCKED_BY_LOCK"),
                    Some(&block_reason),
                    Some(mid_now),
                )
                .await?;

            self.emit_audit(
                principal,
                &fresh_ctx.instance,
                request_id,
                Some(job_id),
                req.policy_id.map(|p| p.0),
                "ip_rotation.paused_start_blocked",
                None,
                Some(json!({
                    "run_id": run.id,
                    "reason": block_reason,
                })),
                AuditOutcome::Denied,
                Some("START_BLOCKED_BY_LOCK"),
            )
            .await;

            return Ok(IpRotationOutcome {
                run_id: run.id,
                job_id,
                instance_id: req.instance_id,
                phase: IpRotationPhase::PausedForLock,
                old_public_ipv4: old_ipv4,
                new_public_ipv4: None,
                new_ipv6_addresses: fresh_ctx.instance.ipv6_addresses.clone(),
                ip_changed: false,
                ip_unchanged: false,
                repeated_recent_ip: false,
                dns_sync_status: "skipped_paused_for_lock".to_string(),
                dns_results: Vec::new(),
                paused_reason: Some(block_reason),
                reconciled_after_timeout,
            });
        }

        // IP-04: Persist StartInstance intent BEFORE single-shot StartInstance call
        self.repo
            .checkpoint_rotation_job_worker(
                job_id,
                "waiting_cloud",
                "starting",
                true,
                &json!({
                    "phase": "starting",
                    "old_public_ipv4": old_ipv4,
                    "stopped_by_rotation_job": true,
                    "action_intent_written_start": true
                }),
                None,
                None,
                None,
                None,
            )
            .await?;

        self.repo
            .update_rotation_run_phase_worker(
                run.id,
                &UpdateIpRotationRunInput {
                    phase: IpRotationPhase::Starting,
                    ..UpdateIpRotationRunInput::default()
                },
            )
            .await?;

        self.emit_audit(
            principal,
            &fresh_ctx.instance,
            request_id,
            Some(job_id),
            req.policy_id.map(|p| p.0),
            "ip_rotation.starting_instance",
            None,
            Some(json!({ "run_id": run.id })),
            AuditOutcome::Succeeded,
            None,
        )
        .await;

        let start_started = self.clock.now_utc();
        let start_res = tokio::time::timeout(
            self.config.mutation_timeout,
            self.lightsail.start_instance(&cloud_ctx, cloud_name),
        )
        .await;

        let start_op_id = match start_res {
            Ok(Ok(ops)) => ops.first().map(|o| o.id.clone()),
            Ok(Err(err)) if err.code != ErrorCode::ProviderTimeout => {
                self.fail_run(run.id, job_id, &err, self.clock.now_utc())
                    .await;
                return Err(err);
            }
            Ok(Err(_)) | Err(_) => {
                reconciled_after_timeout = true;
                match self
                    .reconcile_power_step_read_only(
                        &cloud_ctx,
                        cloud_name,
                        "start",
                        InstancePowerState::Running,
                        start_started,
                    )
                    .await
                {
                    Ok(op_id) => op_id,
                    Err(err) => {
                        let status = if err.code == ErrorCode::UnknownOutcome {
                            "waiting_verification"
                        } else {
                            "failed"
                        };
                        let _ = self
                            .repo
                            .checkpoint_rotation_job_worker(
                                job_id,
                                status,
                                "starting_reconcile",
                                true,
                                &json!({ "phase": "starting", "reconcile_error": err.message }),
                                None,
                                Some(err.code.as_str()),
                                Some(&err.message),
                                if status == "failed" {
                                    Some(self.clock.now_utc())
                                } else {
                                    None
                                },
                            )
                            .await;
                        if status == "failed" {
                            let _ = self
                                .repo
                                .update_rotation_run_phase_worker(
                                    run.id,
                                    &UpdateIpRotationRunInput {
                                        phase: IpRotationPhase::Failed,
                                        finished_at: Some(Some(self.clock.now_utc())),
                                        error_message: Some(Some(err.message.clone())),
                                        ..UpdateIpRotationRunInput::default()
                                    },
                                )
                                .await;
                        }
                        return Err(err);
                    }
                }
            }
        };

        let running_info = self
            .lightsail
            .get_instance(&cloud_ctx, cloud_name)
            .await?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::UnknownOutcome,
                    "instance not found in cloud after StartInstance",
                )
            })?;

        self.finalize_running_instance_and_dns(
            principal,
            &fresh_ctx,
            run.id,
            job_id,
            old_ipv4,
            &running_info,
            req,
            request_id,
            start_op_id.as_deref(),
            reconciled_after_timeout,
        )
        .await
    }

    /// Crash/timeout recovery (`IP-10`): inspects actual cloud state & operations for an in-flight
    /// rotation job and converges without ever issuing a second `StopInstance` or `StartInstance`.
    pub async fn reconcile_in_flight_rotation(
        &self,
        principal: &AuthPrincipal,
        job_id: JobId,
        request_id: RequestId,
    ) -> CoreResult<IpRotationOutcome> {
        let now = self.clock.now_utc();
        let run = self
            .repo
            .find_rotation_run_by_job_worker(job_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::NotFound,
                    "no ip_rotation_run found for reconciliation job",
                )
            })?;
        let job_state = self
            .repo
            .find_rotation_job_state_worker(job_id)
            .await?
            .ok_or_else(|| {
                CoreError::new(ErrorCode::NotFound, "no job found for reconciliation job")
            })?;

        let ctx = self
            .repo
            .load_rotation_preflight_context_worker(run.instance_id, now)
            .await?
            .ok_or_else(not_found_no_oracle)?;
        let cloud_ctx = build_cloud_call_ctx(&ctx, &request_id);
        let cloud_inst = self
            .lightsail
            .get_instance(&cloud_ctx, &ctx.instance.cloud_name)
            .await?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::UnknownOutcome,
                    "cloud instance missing during rotation reconciliation",
                )
            })?;

        let req = IpRotationRequest {
            instance_id: run.instance_id,
            expected_generation: Some(run.resource_generation),
            trigger: RotationTriggerKind::Manual,
            reason: run.trigger_reason.clone(),
            job_id: Some(job_id),
            policy_id: ctx.policy.as_ref().map(|p| p.id),
            override_cooldown_seconds: None,
        };

        let stopped_by_rotation_flag = job_state
            .checkpoint
            .get("stopped_by_rotation_job")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        match cloud_inst.state {
            InstancePowerState::Running => {
                // Already started on cloud -> evaluate IP & sync DNS (never re-stop/re-start)
                let res = self
                    .finalize_running_instance_and_dns(
                        principal,
                        &ctx,
                        run.id,
                        job_id,
                        run.old_public_ipv4,
                        &cloud_inst,
                        &req,
                        &request_id,
                        None,
                        true,
                    )
                    .await;
                let _ = self
                    .repo
                    .release_rotation_mutex_worker(run.instance_id, job_id)
                    .await;
                res
            }
            InstancePowerState::Stopped => {
                // 1. Check mid-flight start blockers before any StartInstance
                if let Some(block_reason) =
                    self.check_midflight_start_blockers(&ctx, principal, req.trigger, now)
                {
                    return self
                        .park_reconcile_paused_for_lock(
                            principal,
                            &ctx,
                            &run,
                            job_id,
                            &request_id,
                            stopped_by_rotation_flag,
                            "START_BLOCKED_BY_LOCK",
                            block_reason,
                            now,
                        )
                        .await;
                }

                // 2. Inspect cloud operations + stopped_by_rotation_job to distinguish rotation stop vs external manual stop
                let ops = self
                    .lightsail
                    .get_operations_for_resource(&cloud_ctx, &ctx.instance.cloud_name)
                    .await
                    .unwrap_or_default();
                let recorded_stop_op_id = job_state
                    .checkpoint
                    .get("stop_operation_id")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .or_else(|| {
                        if run.phase == IpRotationPhase::Stopped {
                            job_state.cloud_operation_id.clone()
                        } else {
                            None
                        }
                    });
                let lower_bound = run.started_at - ChronoDuration::seconds(5);
                let matching_stop_op = ops
                    .iter()
                    .filter(|op| {
                        op.operation_type.to_ascii_lowercase().contains("stop")
                            && !op.status.eq_ignore_ascii_case("failed")
                            && match recorded_stop_op_id.as_deref() {
                                Some(rec_id) => op.id == rec_id,
                                None => op.created_at >= lower_bound,
                            }
                    })
                    .max_by_key(|op| op.created_at);
                let newer_external_stop_op = recorded_stop_op_id.as_deref().is_some_and(|rec_id| {
                    let rec_ts = ops.iter().find(|o| o.id == rec_id).map(|o| o.created_at);
                    ops.iter().any(|op| {
                        op.operation_type.to_ascii_lowercase().contains("stop")
                            && op.id != rec_id
                            && rec_ts.is_some_and(|ts| op.created_at > ts)
                    })
                });
                let stopped_by_this_job = !newer_external_stop_op
                    && (stopped_by_rotation_flag
                        || (job_state.action_intent_written && matching_stop_op.is_some()));

                if !stopped_by_this_job {
                    return self
                        .park_reconcile_paused_for_lock(
                            principal,
                            &ctx,
                            &run,
                            job_id,
                            &request_id,
                            false,
                            "EXTERNAL_MANUAL_STOP",
                            "instance was stopped externally or manually; rotation parked safely without restarting".to_string(),
                            now,
                        )
                        .await;
                }

                // 3. Do NOT call StartInstance a second time if run was already in `starting`!
                if run.phase == IpRotationPhase::Starting {
                    let msg = "StartInstance already dispatched and instance is still stopped; manual verification required";
                    let _ = self
                        .repo
                        .checkpoint_rotation_job_worker(
                            job_id,
                            "waiting_verification",
                            "starting_reconcile",
                            true,
                            &json!({
                                "phase": "starting",
                                "stopped_by_rotation_job": true,
                                "reconcile_reason": msg,
                            }),
                            job_state.cloud_operation_id.as_deref(),
                            Some("UNKNOWN_OUTCOME"),
                            Some(msg),
                            None,
                        )
                        .await;
                    return Err(CoreError::new(ErrorCode::UnknownOutcome, msg));
                }

                // 4. Persist StartInstance intent and execute single timeout-wrapped StartInstance
                self.repo
                    .checkpoint_rotation_job_worker(
                        job_id,
                        "waiting_cloud",
                        "starting",
                        true,
                        &json!({
                            "phase": "starting",
                            "old_public_ipv4": run.old_public_ipv4,
                            "stopped_by_rotation_job": true,
                            "action_intent_written_start": true,
                            "reconciled_after_timeout": true
                        }),
                        None,
                        None,
                        None,
                        None,
                    )
                    .await?;
                self.repo
                    .update_rotation_run_phase_worker(
                        run.id,
                        &UpdateIpRotationRunInput {
                            phase: IpRotationPhase::Starting,
                            ..UpdateIpRotationRunInput::default()
                        },
                    )
                    .await?;

                let start_started = self.clock.now_utc();
                let start_res = tokio::time::timeout(
                    self.config.mutation_timeout,
                    self.lightsail
                        .start_instance(&cloud_ctx, &ctx.instance.cloud_name),
                )
                .await;

                let start_op_id = match start_res {
                    Ok(Ok(ops)) => ops.first().map(|o| o.id.clone()),
                    Ok(Err(err)) if err.code != ErrorCode::ProviderTimeout => {
                        self.fail_run(run.id, job_id, &err, self.clock.now_utc())
                            .await;
                        let _ = self
                            .repo
                            .release_rotation_mutex_worker(run.instance_id, job_id)
                            .await;
                        return Err(err);
                    }
                    Ok(Err(_)) | Err(_) => {
                        match self
                            .reconcile_power_step_read_only(
                                &cloud_ctx,
                                &ctx.instance.cloud_name,
                                "start",
                                InstancePowerState::Running,
                                start_started,
                            )
                            .await
                        {
                            Ok(op_id) => op_id,
                            Err(err) => {
                                let status = if err.code == ErrorCode::UnknownOutcome {
                                    "waiting_verification"
                                } else {
                                    "failed"
                                };
                                let _ = self
                                    .repo
                                    .checkpoint_rotation_job_worker(
                                        job_id,
                                        status,
                                        "starting_reconcile",
                                        true,
                                        &json!({
                                            "phase": "starting",
                                            "stopped_by_rotation_job": true,
                                            "reconcile_error": err.message
                                        }),
                                        None,
                                        Some(err.code.as_str()),
                                        Some(&err.message),
                                        if status == "failed" {
                                            Some(self.clock.now_utc())
                                        } else {
                                            None
                                        },
                                    )
                                    .await;
                                if status == "failed" {
                                    let _ = self
                                        .repo
                                        .update_rotation_run_phase_worker(
                                            run.id,
                                            &UpdateIpRotationRunInput {
                                                phase: IpRotationPhase::Failed,
                                                finished_at: Some(Some(self.clock.now_utc())),
                                                error_message: Some(Some(err.message.clone())),
                                                ..UpdateIpRotationRunInput::default()
                                            },
                                        )
                                        .await;
                                    let _ = self
                                        .repo
                                        .release_rotation_mutex_worker(run.instance_id, job_id)
                                        .await;
                                }
                                return Err(err);
                            }
                        }
                    }
                };

                let started_inst = self
                    .lightsail
                    .get_instance(&cloud_ctx, &ctx.instance.cloud_name)
                    .await?
                    .ok_or_else(|| {
                        CoreError::new(ErrorCode::UnknownOutcome, "instance missing after start")
                    })?;

                let res = self
                    .finalize_running_instance_and_dns(
                        principal,
                        &ctx,
                        run.id,
                        job_id,
                        run.old_public_ipv4,
                        &started_inst,
                        &req,
                        &request_id,
                        start_op_id.as_deref(),
                        true,
                    )
                    .await;
                let _ = self
                    .repo
                    .release_rotation_mutex_worker(run.instance_id, job_id)
                    .await;
                res
            }
            other => {
                let msg =
                    format!("instance in transitional cloud state {other:?} during reconciliation");
                let _ = self
                    .repo
                    .checkpoint_rotation_job_worker(
                        job_id,
                        "waiting_verification",
                        "reconciling_transitional",
                        true,
                        &json!({
                            "phase": "reconciling",
                            "cloud_state": format!("{other:?}"),
                            "stopped_by_rotation_job": stopped_by_rotation_flag
                        }),
                        job_state.cloud_operation_id.as_deref(),
                        Some("UNKNOWN_OUTCOME"),
                        Some(&msg),
                        None,
                    )
                    .await;
                Err(CoreError::new(ErrorCode::UnknownOutcome, msg))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn park_reconcile_paused_for_lock(
        &self,
        principal: &AuthPrincipal,
        ctx: &RotationPreflightContext,
        run: &IpRotationRunRecord,
        job_id: JobId,
        request_id: &RequestId,
        stopped_by_rotation_job: bool,
        error_code: &str,
        block_reason: String,
        now: DateTime<Utc>,
    ) -> CoreResult<IpRotationOutcome> {
        self.repo
            .update_instance_paused_stopped_worker(
                run.instance_id,
                ctx.instance.resource_generation,
                now,
            )
            .await?;
        self.repo
            .update_rotation_run_phase_worker(
                run.id,
                &UpdateIpRotationRunInput {
                    phase: IpRotationPhase::PausedForLock,
                    finished_at: Some(Some(now)),
                    error_message: Some(Some(block_reason.clone())),
                    ..UpdateIpRotationRunInput::default()
                },
            )
            .await?;
        self.repo
            .checkpoint_rotation_job_worker(
                job_id,
                "failed",
                "paused_for_lock",
                true,
                &json!({
                    "phase": "paused_for_lock",
                    "stopped_by_rotation_job": stopped_by_rotation_job,
                    "block_reason": block_reason
                }),
                None,
                Some(error_code),
                Some(&block_reason),
                Some(now),
            )
            .await?;
        let _ = self
            .repo
            .release_rotation_mutex_worker(run.instance_id, job_id)
            .await;

        self.emit_audit(
            principal,
            &ctx.instance,
            request_id,
            Some(job_id),
            ctx.policy.as_ref().map(|p| p.id.0),
            "ip_rotation.paused_start_blocked",
            None,
            Some(json!({
                "run_id": run.id,
                "reason": block_reason,
                "reconciled_after_timeout": true,
            })),
            AuditOutcome::Denied,
            Some(error_code),
        )
        .await;

        Ok(IpRotationOutcome {
            run_id: run.id,
            job_id,
            instance_id: run.instance_id,
            phase: IpRotationPhase::PausedForLock,
            old_public_ipv4: run.old_public_ipv4,
            new_public_ipv4: None,
            new_ipv6_addresses: ctx.instance.ipv6_addresses.clone(),
            ip_changed: false,
            ip_unchanged: false,
            repeated_recent_ip: false,
            dns_sync_status: "skipped_paused_for_lock".to_string(),
            dns_results: Vec::new(),
            paused_reason: Some(block_reason),
            reconciled_after_timeout: true,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_running_instance_and_dns(
        &self,
        principal: &AuthPrincipal,
        ctx: &RotationPreflightContext,
        run_id: Uuid,
        job_id: JobId,
        old_ipv4: Option<IpAddr>,
        running_info: &LightsailInstanceInfo,
        req: &IpRotationRequest,
        request_id: &RequestId,
        start_op_id: Option<&str>,
        reconciled_after_timeout: bool,
    ) -> CoreResult<IpRotationOutcome> {
        let eval_now = self.clock.now_utc();
        let new_ipv4 = running_info.public_ipv4;
        let new_ipv6s = running_info.ipv6_addresses.clone();
        let ip_changed = new_ipv4 != old_ipv4;
        let ip_unchanged = !ip_changed;
        let recent_window = &ctx.recent_ipv4s[..ctx
            .recent_ipv4s
            .len()
            .min(self.config.recent_ip_history_window)];
        let repeated_recent_ip = new_ipv4.is_some_and(|ip| recent_window.contains(&ip));

        let change_reason = if ip_unchanged {
            format!("{}:ip_unchanged", req.reason)
        } else if repeated_recent_ip {
            format!("{}:ip_repeated_from_history", req.reason)
        } else {
            req.reason.clone()
        };

        let owner_uid = ctx.instance.tenant_user_id.unwrap_or(principal.user_id);

        // IP-05: Immediately commit healthy running instance + new IP + IP history BEFORE DNS sync!
        self.repo
            .commit_rotated_instance_state_worker(
                ctx.instance.id,
                ctx.instance.resource_generation,
                running_info.state,
                new_ipv4,
                &new_ipv6s,
                &RecordIpHistoryInput {
                    instance_id: ctx.instance.id,
                    tenant_user_id: owner_uid,
                    cloud_account_id: ctx.instance.cloud_account_id,
                    resource_generation: ctx.instance.resource_generation,
                    job_id: Some(job_id),
                    actor_user_id: Some(principal.user_id),
                    old_public_ipv4: old_ipv4,
                    new_public_ipv4: new_ipv4,
                    old_ipv6_addresses: ctx.instance.ipv6_addresses.clone(),
                    new_ipv6_addresses: new_ipv6s.clone(),
                    change_reason,
                    ip_changed,
                    observed_at: eval_now,
                },
                eval_now,
            )
            .await?;

        self.emit_audit(
            principal,
            &ctx.instance,
            request_id,
            Some(job_id),
            req.policy_id.map(|p| p.0),
            "ip_rotation.ip_evaluated",
            Some(json!({ "public_ipv4": old_ipv4 })),
            Some(json!({
                "run_id": run_id,
                "new_public_ipv4": new_ipv4,
                "ip_changed": ip_changed,
                "ip_unchanged": ip_unchanged,
                "repeated_recent_ip": repeated_recent_ip,
            })),
            AuditOutcome::Succeeded,
            None,
        )
        .await;

        // IP-06 / IP-07: Sync linked D10 DNS bindings
        self.repo
            .update_rotation_run_phase_worker(
                run_id,
                &UpdateIpRotationRunInput {
                    phase: IpRotationPhase::DnsSync,
                    new_public_ipv4: Some(new_ipv4),
                    ip_changed: Some(ip_changed),
                    ..UpdateIpRotationRunInput::default()
                },
            )
            .await?;

        let (dns_results, any_dns_failed) = self
            .sync_linked_dns_bindings(ctx.instance.id, new_ipv4, &new_ipv6s, eval_now, false)
            .await?;

        let done_now = self.clock.now_utc();
        let (final_phase, dns_sync_status, finished_at, err_msg) = if dns_results.is_empty() {
            (
                IpRotationPhase::Completed,
                "none".to_string(),
                Some(done_now),
                None,
            )
        } else if any_dns_failed {
            let failed_fqdns: Vec<String> = dns_results
                .iter()
                .filter(|r| !r.synced)
                .map(|r| {
                    format!(
                        "{}: {}",
                        r.fqdn,
                        r.message.as_deref().unwrap_or("dns sync failed")
                    )
                })
                .collect();
            (
                IpRotationPhase::DnsSync,
                "degraded_pending_retry".to_string(),
                None,
                Some(failed_fqdns.join("; ")),
            )
        } else {
            (
                IpRotationPhase::Completed,
                "synced".to_string(),
                Some(done_now),
                None,
            )
        };

        self.repo
            .update_rotation_run_phase_worker(
                run_id,
                &UpdateIpRotationRunInput {
                    phase: final_phase,
                    new_public_ipv4: Some(new_ipv4),
                    ip_changed: Some(ip_changed),
                    dns_sync_status: Some(Some(dns_sync_status.clone())),
                    finished_at: Some(finished_at),
                    error_message: Some(err_msg.clone()),
                },
            )
            .await?;

        let job_status = "succeeded";
        let step_name = if any_dns_failed {
            "dns_sync_pending_retry"
        } else {
            "completed"
        };

        self.repo
            .checkpoint_rotation_job_worker(
                job_id,
                job_status,
                step_name,
                true,
                &json!({
                    "phase": if any_dns_failed { "dns_sync_failed_retrying" } else { "completed" },
                    "old_public_ipv4": old_ipv4,
                    "new_public_ipv4": new_ipv4,
                    "ip_changed": ip_changed,
                    "repeated_recent_ip": repeated_recent_ip,
                    "dns_sync_status": dns_sync_status,
                    "start_operation_id": start_op_id
                }),
                start_op_id,
                if any_dns_failed {
                    Some("DNS_SYNC_DEGRADED")
                } else {
                    None
                },
                err_msg.as_deref(),
                Some(done_now),
            )
            .await?;

        let audit_action = if any_dns_failed {
            "ip_rotation.dns_sync_failed"
        } else {
            "ip_rotation.completed"
        };
        self.emit_audit(
            principal,
            &ctx.instance,
            request_id,
            Some(job_id),
            req.policy_id.map(|p| p.0),
            audit_action,
            Some(json!({ "public_ipv4": old_ipv4 })),
            Some(json!({
                "run_id": run_id,
                "new_public_ipv4": new_ipv4,
                "ip_changed": ip_changed,
                "repeated_recent_ip": repeated_recent_ip,
                "dns_sync_status": dns_sync_status,
            })),
            if any_dns_failed {
                AuditOutcome::Failed
            } else {
                AuditOutcome::Succeeded
            },
            if any_dns_failed {
                Some("DNS_SYNC_DEGRADED")
            } else {
                None
            },
        )
        .await;

        Ok(IpRotationOutcome {
            run_id,
            job_id,
            instance_id: ctx.instance.id,
            phase: final_phase,
            old_public_ipv4: old_ipv4,
            new_public_ipv4: new_ipv4,
            new_ipv6_addresses: new_ipv6s,
            ip_changed,
            ip_unchanged,
            repeated_recent_ip,
            dns_sync_status,
            dns_results,
            paused_reason: None,
            reconciled_after_timeout,
        })
    }

    /// `IP-08` DNS-only retry: retries failed/degraded DNS bindings for `instance_id`
    /// using the instance's current DB IPv4/IPv6 without calling `StopInstance` or `StartInstance`.
    pub async fn retry_pending_dns_sync(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        request_id: RequestId,
    ) -> CoreResult<Vec<DnsBindingRotationResult>> {
        let now = self.clock.now_utc();
        authorize_principal_active(principal, None, now)?;

        let ctx = self
            .repo
            .load_rotation_preflight_context_worker(instance_id, now)
            .await?
            .ok_or_else(not_found_no_oracle)?;

        if !principal.role.is_super_admin() {
            if ctx.instance.tenant_user_id != Some(principal.user_id) {
                return Err(not_found_no_oracle());
            }
            let grant = self
                .c02_repo
                .find_active_grant(principal, principal.user_id, ctx.instance.cloud_account_id)
                .await?;
            let res_ctx = instance_to_resource_authz_ctx(&ctx.instance);
            let pstate = PrincipalAuthzState {
                principal: principal.clone(),
                expires_at: None,
            };
            authorize_resource_action(
                &pstate,
                grant.as_ref(),
                Some(&res_ctx),
                AuthzAction::RotateIp,
                now,
            )?;
        }

        let (results, any_failed) = self
            .sync_linked_dns_bindings(
                instance_id,
                ctx.instance.public_ipv4,
                &ctx.instance.ipv6_addresses,
                now,
                true,
            )
            .await?;

        if let Some(pending_run) = self
            .repo
            .find_latest_pending_dns_run_worker(instance_id)
            .await?
        {
            if !any_failed {
                let _ = self
                    .repo
                    .update_rotation_run_phase_worker(
                        pending_run.id,
                        &UpdateIpRotationRunInput {
                            phase: IpRotationPhase::Completed,
                            dns_sync_status: Some(Some("synced".to_string())),
                            finished_at: Some(Some(now)),
                            error_message: Some(None),
                            ..UpdateIpRotationRunInput::default()
                        },
                    )
                    .await;
            } else {
                let failed_msg: String = results
                    .iter()
                    .filter(|r| !r.synced)
                    .map(|r| {
                        format!(
                            "{}: {}",
                            r.fqdn,
                            r.message.as_deref().unwrap_or("dns sync failed")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                let _ = self
                    .repo
                    .update_rotation_run_phase_worker(
                        pending_run.id,
                        &UpdateIpRotationRunInput {
                            phase: IpRotationPhase::DnsSync,
                            dns_sync_status: Some(Some("degraded_pending_retry".to_string())),
                            error_message: Some(Some(failed_msg)),
                            ..UpdateIpRotationRunInput::default()
                        },
                    )
                    .await;
            }
        }

        self.emit_audit(
            principal,
            &ctx.instance,
            &request_id,
            None,
            None,
            if any_failed {
                "ip_rotation.dns_sync_failed"
            } else {
                "ip_rotation.dns_sync_recovered"
            },
            None,
            Some(json!({ "dns_results": results })),
            if any_failed {
                AuditOutcome::Failed
            } else {
                AuditOutcome::Succeeded
            },
            if any_failed {
                Some("DNS_SYNC_DEGRADED")
            } else {
                None
            },
        )
        .await;

        Ok(results)
    }

    /// Trigger all due enabled `ip_rotation_policies` whose `next_run_at <= now`.
    pub async fn run_due_scheduled_rotations(
        &self,
        limit: u32,
        request_id: RequestId,
    ) -> CoreResult<Vec<IpRotationOutcome>> {
        let now = self.clock.now_utc();
        let due = self.repo.list_due_policies_worker(now, limit).await?;
        let mut outcomes = Vec::new();

        for policy in due {
            let next_run = compute_policy_next_run(&policy.to_entity(), now)?;
            let system_principal = AuthPrincipal {
                user_id: policy.tenant_user_id,
                external_id: policy.tenant_user_id.0,
                username: "scheduler".to_string(),
                role: cp_core::Role::Member,
                status: UserStatus::Active,
                token_version: 1,
                identity_type: AuthIdentityType::Scheduler,
                session_id: None,
                api_token_id: None,
                scopes: vec!["*".to_string()],
                iana_timezone: policy.iana_timezone.clone(),
                mfa_verified: true,
                last_reauth_at: None,
            };

            let req = IpRotationRequest {
                instance_id: policy.instance_id,
                expected_generation: Some(policy.resource_generation),
                trigger: RotationTriggerKind::Scheduled,
                reason: format!("scheduled_policy:{}", policy.id.0),
                job_id: None,
                policy_id: Some(policy.id),
                override_cooldown_seconds: None,
            };

            match self
                .rotate_instance(&system_principal, req, request_id.clone())
                .await
            {
                Ok(outcome) => {
                    let _ = self
                        .repo
                        .update_policy_schedule_after_run_worker(
                            policy.id,
                            next_run,
                            Some(self.clock.now_utc()),
                        )
                        .await;
                    outcomes.push(outcome);
                }
                Err(_) => {
                    // Advance next_run_at on preflight skip (e.g. outside maintenance window or locked)
                    // so scheduler does not hot-loop on the same due timestamp.
                    let _ = self
                        .repo
                        .update_policy_schedule_after_run_worker(policy.id, next_run, None)
                        .await;
                }
            }
        }

        Ok(outcomes)
    }

    /// Execute the next eligible item in an `ip_rotation_batches` sequential batch (`JOB-03`).
    pub async fn run_next_batch_item(
        &self,
        principal: &AuthPrincipal,
        batch_id: IpRotationBatchId,
        request_id: RequestId,
    ) -> CoreResult<Option<BatchItemExecutionResult>> {
        let now = self.clock.now_utc();
        let Some((_batch, item)) = self
            .repo
            .claim_next_batch_item_worker(batch_id, now)
            .await?
        else {
            return Ok(None);
        };

        let req = IpRotationRequest {
            instance_id: item.instance_id,
            expected_generation: Some(item.resource_generation),
            trigger: RotationTriggerKind::Manual,
            reason: format!("batch:{}:seq:{}", batch_id.0, item.sequence_no),
            job_id: None,
            policy_id: None,
            override_cooldown_seconds: None,
        };

        let rot_res = self.rotate_instance(principal, req, request_id).await;
        let finish_now = self.clock.now_utc();

        match rot_res {
            Ok(outcome) => {
                if outcome.phase == IpRotationPhase::PausedForLock {
                    let msg = outcome
                        .paused_reason
                        .clone()
                        .unwrap_or_else(|| "paused_for_lock".to_string());
                    self.repo
                        .finish_batch_item_worker(
                            batch_id,
                            item.id,
                            IpRotationBatchItemStatus::Failed,
                            Some(outcome.job_id),
                            Some(&msg),
                            finish_now,
                        )
                        .await?;
                    Ok(Some(BatchItemExecutionResult {
                        batch_id,
                        item_id: item.id,
                        sequence_no: item.sequence_no,
                        instance_id: item.instance_id,
                        status: IpRotationBatchItemStatus::Failed,
                        outcome: Some(outcome),
                        error: Some(msg),
                    }))
                } else {
                    self.repo
                        .finish_batch_item_worker(
                            batch_id,
                            item.id,
                            IpRotationBatchItemStatus::Succeeded,
                            Some(outcome.job_id),
                            None,
                            finish_now,
                        )
                        .await?;
                    Ok(Some(BatchItemExecutionResult {
                        batch_id,
                        item_id: item.id,
                        sequence_no: item.sequence_no,
                        instance_id: item.instance_id,
                        status: IpRotationBatchItemStatus::Succeeded,
                        outcome: Some(outcome),
                        error: None,
                    }))
                }
            }
            Err(err) => {
                self.repo
                    .finish_batch_item_worker(
                        batch_id,
                        item.id,
                        IpRotationBatchItemStatus::Failed,
                        None,
                        Some(&err.message),
                        finish_now,
                    )
                    .await?;
                Ok(Some(BatchItemExecutionResult {
                    batch_id,
                    item_id: item.id,
                    sequence_no: item.sequence_no,
                    instance_id: item.instance_id,
                    status: IpRotationBatchItemStatus::Failed,
                    outcome: None,
                    error: Some(err.message),
                }))
            }
        }
    }

    /// Execute all currently ready items in an `ip_rotation_batches` batch sequentially (`JOB-03`).
    pub async fn execute_rotation_batch(
        &self,
        principal: &AuthPrincipal,
        batch_id: IpRotationBatchId,
        request_id: RequestId,
    ) -> CoreResult<(IpRotationBatchRecord, Vec<IpRotationBatchItemRecord>)> {
        let (batch, _) = self
            .repo
            .get_rotation_batch_worker(batch_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "ip_rotation_batch not found"))?;

        let max_steps = usize::try_from(batch.total_items)
            .unwrap_or(0)
            .saturating_add(1);
        for _ in 0..max_steps {
            if self
                .run_next_batch_item(principal, batch_id, request_id.clone())
                .await?
                .is_none()
            {
                break;
            }
        }

        self.repo
            .get_rotation_batch_worker(batch_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "ip_rotation_batch not found"))
    }

    async fn sync_linked_dns_bindings(
        &self,
        instance_id: InstanceId,
        new_ipv4: Option<IpAddr>,
        new_ipv6s: &[IpAddr],
        now: DateTime<Utc>,
        only_degraded_or_pending: bool,
    ) -> CoreResult<(Vec<DnsBindingRotationResult>, bool)> {
        let linked = self
            .repo
            .list_linked_dns_bindings_worker(instance_id)
            .await?;
        let mut results = Vec::new();
        let mut any_failed = false;

        for item in linked {
            if only_degraded_or_pending
                && item.binding.status == DnsBindingStatus::Synced
                && item.binding.last_error.is_none()
            {
                continue;
            }

            let res = self
                .reconcile_single_linked_binding(&item, new_ipv4, new_ipv6s, now)
                .await;

            match res {
                Ok(outcome) => {
                    let synced = outcome.binding_status == DnsBindingStatus::Synced;
                    if !synced {
                        any_failed = true;
                    }
                    results.push(DnsBindingRotationResult {
                        binding_id: item.binding.id,
                        fqdn: item.binding.fqdn.clone(),
                        synced,
                        status: outcome.binding_status,
                        pending_retry: !synced,
                        message: outcome.last_error,
                    });
                }
                Err(err) => {
                    any_failed = true;
                    let a_st = match item.binding.record_mode {
                        DnsRecordMode::AOnly | DnsRecordMode::Dualstack => Some("failed"),
                        DnsRecordMode::AaaaOnly => None,
                    };
                    let aaaa_st = match item.binding.record_mode {
                        DnsRecordMode::AaaaOnly | DnsRecordMode::Dualstack => Some("failed"),
                        DnsRecordMode::AOnly => None,
                    };
                    let _ = self
                        .repo
                        .mark_dns_binding_pending_retry_worker(
                            item.binding.id,
                            a_st,
                            aaaa_st,
                            &err.message,
                        )
                        .await;
                    results.push(DnsBindingRotationResult {
                        binding_id: item.binding.id,
                        fqdn: item.binding.fqdn.clone(),
                        synced: false,
                        status: DnsBindingStatus::PartialFailure,
                        pending_retry: true,
                        message: Some(err.message),
                    });
                }
            }
        }

        Ok((results, any_failed))
    }

    async fn reconcile_single_linked_binding(
        &self,
        item: &LinkedDnsBindingForRotation,
        new_ipv4: Option<IpAddr>,
        new_ipv6s: &[IpAddr],
        now: DateTime<Utc>,
    ) -> CoreResult<ReconcileBindingOutcome> {
        let policy = ZoneGrantPolicy {
            zone_name: item.binding.zone_name.clone(),
            zone_enabled: item.zone_enabled,
            zone_allowed_suffixes: item.zone_allowed_suffixes.clone(),
            zone_max_records: item.zone_max_records,
            grant_status: item.grant.status,
            grant_allowed_suffixes: item.grant.allowed_subdomain_suffixes.clone(),
            grant_max_records: item.grant.max_records,
            allowed_operations: item.grant.allowed_operations.clone(),
        };
        verify_zone_grant(&policy, &item.binding.fqdn, DnsOperation::Update, 0, 0)?;

        let provider = self
            .resolve_dns_provider(item.binding.dns_provider_id)
            .await?;
        let expectations = to_managed_expectations(&item.managed_records);

        let outcome = self
            .dns_orchestrator
            .reconcile_binding(
                provider.as_ref(),
                &ReconcileBindingRequest {
                    zone: item.binding.zone_name.clone(),
                    fqdn: item.binding.fqdn.clone(),
                    record_mode: item.binding.record_mode,
                    ttl: item.binding.ttl,
                    proxied: item.binding.proxied,
                    ipv4: new_ipv4,
                    ipv6_addresses: new_ipv6s.to_vec(),
                    managed_records: expectations,
                    expected_version: None,
                    dualstack_policy: self.config.dns_dualstack_policy,
                    rollback_on_partial_failure: false,
                    conflict_resolution: ConflictResolutionMode::StrictReject,
                    preserve_shared_recordset: true,
                    retry_policy: self.config.dns_retry_policy,
                },
            )
            .await?;

        let mut managed_upserts = Vec::new();
        if let Some(ref a) = outcome.a_outcome {
            let exp = a
                .expected_values
                .first()
                .and_then(|s| s.parse::<IpAddr>().ok());
            let known = if a.status == DnsSyncState::Synced {
                a.remote_values
                    .first()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .or(exp)
            } else {
                None
            };
            managed_upserts.push(UpsertManagedRecordInput {
                dns_binding_id: item.binding.id,
                tenant_user_id: item.binding.tenant_user_id,
                record_type: DnsRecordType::A,
                fqdn: item.binding.fqdn.clone(),
                provider_record_id: a.provider_record_id.clone(),
                member_key: "primary".to_string(),
                expected_value: exp,
                last_known_value: known,
                is_managed: true,
                sync_state: a.status,
                last_readback_at: if a.api_readback_ok { Some(now) } else { None },
            });
        }
        if let Some(ref a6) = outcome.aaaa_outcome {
            let exp = a6
                .expected_values
                .first()
                .and_then(|s| s.parse::<IpAddr>().ok());
            let known = if a6.status == DnsSyncState::Synced {
                a6.remote_values
                    .first()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .or(exp)
            } else {
                None
            };
            managed_upserts.push(UpsertManagedRecordInput {
                dns_binding_id: item.binding.id,
                tenant_user_id: item.binding.tenant_user_id,
                record_type: DnsRecordType::AAAA,
                fqdn: item.binding.fqdn.clone(),
                provider_record_id: a6.provider_record_id.clone(),
                member_key: "primary".to_string(),
                expected_value: exp,
                last_known_value: known,
                is_managed: true,
                sync_state: a6.status,
                last_readback_at: if a6.api_readback_ok { Some(now) } else { None },
            });
        }

        let a_db = outcome.a_outcome.as_ref().map(|o| sync_state_col(o.status));
        let aaaa_db = outcome
            .aaaa_outcome
            .as_ref()
            .map(|o| sync_state_col(o.status));
        let readback_at = if outcome
            .a_outcome
            .as_ref()
            .is_some_and(|o| o.api_readback_ok)
            || outcome
                .aaaa_outcome
                .as_ref()
                .is_some_and(|o| o.api_readback_ok)
        {
            Some(now)
        } else {
            None
        };
        let propagated_at = if outcome.propagation_status == DnsPropagationStatus::Verified {
            Some(now)
        } else {
            None
        };

        self.repo
            .persist_dns_binding_sync_worker(
                item.binding.id,
                &DnsBindingSyncStateUpdate {
                    status: outcome.binding_status,
                    last_a_status: a_db.map(ToString::to_string),
                    last_aaaa_status: aaaa_db.map(ToString::to_string),
                    last_api_readback_at: readback_at,
                    last_dns_propagated_at: propagated_at,
                    conflict_diff: outcome.conflict_diff.clone(),
                    last_error: outcome.last_error.clone(),
                },
                &managed_upserts,
            )
            .await?;

        Ok(outcome)
    }

    async fn resolve_dns_provider(
        &self,
        provider_id: DnsProviderId,
    ) -> CoreResult<Arc<dyn DnsProvider>> {
        if let Ok(p) = self.dns_orchestrator.resolve_provider(provider_id).await {
            return Ok(p);
        }
        if let Some(ref reg) = self.dns_registry {
            if let Ok(p) = reg.resolve_provider(provider_id).await {
                return Ok(p);
            }
        }
        if let (Some(ref d10), Some(ref cipher)) = (&self.d10_repo, &self.dns_cipher) {
            if let Some(secret_rec) = d10.get_provider_with_secrets_worker(provider_id).await? {
                if let Some(factory) = self.dns_factories.get(&secret_rec.provider.provider_type) {
                    let plaintext =
                        cipher.decrypt(DNS_SECRET_AAD, &secret_rec.encrypted_secrets)?;
                    let creds: std::collections::BTreeMap<String, String> =
                        serde_json::from_slice(&plaintext).map_err(|_| {
                            CoreError::new(
                                ErrorCode::EncryptionError,
                                "failed to deserialize decrypted DNS provider credentials",
                            )
                        })?;
                    return factory
                        .build_provider(
                            secret_rec.provider.endpoint_url.as_deref(),
                            &secret_rec.provider.config_json,
                            &creds,
                        )
                        .await;
                }
            }
        }
        Err(CoreError::new(
            ErrorCode::NotFound,
            format!(
                "no runtime DNS provider registered for provider {}",
                provider_id.0
            ),
        ))
    }

    pub fn validate_preflight_context(
        &self,
        ctx: &RotationPreflightContext,
        expected_generation: Option<i64>,
        trigger: RotationTriggerKind,
        override_cooldown_seconds: Option<i32>,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let ent = &ctx.instance;
        if ctx.deleted_at.is_some() || ent.lifecycle_state == InstanceLifecycleState::Deleted {
            return Err(not_found_no_oracle());
        }
        if ent.ownership_status != OwnershipStatus::Assigned
            || ent.monitoring_excluded
            || ent.lifecycle_state != InstanceLifecycleState::Active
        {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "instance cannot rotate IP in lifecycle {:?} / ownership {:?}",
                    ent.lifecycle_state, ent.ownership_status
                ),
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

        if !ctx.account_enabled {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cloud account is disabled",
            ));
        }
        if !ctx.credential_active {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "cloud account credential binding is disabled or revoked",
            ));
        }
        if let Some(status) = ctx.owner_user_status {
            if status != UserStatus::Active {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "instance owner user account is disabled or locked",
                ));
            }
        }
        if ctx.owner_expires_at.is_some_and(|exp| exp <= now) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "instance owner user account has expired",
            ));
        }

        if ctx.has_unknown_job {
            return Err(CoreError::new(
                ErrorCode::UnknownOutcome,
                "instance has a pending unknown_outcome or waiting_verification job",
            ));
        }

        // 422 Blockers: static IPv4 attached & IPv6-only
        if ent.is_static_ip {
            return Err(validation_err_with_code(
                "is_static_ip",
                "STATIC_IP_ATTACHED",
                "IP rotation is blocked: instance has a static IPv4 address attached",
            ));
        }
        if ent.ip_address_type == IpAddressType::Ipv6 {
            return Err(validation_err_with_code(
                "ip_address_type",
                "IPV6_ONLY_UNSUPPORTED",
                "IP rotation is blocked: IPv6-only instances have no dynamic public IPv4 address",
            ));
        }

        // 409 Non-running blocker
        if ent.power_state != InstancePowerState::Running {
            return Err(conflict_err_with_code(
                "power_state",
                "INSTANCE_NOT_RUNNING",
                format!(
                    "IP rotation requires a running instance (current state: {:?})",
                    ent.power_state
                ),
            ));
        }

        if ent.public_ipv4.is_none() {
            return Err(validation_err_with_code(
                "public_ipv4",
                "IPV6_ONLY_UNSUPPORTED",
                "IP rotation is blocked: running instance has no dynamic public IPv4 address",
            ));
        }

        // 409 Tier 1-3 Lock blockers: BreakerLock, manual_stop, MaintenanceLock
        if ent.circuit_breaker_locked || ctx.has_active_breaker_lock {
            return Err(conflict_err_with_code(
                "circuit_breaker_locked",
                "BREAKER_LOCKED",
                "IP rotation is blocked by active traffic circuit breaker lock",
            ));
        }
        let inline_manual_lock_active =
            ent.manual_lock && ent.manual_lock_expires_at.is_none_or(|exp| exp > now);
        if ctx.has_active_manual_stop_lock || inline_manual_lock_active {
            return Err(conflict_err_with_code(
                "manual_stop_lock",
                "MANUAL_STOP_LOCKED",
                "IP rotation is blocked by active manual stop lock",
            ));
        }
        if ctx.has_active_maintenance_lock {
            return Err(conflict_err_with_code(
                "maintenance_lock",
                "MAINTENANCE_LOCKED",
                "IP rotation is blocked by active maintenance lock",
            ));
        }

        // 409 Cooldown / minimum interval
        let effective_cooldown = override_cooldown_seconds
            .or_else(|| ctx.policy.as_ref().map(|p| p.cooldown_seconds))
            .or(self.config.default_cooldown_seconds)
            .unwrap_or(0);
        if effective_cooldown > 0 {
            if let Some(last_at) = ctx.last_rotated_at {
                let elapsed = (now - last_at).num_seconds();
                if elapsed < i64::from(effective_cooldown) {
                    let remaining = i64::from(effective_cooldown) - elapsed;
                    return Err(conflict_err_with_code(
                        "cooldown_seconds",
                        "COOLDOWN_ACTIVE",
                        format!(
                            "IP rotation cooldown active: {remaining}s remaining before next rotation"
                        ),
                    ));
                }
            }
        }

        // 409 Daily limit (policy + user quota)
        if let Some(ref policy) = ctx.policy {
            if ctx.rotations_today_utc >= i64::from(policy.daily_limit) {
                return Err(quota_err_with_code(
                    "daily_limit",
                    "DAILY_LIMIT_EXCEEDED",
                    format!(
                        "instance daily IP rotation limit ({}) reached",
                        policy.daily_limit
                    ),
                ));
            }
            if trigger == RotationTriggerKind::Scheduled {
                if let (Some(mw_start), Some(mw_end)) = (
                    policy.maintenance_window_start,
                    policy.maintenance_window_end,
                ) {
                    let tz = validate_iana_timezone(&policy.iana_timezone)?;
                    if !is_within_maintenance_window(mw_start, mw_end, tz, now) {
                        return Err(conflict_err_with_code(
                            "maintenance_window",
                            "OUTSIDE_MAINTENANCE_WINDOW",
                            "scheduled IP rotation is outside policy maintenance window",
                        ));
                    }
                }
            }
        }
        if let Some(user_lim) = ctx.user_daily_rotations_limit {
            if ctx.user_daily_rotations_used >= user_lim {
                return Err(quota_err_with_code(
                    "daily_ip_rotations",
                    "DAILY_LIMIT_EXCEEDED",
                    format!("user daily IP rotation quota ({user_lim}) reached"),
                ));
            }
        }

        // 409 Per-account/region concurrency cap
        if ctx.active_account_region_rotations >= self.config.max_concurrent_per_account_region {
            return Err(conflict_err_with_code(
                "concurrency_limit",
                "CONCURRENCY_LIMIT_REACHED",
                format!(
                    "per-account/region IP rotation concurrency limit ({}) reached for {}/{}",
                    self.config.max_concurrent_per_account_region, ent.aws_account_id, ent.region
                ),
            ));
        }

        Ok(())
    }

    fn check_midflight_start_blockers(
        &self,
        ctx: &RotationPreflightContext,
        principal: &AuthPrincipal,
        trigger: RotationTriggerKind,
        now: DateTime<Utc>,
    ) -> Option<String> {
        let ent = &ctx.instance;
        if ctx.deleted_at.is_some()
            || ent.lifecycle_state != InstanceLifecycleState::Active
            || ent.monitoring_excluded
        {
            return Some(
                "instance lifecycle or monitoring state changed while stopped".to_string(),
            );
        }
        if !ctx.account_enabled || !ctx.credential_active {
            return Some(
                "cloud account or credential binding became inactive while stopped".to_string(),
            );
        }
        if ent.circuit_breaker_locked || ctx.has_active_breaker_lock {
            return Some("traffic circuit breaker lock tripped while stopped".to_string());
        }
        let inline_manual_lock_active =
            ent.manual_lock && ent.manual_lock_expires_at.is_none_or(|exp| exp > now);
        if ctx.has_active_manual_stop_lock || inline_manual_lock_active {
            return Some("manual_stop lock became active while stopped".to_string());
        }
        if ctx.has_active_maintenance_lock {
            return Some("maintenance lock became active while stopped".to_string());
        }
        if let Some(status) = ctx.owner_user_status {
            if status != UserStatus::Active {
                return Some("owner user account became inactive while stopped".to_string());
            }
        }
        if ctx.owner_expires_at.is_some_and(|exp| exp <= now) {
            return Some("owner user account expired while stopped".to_string());
        }
        if !principal.role.is_super_admin()
            && (!ctx.owner_grant_active
                || !ctx.owner_grant_actions.iter().any(|a| a == "rotate_ip"))
        {
            return Some("rotate_ip grant revoked while stopped".to_string());
        }
        if trigger == RotationTriggerKind::Scheduled {
            if let Some(ref pol) = ctx.policy {
                if !pol.is_enabled {
                    return Some("IP rotation policy disabled while stopped".to_string());
                }
            }
        }
        None
    }

    async fn reconcile_power_step_read_only(
        &self,
        cloud_ctx: &CloudCallContext,
        cloud_name: &str,
        op_keyword: &str,
        expected_state: InstancePowerState,
        started_at: DateTime<Utc>,
    ) -> CoreResult<Option<String>> {
        let lower_bound = started_at - ChronoDuration::seconds(5);
        let ops = self
            .lightsail
            .get_operations_for_resource(cloud_ctx, cloud_name)
            .await
            .unwrap_or_default();
        let matched_op: Option<LightsailOperationInfo> = ops
            .into_iter()
            .filter(|op| {
                op.operation_type.to_ascii_lowercase().contains(op_keyword)
                    && op.created_at >= lower_bound
            })
            .max_by_key(|op| op.created_at);

        let cloud_inst = self
            .lightsail
            .get_instance(cloud_ctx, cloud_name)
            .await
            .map_err(|_| {
                CoreError::new(
                    ErrorCode::UnknownOutcome,
                    "Cloud mutation timed out and read-only get_instance verification failed",
                )
            })?
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::UnknownOutcome,
                    "Cloud mutation timed out and instance was not found",
                )
            })?;

        if cloud_inst.state == expected_state {
            return Ok(matched_op.map(|o| o.id));
        }

        if let Some(op) = matched_op {
            if op.status.eq_ignore_ascii_case("failed") {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!(
                        "Lightsail {op_keyword} operation failed: {}",
                        op.error_details
                            .unwrap_or_else(|| "operation failed".to_string())
                    ),
                ));
            }
        }

        Err(CoreError::new(
            ErrorCode::UnknownOutcome,
            format!(
                "Lightsail {op_keyword} timed out and instance state is {:?}; manual verification required",
                cloud_inst.state
            ),
        ))
    }

    async fn fail_run(&self, run_id: Uuid, job_id: JobId, err: &CoreError, now: DateTime<Utc>) {
        let _ = self
            .repo
            .update_rotation_run_phase_worker(
                run_id,
                &UpdateIpRotationRunInput {
                    phase: IpRotationPhase::Failed,
                    finished_at: Some(Some(now)),
                    error_message: Some(Some(err.message.clone())),
                    ..UpdateIpRotationRunInput::default()
                },
            )
            .await;
        let _ = self
            .repo
            .checkpoint_rotation_job_worker(
                job_id,
                "failed",
                "failed",
                true,
                &json!({ "phase": "failed", "error": err.message }),
                None,
                Some(err.code.as_str()),
                Some(&err.message),
                Some(now),
            )
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn emit_audit(
        &self,
        principal: &AuthPrincipal,
        instance: &InstanceEntity,
        request_id: &RequestId,
        job_id: Option<JobId>,
        policy_id: Option<Uuid>,
        action: &str,
        before_state: Option<Value>,
        after_state: Option<Value>,
        outcome: AuditOutcome,
        error_code: Option<&str>,
    ) {
        let entry_point = match principal.identity_type {
            AuthIdentityType::ApiToken => AuditEntryPoint::ApiToken,
            AuthIdentityType::Cli => AuditEntryPoint::Cli,
            AuthIdentityType::Scheduler => AuditEntryPoint::Scheduler,
            AuthIdentityType::System => AuditEntryPoint::Worker,
            AuthIdentityType::Session => AuditEntryPoint::Ui,
        };
        let _ = self
            .repo
            .append_audit_worker(&AuditLogEntry {
                occurred_at: self.clock.now_utc(),
                actor_user_id: Some(principal.user_id),
                beneficiary_user_id: instance.tenant_user_id,
                auth_identity_type: principal.identity_type,
                source_ip: None,
                entry_point,
                cloud_account_id: Some(instance.cloud_account_id),
                region: Some(instance.region.clone()),
                instance_id: Some(instance.id),
                resource_generation: Some(instance.resource_generation),
                action: action.to_string(),
                policy_id,
                threshold_evidence: None,
                before_state,
                after_state,
                request_id: Some(request_id.0.clone()),
                aws_request_id: None,
                job_id,
                attempt_count: 1,
                duration_ms: None,
                outcome,
                error_code: error_code.map(ToString::to_string),
            })
            .await;
    }
}

/// Validate IP rotation policy configuration fields and return parsed timezone + maintenance window.
pub fn validate_policy_spec(
    spec: &PolicyScheduleSpec,
) -> CoreResult<(Tz, Option<(NaiveTime, NaiveTime)>)> {
    let tz = validate_iana_timezone(&spec.iana_timezone)?;
    if spec.cooldown_seconds < 0 {
        return Err(
            CoreError::new(ErrorCode::ValidationError, "cooldown_seconds must be >= 0")
                .with_detail("cooldown_seconds", "must be >= 0"),
        );
    }
    if spec.daily_limit < 1 {
        return Err(
            CoreError::new(ErrorCode::ValidationError, "daily_limit must be >= 1")
                .with_detail("daily_limit", "must be >= 1"),
        );
    }
    match spec.interval_mode {
        IpRotationMode::EveryNHours => {
            if spec.interval_hours.is_none_or(|h| h < 1) {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "interval_mode 'every_n_hours' requires every_n_hours >= 1",
                )
                .with_detail("every_n_hours", "must be >= 1"));
            }
        }
        IpRotationMode::Daily => {
            if let Some(dow) = spec.day_of_week {
                if !(0..=6).contains(&dow) {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "day_of_week must be in 0..=6",
                    ));
                }
            }
        }
        IpRotationMode::Weekly => {
            if let Some(dow) = spec.day_of_week {
                if !(0..=6).contains(&dow) {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "day_of_week must be in 0..=6",
                    ));
                }
            }
        }
        IpRotationMode::Cron => {
            let expr = spec
                .cron_expr
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "interval_mode 'cron' requires cron_expr",
                    )
                    .with_detail("cron_expr", "required for cron mode")
                })?;
            validate_cron_expr(expr)?;
        }
    }

    let mw = match (spec.maintenance_window_start, spec.maintenance_window_end) {
        (Some(s), Some(e)) => Some((s, e)),
        (None, None) => None,
        _ => {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "maintenance_window must include both start and end times (e.g. '02:00-04:00')",
            )
            .with_detail("maintenance_window", "incomplete window"));
        }
    };

    Ok((tz, mw))
}

/// Parse OpenAPI maintenance window string `"HH:MM-HH:MM"` into `(NaiveTime, NaiveTime)`.
pub fn parse_maintenance_window(raw: &str) -> CoreResult<(NaiveTime, NaiveTime)> {
    let trimmed = raw.trim();
    let (lhs, rhs) = trimmed.split_once('-').ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid maintenance_window '{raw}'; expected HH:MM-HH:MM"),
        )
        .with_detail("maintenance_window", "expected HH:MM-HH:MM")
    })?;
    let start = NaiveTime::parse_from_str(lhs.trim(), "%H:%M")
        .or_else(|_| NaiveTime::parse_from_str(lhs.trim(), "%H:%M:%S"))
        .map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid maintenance_window start time '{lhs}'"),
            )
            .with_detail("maintenance_window", "invalid start time")
        })?;
    let end = NaiveTime::parse_from_str(rhs.trim(), "%H:%M")
        .or_else(|_| NaiveTime::parse_from_str(rhs.trim(), "%H:%M:%S"))
        .map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid maintenance_window end time '{rhs}'"),
            )
            .with_detail("maintenance_window", "invalid end time")
        })?;
    Ok((start, end))
}

/// Format `(NaiveTime, NaiveTime)` back to OpenAPI `"HH:MM-HH:MM"`.
#[must_use]
pub fn format_maintenance_window(
    start: Option<NaiveTime>,
    end: Option<NaiveTime>,
) -> Option<String> {
    match (start, end) {
        (Some(s), Some(e)) => Some(format!("{}-{}", s.format("%H:%M"), e.format("%H:%M"))),
        _ => None,
    }
}

/// Check whether `now_utc` falls within `[start, end]` in timezone `tz` (supporting midnight wrap-around).
#[must_use]
pub fn is_within_maintenance_window(
    start: NaiveTime,
    end: NaiveTime,
    tz: Tz,
    now_utc: DateTime<Utc>,
) -> bool {
    let local_time = now_utc.with_timezone(&tz).time();
    if start <= end {
        local_time >= start && local_time <= end
    } else {
        local_time >= start || local_time <= end
    }
}

/// Compute the next UTC run timestamp for an `IpRotationPolicyEntity` after `after_utc`.
pub fn compute_policy_next_run(
    policy: &cp_core::IpRotationPolicyEntity,
    after_utc: DateTime<Utc>,
) -> CoreResult<Option<DateTime<Utc>>> {
    if !policy.is_enabled {
        return Ok(None);
    }
    let tz = validate_iana_timezone(&policy.iana_timezone)?;

    let raw_next = match policy.interval_mode {
        IpRotationMode::EveryNHours => {
            let hours = i64::from(policy.interval_hours.unwrap_or(1).max(1));
            after_utc + ChronoDuration::hours(hours)
        }
        IpRotationMode::Daily => {
            let target_time = policy
                .time_of_day
                .or(policy.maintenance_window_start)
                .unwrap_or_else(|| NaiveTime::from_hms_opt(0, 0, 0).expect("midnight"));
            let local_now = after_utc.with_timezone(&tz);
            let mut candidate_date = local_now.date_naive();
            if local_now.time() >= target_time {
                candidate_date = candidate_date.succ_opt().unwrap_or(candidate_date);
            }
            resolve_local_time_or_advance(tz, candidate_date, target_time)
        }
        IpRotationMode::Weekly => {
            let target_time = policy
                .time_of_day
                .or(policy.maintenance_window_start)
                .unwrap_or_else(|| NaiveTime::from_hms_opt(0, 0, 0).expect("midnight"));
            let target_dow =
                u32::try_from(policy.day_of_week.unwrap_or(0).clamp(0, 6)).unwrap_or(0);
            let local_now = after_utc.with_timezone(&tz);
            let cur_dow = local_now.weekday().num_days_from_sunday();
            let mut days_ahead = (7 + i64::from(target_dow) - i64::from(cur_dow)) % 7;
            if days_ahead == 0 && local_now.time() >= target_time {
                days_ahead = 7;
            }
            let target_date = local_now.date_naive() + ChronoDuration::days(days_ahead);
            resolve_local_time_or_advance(tz, target_date, target_time)
        }
        IpRotationMode::Cron => {
            let expr = policy.cron_expr.as_deref().unwrap_or("0 * * * *");
            let cron = validate_cron_expr(expr)?;
            let (occs, _) = cron.next_occurrences_with_notes(tz, after_utc, 1);
            occs.first()
                .map(|o| o.scheduled_utc)
                .unwrap_or_else(|| after_utc + ChronoDuration::hours(1))
        }
    };

    Ok(Some(raw_next))
}

fn resolve_local_time_or_advance(
    tz: Tz,
    date: chrono::NaiveDate,
    time: NaiveTime,
) -> DateTime<Utc> {
    let ndt = date.and_time(time);
    match tz.from_local_datetime(&ndt) {
        chrono::LocalResult::Single(dt) => dt.with_timezone(&Utc),
        chrono::LocalResult::Ambiguous(first, _) => first.with_timezone(&Utc),
        chrono::LocalResult::None => {
            // DST spring-forward gap: advance 60 minutes to next valid local instant
            let shifted = ndt + ChronoDuration::minutes(60);
            match tz.from_local_datetime(&shifted) {
                chrono::LocalResult::Single(dt) => dt.with_timezone(&Utc),
                chrono::LocalResult::Ambiguous(first, _) => first.with_timezone(&Utc),
                chrono::LocalResult::None => shifted.and_utc(),
            }
        }
    }
}

fn build_cloud_call_ctx(
    ctx: &RotationPreflightContext,
    request_id: &RequestId,
) -> CloudCallContext {
    CloudCallContext {
        account_id: ctx.instance.cloud_account_id,
        aws_account_id: ctx.instance.aws_account_id.clone(),
        region: ctx.instance.region.clone(),
        credential_id: ctx
            .credential_id
            .unwrap_or_else(|| CredentialId(Uuid::nil())),
        credential_version: ctx.credential_version.unwrap_or(1),
        request_id: request_id.clone(),
    }
}

fn instance_to_resource_authz_ctx(e: &InstanceEntity) -> ResourceAuthzContext {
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

fn to_managed_expectations(rows: &[DnsManagedRecordRow]) -> Vec<ManagedRecordExpectation> {
    rows.iter()
        .map(|r| ManagedRecordExpectation {
            record_type: r.record_type,
            provider_record_id: r.provider_record_id.clone(),
            expected_value: r.expected_value,
            last_known_value: r.last_known_value,
            is_managed: r.is_managed,
        })
        .collect()
}

const fn sync_state_col(state: DnsSyncState) -> &'static str {
    match state {
        DnsSyncState::Synced => "synced",
        DnsSyncState::Pending => "pending",
        DnsSyncState::Withdrawn => "withdrawn",
        DnsSyncState::Failed | DnsSyncState::ConflictExternal => "failed",
    }
}

fn validation_err_with_code(field: &str, code: &str, message: impl Into<String>) -> CoreError {
    let mut err = CoreError::new(ErrorCode::ValidationError, message);
    err.details.push(ErrorDetail {
        field: field.to_string(),
        reason: code.to_string(),
        code: Some(code.to_string()),
    });
    err
}

fn conflict_err_with_code(field: &str, code: &str, message: impl Into<String>) -> CoreError {
    let mut err = CoreError::new(ErrorCode::ResourceConflict, message);
    err.details.push(ErrorDetail {
        field: field.to_string(),
        reason: code.to_string(),
        code: Some(code.to_string()),
    });
    err
}

fn quota_err_with_code(field: &str, code: &str, message: impl Into<String>) -> CoreError {
    let mut err = CoreError::new(ErrorCode::QuotaExceeded, message);
    err.details.push(ErrorDetail {
        field: field.to_string(),
        reason: code.to_string(),
        code: Some(code.to_string()),
    });
    err
}
