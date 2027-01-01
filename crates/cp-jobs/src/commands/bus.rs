use crate::commands::types::{
    AdminGovernanceCommand, BatchActionCommand, CommandKind, CreateInstanceCommand,
    InstanceActionCommand, OutboxNotificationSpec, ScheduledPolicyCommand, SyncCommandOutcome,
    SyncCommandSpec, TypedCommandOutcome,
};
use crate::jobs::hash_confirmation_token;
use crate::operations::ensure_mutations_allowed;
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType, AuthPrincipal,
    AwsAccountId, BatchId, Clock, CommandBus, CommandEnvelope, CommandOutcome, CoreError,
    CoreResult, Currency, ErrorCode, GrantStatus, InstanceId, InstanceLifecycleState,
    InstancePowerState, JobId, JobPriorityLane, Money, OwnershipStatus, QuotaReservationId,
    ResourceGenerationRef, ResourceKind, TriggerSource, UserAccountGrant, UserId, UserQuota,
    UserStatus,
};
use cp_db::db::{begin_rls_tx, begin_worker_tx, DbContext, DbPools};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c03::{C03Repo, InsertQuotaReservationParams, LockedReservationTx};
use cp_db::repos::c06::C06Repo;
use cp_db::repos::c07::C07Repo;
use cp_db::repos::c08::{C08Repo, EnqueueOutboxInput};
use cp_db::repos::c09::C09Repo;
use cp_db::repos::c11::UserGrantSnapshot;
use cp_domain::access::{
    authorize_api_token_action, compute_target_scope_digest_str, decode_sha256_digest_bytes,
    REAUTH_WINDOW_SECS,
};
use cp_domain::authz::{
    authorize_create, authorize_principal_active, authorize_resource_action, not_found_no_oracle,
    resolve_server_side_owner, C02AuthzService, CreateScopeRequest, PrincipalAuthzState,
    ResourceAuthzContext, RevocationBroadcaster,
};
use cp_domain::quotas::{
    check_monthly_budget_and_pause_policies, next_utc_midnight, next_utc_month_start,
    QuotaActionType, QuotaError, QuotaRejection, QuotaReservationItem, QuotaReservationService,
    QuotaViolationCode,
};
use cp_providers::aws::credentials::SystemClock;
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

/// Unified atomic PostgreSQL-backed [`CommandBus`] (`RT-01`, `JOB-01`).
///
/// Executes steps (a)..(g) in a single atomic PostgreSQL transaction with zero
/// external AWS/HTTP/SMTP calls inside the transaction boundary:
/// - (a) `system_reconciliation_state.mutations_paused` / `maintenance_mode` gate (`503`)
/// - (b) Atomic `Idempotency-Key` check & terminal replay (`409` on digest/action mismatch)
/// - (c) Mode B authorization + API token scope intersection + transfer freeze + lock checks
/// - (d) Single-use `X-Confirmation-Token` + 5-min re-auth atomic verification/consumption
/// - (e) Atomic quota reservation (`C03` rules + row lock on `user_quota_counters`)
/// - (f) Pre-redacted `audit_logs` intent record (`C07`)
/// - (g) Persistent `jobs` / `job_batches` + optional `notification_outbox` (`C08`)
#[derive(Clone)]
pub struct PgCommandBus {
    app_pool: PgPool,
    system_pool: PgPool,
    clock: Arc<dyn Clock>,
    c02_repo: C02Repo,
    c02_authz: C02AuthzService,
    c03_app_repo: C03Repo,
    c03_sys_repo: C03Repo,
    c06_repo: C06Repo,
    c09_repo: C09Repo,
}

impl std::fmt::Debug for PgCommandBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgCommandBus").finish()
    }
}

impl PgCommandBus {
    #[must_use]
    pub fn new(app_pool: PgPool, system_pool: PgPool) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let c02_repo = C02Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let c02_authz = C02AuthzService::new(c02_repo.clone(), RevocationBroadcaster::new(64));
        let c03_app_repo = C03Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let c03_sys_repo = C03Repo::new(system_pool.clone()).with_system_pool(system_pool.clone());
        let c06_repo = C06Repo::with_pools(app_pool.clone(), system_pool.clone());
        let c09_repo = C09Repo::with_system_pool(app_pool.clone(), system_pool.clone());
        Self {
            app_pool,
            system_pool,
            clock,
            c02_repo,
            c02_authz,
            c03_app_repo,
            c03_sys_repo,
            c06_repo,
            c09_repo,
        }
    }

    #[must_use]
    pub fn from_pools(pools: &DbPools) -> Self {
        Self::new(pools.app.clone(), pools.system.clone())
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn with_c09_repo(mut self, c09_repo: C09Repo) -> Self {
        self.c09_repo = c09_repo;
        self
    }

    #[must_use]
    pub fn app_pool(&self) -> &PgPool {
        &self.app_pool
    }

    #[must_use]
    pub fn system_pool(&self) -> &PgPool {
        &self.system_pool
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    #[must_use]
    pub fn c02_repo(&self) -> &C02Repo {
        &self.c02_repo
    }

    #[must_use]
    pub fn c02_authz(&self) -> &C02AuthzService {
        &self.c02_authz
    }

    #[must_use]
    pub fn c06_repo(&self) -> &C06Repo {
        &self.c06_repo
    }

    #[must_use]
    pub fn c09_repo(&self) -> &C09Repo {
        &self.c09_repo
    }

    #[must_use]
    pub fn c03_repo_for_principal(&self, principal: &AuthPrincipal) -> &C03Repo {
        if matches!(
            principal.identity_type,
            AuthIdentityType::System | AuthIdentityType::Scheduler
        ) {
            &self.c03_sys_repo
        } else {
            &self.c03_app_repo
        }
    }

    #[must_use]
    pub fn quota_service_for_principal(
        &self,
        principal: &AuthPrincipal,
    ) -> QuotaReservationService {
        QuotaReservationService::with_clock(
            self.c03_repo_for_principal(principal).clone(),
            self.clock.clone(),
        )
    }

    /// Rich typed command: create one or more Lightsail instances.
    pub async fn dispatch_create_instance(
        &self,
        cmd: CreateInstanceCommand,
    ) -> CoreResult<TypedCommandOutcome> {
        let mut payload = match cmd.extra_payload {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        payload.insert(
            "cloud_account_id".to_string(),
            json!(cmd.cloud_account_id.0),
        );
        if let Some(owner) = cmd.requested_owner_user_id {
            payload.insert("owner_user_id".to_string(), json!(owner.0));
        }
        payload.insert("region".to_string(), json!(cmd.region));
        payload.insert(
            "availability_zone".to_string(),
            json!(cmd.availability_zone),
        );
        payload.insert("bundle_id".to_string(), json!(cmd.bundle_id));
        payload.insert("blueprint_id".to_string(), json!(cmd.blueprint_id));
        payload.insert("cloud_name".to_string(), json!(cmd.cloud_name));
        payload.insert("currency".to_string(), json!(cmd.currency.as_str()));
        payload.insert("count".to_string(), json!(cmd.count.max(1)));
        if let Some(price) = cmd.unit_monthly_price {
            payload.insert(
                "unit_monthly_price_minor".to_string(),
                json!(price.amount_minor),
            );
            payload.insert("unit_monthly_price_scale".to_string(), json!(price.scale));
            payload.insert(
                "unit_monthly_price_currency".to_string(),
                json!(price.currency.as_str()),
            );
        }
        if let Some(dk) = cmd.dedupe_key {
            payload.insert("dedupe_key".to_string(), json!(dk));
        }
        payload.insert(
            "priority_lane".to_string(),
            json!(priority_lane_to_str(cmd.priority_lane)),
        );
        if let Some(notif) = cmd.notification {
            payload.insert(
                "notification".to_string(),
                serde_json::to_value(notif).map_err(map_serde_err)?,
            );
        }

        let envelope = CommandEnvelope {
            principal: cmd.principal,
            request_id: cmd.request_id,
            idempotency_key: cmd.idempotency_key,
            confirmation_token: cmd.confirmation_token,
            action: "create_instance".to_string(),
            target_resources: Vec::new(),
            payload: Value::Object(payload),
        };
        self.dispatch_internal(envelope, cmd.source_ip, TriggerSource::Api, None)
            .await
    }

    /// Rich typed command: single-instance lifecycle / lock / rotation / destroy action.
    pub async fn dispatch_instance_action(
        &self,
        cmd: InstanceActionCommand,
    ) -> CoreResult<TypedCommandOutcome> {
        let mut payload = match cmd.params {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        payload.insert("instance_id".to_string(), json!(cmd.instance_id.0));
        if let Some(arn) = cmd.expected_arn {
            payload.insert("expected_arn".to_string(), json!(arn));
        }
        if let Some(dk) = cmd.dedupe_key {
            payload.insert("dedupe_key".to_string(), json!(dk));
        }
        payload.insert(
            "priority_lane".to_string(),
            json!(priority_lane_to_str(cmd.priority_lane)),
        );
        if let Some(notif) = cmd.notification {
            payload.insert(
                "notification".to_string(),
                serde_json::to_value(notif).map_err(map_serde_err)?,
            );
        }

        let envelope = CommandEnvelope {
            principal: cmd.principal,
            request_id: cmd.request_id,
            idempotency_key: cmd.idempotency_key,
            confirmation_token: cmd.confirmation_token,
            action: cmd.action,
            target_resources: vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: cmd.instance_id.0.to_string(),
                generation: cmd.expected_generation,
            }],
            payload: Value::Object(payload),
        };
        self.dispatch_internal(envelope, cmd.source_ip, TriggerSource::Api, None)
            .await
    }

    /// Rich typed command: multi-instance atomic batch enqueue.
    pub async fn dispatch_batch_action(
        &self,
        cmd: BatchActionCommand,
    ) -> CoreResult<TypedCommandOutcome> {
        let mut payload = match cmd.params {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        payload.insert("action".to_string(), json!(cmd.action));
        payload.insert("sequential".to_string(), json!(cmd.sequential));
        let ids: Vec<Uuid> = cmd
            .targets
            .iter()
            .filter_map(|r| Uuid::parse_str(&r.resource_id).ok())
            .collect();
        payload.insert("instance_ids".to_string(), json!(ids));
        if let Some(notif) = cmd.notification {
            payload.insert(
                "notification".to_string(),
                serde_json::to_value(notif).map_err(map_serde_err)?,
            );
        }

        let envelope = CommandEnvelope {
            principal: cmd.principal,
            request_id: cmd.request_id,
            idempotency_key: cmd.idempotency_key,
            confirmation_token: cmd.confirmation_token,
            action: "batch".to_string(),
            target_resources: cmd.targets,
            payload: Value::Object(payload),
        };
        self.dispatch_internal(envelope, cmd.source_ip, TriggerSource::Api, None)
            .await
    }

    /// Rich typed command: high-risk governance/admin command.
    pub async fn dispatch_admin_command(
        &self,
        cmd: AdminGovernanceCommand,
    ) -> CoreResult<TypedCommandOutcome> {
        let mut payload = match cmd.params {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        if let Some(acc) = cmd.cloud_account_id {
            payload.insert("cloud_account_id".to_string(), json!(acc.0));
        }
        if let Some(ben) = cmd.beneficiary_user_id {
            payload.insert("beneficiary_user_id".to_string(), json!(ben.0));
        }
        if let Some(notif) = cmd.notification {
            payload.insert(
                "notification".to_string(),
                serde_json::to_value(notif).map_err(map_serde_err)?,
            );
        }

        let envelope = CommandEnvelope {
            principal: cmd.principal,
            request_id: cmd.request_id,
            idempotency_key: cmd.idempotency_key,
            confirmation_token: cmd.confirmation_token,
            action: cmd.action,
            target_resources: cmd.target_resources,
            payload: Value::Object(payload),
        };
        self.dispatch_internal(envelope, cmd.source_ip, TriggerSource::Api, None)
            .await
    }

    /// Rich typed command: scheduled/policy-driven command (verified by persisted `policy_version`).
    pub async fn dispatch_scheduled_command(
        &self,
        cmd: ScheduledPolicyCommand,
    ) -> CoreResult<TypedCommandOutcome> {
        if !matches!(
            cmd.principal.identity_type,
            AuthIdentityType::Scheduler | AuthIdentityType::System
        ) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "scheduled commands require scheduler or system identity",
            ));
        }

        let mut payload = match cmd.params {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        payload.insert("instance_id".to_string(), json!(cmd.instance_id.0));
        payload.insert("policy_id".to_string(), json!(cmd.policy_id));
        payload.insert("policy_version".to_string(), json!(cmd.policy_version));
        if let Some(gv) = cmd.expected_grant_version {
            payload.insert("expected_grant_version".to_string(), json!(gv));
        }
        payload.insert("dedupe_key".to_string(), json!(cmd.dedupe_key));
        if let Some(notif) = cmd.notification {
            payload.insert(
                "notification".to_string(),
                serde_json::to_value(notif).map_err(map_serde_err)?,
            );
        }

        let envelope = CommandEnvelope {
            principal: cmd.principal,
            request_id: cmd.request_id,
            idempotency_key: None,
            confirmation_token: None,
            action: cmd.action,
            target_resources: vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: cmd.instance_id.0.to_string(),
                generation: cmd.expected_generation,
            }],
            payload: Value::Object(payload),
        };
        self.dispatch_internal(
            envelope,
            None,
            cmd.trigger_source,
            Some((cmd.policy_id, cmd.policy_version)),
        )
        .await
    }

    pub async fn dispatch_typed(&self, cmd: CommandEnvelope) -> CoreResult<TypedCommandOutcome> {
        self.dispatch_internal(cmd, None, TriggerSource::Api, None)
            .await
    }

    /// Execute a synchronous mutating command (`C01`–`C05`, `C09`) under the unified `C12`
    /// command gate: maintenance/reconcile-only enforcement, DB actor + token_version check,
    /// API token scope check, atomic idempotency check/replay/409, and cleanup on failure.
    pub async fn execute_sync_command<T, F, Fut>(
        &self,
        spec: SyncCommandSpec,
        op: F,
    ) -> CoreResult<SyncCommandOutcome<T>>
    where
        T: serde::Serialize + Send,
        F: FnOnce() -> Fut + Send,
        Fut: std::future::Future<Output = CoreResult<(u16, T)>> + Send,
    {
        if !spec.bypass_maintenance_gate {
            if let Err(err) = ensure_mutations_allowed(&self.c09_repo).await {
                return Err(match err.code {
                    ErrorCode::ResourceConflict => {
                        CoreError::new(ErrorCode::MaintenanceMode, err.message)
                    }
                    _ => err,
                });
            }
        }

        if spec.principal.status != UserStatus::Active {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account is disabled or expired",
            ));
        }
        if !spec.allow_readonly_self_service && !spec.principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot perform mutating commands",
            ));
        }

        if spec.principal.identity_type == AuthIdentityType::ApiToken {
            if spec.accepted_api_scopes.is_empty() {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "API tokens cannot perform this session-only operation",
                ));
            }
            let has_matching = spec
                .accepted_api_scopes
                .iter()
                .any(|scope| spec.principal.has_scope(scope));
            if !has_matching {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "missing required API token scope (accepted: {})",
                        spec.accepted_api_scopes.join(", ")
                    ),
                ));
            }
        }

        let now = self.clock.now_utc();
        let mut pre_tx = begin_worker_tx(&self.system_pool).await?;
        let _actor = load_and_verify_actor_in_tx(&mut pre_tx, &spec.principal, now).await?;

        if let Some(ref idem_key) = spec.idempotency_key {
            match check_and_lock_idempotency_in_tx(
                &mut pre_tx,
                spec.principal.user_id,
                &spec.action,
                idem_key.0.trim(),
                &spec.request_digest,
                now,
            )
            .await?
            {
                IdemTxResult::ProceedNew => {}
                IdemTxResult::Replay(outcome) => {
                    pre_tx.rollback().await.ok();
                    return Ok(SyncCommandOutcome::Replayed {
                        status_code: outcome.status_code,
                        body: outcome.body,
                    });
                }
            }
        }
        pre_tx
            .commit()
            .await
            .map_err(|e| map_sqlx_db_err("commit sync command preflight", e))?;

        match op().await {
            Ok((status_code, value)) => {
                let body = serde_json::to_value(&value).map_err(map_serde_err)?;
                if spec.idempotency_key.is_some() || spec.audit_action.is_some() {
                    if let Ok(mut post_tx) = begin_worker_tx(&self.system_pool).await {
                        if let Some(ref idem_key) = spec.idempotency_key {
                            let _ = store_terminal_idempotency_in_tx(
                                &mut post_tx,
                                spec.principal.user_id,
                                &spec.action,
                                idem_key.0.trim(),
                                &spec.request_digest,
                                status_code,
                                &body,
                                None,
                                None,
                                self.clock.now_utc(),
                            )
                            .await;
                        }
                        if let Some(ref audit_action) = spec.audit_action {
                            let entry = AuditLogEntry {
                                occurred_at: self.clock.now_utc(),
                                actor_user_id: Some(spec.principal.user_id),
                                beneficiary_user_id: spec
                                    .beneficiary_user_id
                                    .or(Some(spec.principal.user_id)),
                                auth_identity_type: spec.principal.identity_type,
                                source_ip: spec.source_ip,
                                entry_point: entry_point_for_identity(spec.principal.identity_type),
                                cloud_account_id: spec.cloud_account_id,
                                region: spec.region.clone(),
                                instance_id: None,
                                resource_generation: None,
                                action: audit_action.clone(),
                                policy_id: None,
                                threshold_evidence: None,
                                before_state: None,
                                after_state: Some(json!({
                                    "status_code": status_code,
                                    "action": spec.action,
                                })),
                                request_id: Some(spec.request_id.0.clone()),
                                aws_request_id: None,
                                job_id: None,
                                attempt_count: 1,
                                duration_ms: None,
                                outcome: AuditOutcome::Succeeded,
                                error_code: None,
                            };
                            let _ = C07Repo::append_audit_in_tx(&mut post_tx, &entry).await;
                        }
                        let _ = post_tx.commit().await;
                    }
                }
                Ok(SyncCommandOutcome::Executed {
                    status_code,
                    value,
                    body,
                })
            }
            Err(err) => {
                if let Some(ref idem_key) = spec.idempotency_key {
                    if let Ok(mut abort_tx) = begin_worker_tx(&self.system_pool).await {
                        let _ = sqlx::query(
                            "DELETE FROM idempotency_keys
                             WHERE actor_user_id = $1
                               AND action_type = $2
                               AND idempotency_key = $3
                               AND status = 'in_progress'",
                        )
                        .bind(spec.principal.user_id.0)
                        .bind(&spec.action)
                        .bind(idem_key.0.trim())
                        .execute(&mut *abort_tx)
                        .await;
                        let _ = abort_tx.commit().await;
                    }
                }
                Err(err)
            }
        }
    }

    async fn dispatch_internal(
        &self,
        cmd: CommandEnvelope,
        source_ip: Option<IpAddr>,
        trigger_source: TriggerSource,
        policy_ctx: Option<(Uuid, i64)>,
    ) -> CoreResult<TypedCommandOutcome> {
        // Step (a): System reconciliation / maintenance gate -> reject 503 if paused or in maintenance.
        if let Err(err) = ensure_mutations_allowed(&self.c09_repo).await {
            return Err(match err.code {
                ErrorCode::MaintenanceMode => err,
                ErrorCode::ResourceConflict => {
                    CoreError::new(ErrorCode::MaintenanceMode, err.message)
                }
                _ => err,
            });
        }

        let now = self.clock.now_utc();
        let kind = CommandKind::parse(&cmd.action)?;

        if cmd.principal.status != UserStatus::Active {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account is disabled or expired",
            ));
        }
        if !cmd.principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "readonly users cannot perform mutating commands",
            ));
        }
        if kind.is_admin_only() && !cmd.principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role is required for this command",
            ));
        }

        if let Some(ref idem) = cmd.idempotency_key {
            let trimmed = idem.0.trim();
            if trimmed.is_empty() || trimmed.len() > 256 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "Idempotency-Key must be between 1 and 256 characters",
                ));
            }
        }

        let request_digest_bytes = compute_command_request_digest(&cmd)?;

        let notification_spec: Option<OutboxNotificationSpec> = cmd
            .payload
            .get("notification")
            .filter(|v| !v.is_null())
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()
            .map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid notification payload: {e}"),
                )
            })?;

        let batch_inner_kind = if kind == CommandKind::BatchAction {
            let inner_raw = cmd
                .payload
                .get("action")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "batch command requires payload.action",
                    )
                })?;
            let inner = CommandKind::parse(inner_raw)?;
            if inner == CommandKind::BatchAction || inner.is_admin_only() {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "unsupported batch inner action",
                ));
            }
            Some(inner)
        } else {
            None
        };

        let effective_quota_kind = match kind {
            CommandKind::BatchAction => batch_inner_kind.and_then(CommandKind::quota_action_type),
            other => other.quota_action_type(),
        };

        if let Some(quota_action) = effective_quota_kind {
            self.dispatch_with_quota_tx(
                &cmd,
                kind,
                batch_inner_kind,
                quota_action,
                &request_digest_bytes,
                notification_spec.as_ref(),
                source_ip,
                trigger_source,
                policy_ctx,
                now,
            )
            .await
        } else {
            self.dispatch_without_quota_tx(
                &cmd,
                kind,
                batch_inner_kind,
                &request_digest_bytes,
                notification_spec.as_ref(),
                source_ip,
                trigger_source,
                policy_ctx,
                now,
            )
            .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_with_quota_tx(
        &self,
        cmd: &CommandEnvelope,
        kind: CommandKind,
        batch_inner_kind: Option<CommandKind>,
        quota_action: QuotaActionType,
        request_digest_bytes: &[u8],
        notification: Option<&OutboxNotificationSpec>,
        source_ip: Option<IpAddr>,
        trigger_source: TriggerSource,
        policy_ctx: Option<(Uuid, i64)>,
        now: DateTime<Utc>,
    ) -> CoreResult<TypedCommandOutcome> {
        let requested_owner = parse_optional_uuid(&cmd.payload, "owner_user_id")?.map(UserId);
        let beneficiary = parse_optional_uuid(&cmd.payload, "beneficiary_user_id")?.map(UserId);
        let tenant_user_id =
            resolve_server_side_owner(&cmd.principal, requested_owner, beneficiary)?;

        let payload_account_id =
            parse_optional_uuid(&cmd.payload, "cloud_account_id")?.map(AccountId);
        let quota_req =
            build_quota_reservation_request(cmd, quota_action, tenant_user_id, payload_account_id)?;
        let resolved_currency = resolve_quota_request_currency(&quota_req)?;
        let c03_repo = self.c03_repo_for_principal(&cmd.principal);

        let mut ltx = c03_repo
            .begin_locked_reservation_tx(
                &cmd.principal,
                tenant_user_id,
                quota_req.cloud_account_id,
                quota_req.action_type.as_db_str(),
                &quota_req.idempotency_key,
                resolved_currency,
                now,
            )
            .await?;

        let result = self
            .run_pipeline_inside_locked_tx(
                &mut ltx,
                cmd,
                kind,
                batch_inner_kind,
                request_digest_bytes,
                notification,
                source_ip,
                trigger_source,
                policy_ctx,
                now,
                &quota_req,
            )
            .await;

        match result {
            Ok(PipelineOutcome::Replayed(outcome)) => {
                ltx.tx.rollback().await.ok();
                Ok(outcome)
            }
            Ok(PipelineOutcome::Committed(outcome)) => {
                ltx.tx
                    .commit()
                    .await
                    .map_err(|e| map_sqlx_db_err("commit command transaction", e))?;
                Ok(outcome)
            }
            Err(err) => {
                ltx.tx.rollback().await.ok();
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_without_quota_tx(
        &self,
        cmd: &CommandEnvelope,
        kind: CommandKind,
        batch_inner_kind: Option<CommandKind>,
        request_digest_bytes: &[u8],
        notification: Option<&OutboxNotificationSpec>,
        source_ip: Option<IpAddr>,
        trigger_source: TriggerSource,
        policy_ctx: Option<(Uuid, i64)>,
        now: DateTime<Utc>,
    ) -> CoreResult<TypedCommandOutcome> {
        let mut tx = if matches!(
            cmd.principal.identity_type,
            AuthIdentityType::System | AuthIdentityType::Scheduler
        ) {
            begin_worker_tx(&self.system_pool).await?
        } else {
            begin_rls_tx(&self.app_pool, DbContext::for_principal(&cmd.principal)).await?
        };

        let result = self
            .run_pipeline_inside_tx(
                &mut tx,
                cmd,
                kind,
                batch_inner_kind,
                request_digest_bytes,
                notification,
                source_ip,
                trigger_source,
                policy_ctx,
                now,
            )
            .await;

        match result {
            Ok(PipelineOutcome::Replayed(outcome)) => {
                tx.rollback().await.ok();
                Ok(outcome)
            }
            Ok(PipelineOutcome::Committed(outcome)) => {
                tx.commit()
                    .await
                    .map_err(|e| map_sqlx_db_err("commit command transaction", e))?;
                Ok(outcome)
            }
            Err(err) => {
                tx.rollback().await.ok();
                Err(err)
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    async fn run_pipeline_inside_locked_tx<'a>(
        &self,
        ltx: &mut LockedReservationTx<'a>,
        cmd: &CommandEnvelope,
        kind: CommandKind,
        batch_inner_kind: Option<CommandKind>,
        request_digest_bytes: &[u8],
        notification: Option<&OutboxNotificationSpec>,
        source_ip: Option<IpAddr>,
        trigger_source: TriggerSource,
        policy_ctx: Option<(Uuid, i64)>,
        now: DateTime<Utc>,
        quota_req: &cp_domain::quotas::QuotaReservationRequest,
    ) -> CoreResult<PipelineOutcome> {
        let authz_ctx = match self
            .run_pre_quota_pipeline_in_tx(
                &mut ltx.tx,
                cmd,
                kind,
                batch_inner_kind,
                request_digest_bytes,
                policy_ctx,
                now,
            )
            .await?
        {
            PreQuotaOutcome::Replay(outcome) => return Ok(PipelineOutcome::Replayed(outcome)),
            PreQuotaOutcome::Proceed(ctx) => ctx,
        };

        // Step (e): Evaluate & reserve user quotas atomically inside the SAME TX
        //           (1 reservation per child job for batch actions).
        let res_ids = evaluate_and_insert_quotas_in_tx(ltx, quota_req, &authz_ctx, now).await?;

        self.run_post_quota_pipeline_in_tx(
            &mut ltx.tx,
            cmd,
            kind,
            batch_inner_kind,
            request_digest_bytes,
            notification,
            source_ip,
            trigger_source,
            policy_ctx,
            now,
            &authz_ctx,
            &res_ids,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_pipeline_inside_tx<'a>(
        &self,
        tx: &mut Transaction<'a, Postgres>,
        cmd: &CommandEnvelope,
        kind: CommandKind,
        batch_inner_kind: Option<CommandKind>,
        request_digest_bytes: &[u8],
        notification: Option<&OutboxNotificationSpec>,
        source_ip: Option<IpAddr>,
        trigger_source: TriggerSource,
        policy_ctx: Option<(Uuid, i64)>,
        now: DateTime<Utc>,
    ) -> CoreResult<PipelineOutcome> {
        let authz_ctx = match self
            .run_pre_quota_pipeline_in_tx(
                tx,
                cmd,
                kind,
                batch_inner_kind,
                request_digest_bytes,
                policy_ctx,
                now,
            )
            .await?
        {
            PreQuotaOutcome::Replay(outcome) => return Ok(PipelineOutcome::Replayed(outcome)),
            PreQuotaOutcome::Proceed(ctx) => ctx,
        };

        self.run_post_quota_pipeline_in_tx(
            tx,
            cmd,
            kind,
            batch_inner_kind,
            request_digest_bytes,
            notification,
            source_ip,
            trigger_source,
            policy_ctx,
            now,
            &authz_ctx,
            &[],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_pre_quota_pipeline_in_tx<'a>(
        &self,
        tx: &mut Transaction<'a, Postgres>,
        cmd: &CommandEnvelope,
        kind: CommandKind,
        batch_inner_kind: Option<CommandKind>,
        request_digest_bytes: &[u8],
        policy_ctx: Option<(Uuid, i64)>,
        now: DateTime<Utc>,
    ) -> CoreResult<PreQuotaOutcome> {
        // Step (b): Atomic Idempotency-Key check inside the single TX.
        let mut replayed_outcome: Option<TypedCommandOutcome> = None;
        if let Some(ref idem_key) = cmd.idempotency_key {
            match check_and_lock_idempotency_in_tx(
                tx,
                cmd.principal.user_id,
                &cmd.action,
                idem_key.0.trim(),
                request_digest_bytes,
                now,
            )
            .await?
            {
                IdemTxResult::ProceedNew => {}
                IdemTxResult::Replay(outcome) => {
                    replayed_outcome = Some(outcome);
                }
            }
        }

        // Step (c): Verify authoritative DB principal, API token scope intersection,
        //           cloud account & credential health, Mode B authz, transfer freeze, and locks.
        let db_actor = load_and_verify_actor_in_tx(tx, &cmd.principal, now).await?;

        let authz_ctx = self
            .authorize_command_targets_in_tx(
                tx,
                cmd,
                kind,
                batch_inner_kind,
                &db_actor,
                now,
                replayed_outcome.is_some(),
            )
            .await?;

        if cmd.principal.identity_type == AuthIdentityType::ApiToken {
            let effective_kind = batch_inner_kind.unwrap_or(kind);
            let scope_to_check = effective_kind
                .accepted_api_scopes()
                .iter()
                .copied()
                .find(|s| cmd.principal.has_scope(s))
                .unwrap_or(effective_kind.accepted_api_scopes()[0]);

            if authz_ctx.batch_targets.is_empty() {
                let grant_snap = authz_ctx.primary_grant.as_ref().map(|g| UserGrantSnapshot {
                    cloud_account_id: g.cloud_account_id.0,
                    allowed_actions: g.allowed_actions.clone(),
                    allowed_regions: g.allowed_regions.clone(),
                    grant_version: g.grant_version,
                    expires_at: g.expires_at,
                });
                authorize_api_token_action(
                    &cmd.principal,
                    scope_to_check,
                    effective_kind.authz_action(),
                    grant_snap.as_ref(),
                )?;
            } else {
                for target in &authz_ctx.batch_targets {
                    let grant_snap = authz_ctx
                        .grants_by_account
                        .get(&target.cloud_account_id)
                        .map(|g| UserGrantSnapshot {
                            cloud_account_id: g.cloud_account_id.0,
                            allowed_actions: g.allowed_actions.clone(),
                            allowed_regions: g.allowed_regions.clone(),
                            grant_version: g.grant_version,
                            expires_at: g.expires_at,
                        });
                    authorize_api_token_action(
                        &cmd.principal,
                        scope_to_check,
                        effective_kind.authz_action(),
                        grant_snap.as_ref(),
                    )?;
                }
            }
        }

        if let Some(outcome) = replayed_outcome {
            return Ok(PreQuotaOutcome::Replay(outcome));
        }

        // Step (d): Verify & atomically consume single-use X-Confirmation-Token + 5-min re-auth.
        let requires_confirmation = kind.requires_confirmation()
            || batch_inner_kind.is_some_and(CommandKind::requires_confirmation);
        let is_automated_trigger = matches!(
            cmd.principal.identity_type,
            AuthIdentityType::Scheduler | AuthIdentityType::System
        );

        if requires_confirmation {
            if is_automated_trigger {
                let pv = policy_ctx
                    .map(|(_, v)| v)
                    .or_else(|| cmd.payload.get("policy_version").and_then(Value::as_i64))
                    .unwrap_or(0);
                if pv < 1 || cmd.confirmation_token.is_some() {
                    return Err(CoreError::new(
                        ErrorCode::ConfirmationMismatch,
                        "automated policies must authorize via verified policy_version >= 1, not interactive confirmation tokens",
                    ));
                }
            } else {
                verify_reauth_and_consume_confirmation_in_tx(
                    tx,
                    &cmd.principal,
                    cmd.confirmation_token.as_deref(),
                    &cmd.action,
                    &cmd.target_resources,
                    &cmd.payload,
                    now,
                )
                .await?;
            }
        }

        Ok(PreQuotaOutcome::Proceed(Box::new(authz_ctx)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_post_quota_pipeline_in_tx<'a>(
        &self,
        tx: &mut Transaction<'a, Postgres>,
        cmd: &CommandEnvelope,
        kind: CommandKind,
        batch_inner_kind: Option<CommandKind>,
        request_digest_bytes: &[u8],
        notification: Option<&OutboxNotificationSpec>,
        source_ip: Option<IpAddr>,
        trigger_source: TriggerSource,
        policy_ctx: Option<(Uuid, i64)>,
        now: DateTime<Utc>,
        authz_ctx: &CommandAuthzContext,
        quota_reservation_ids: &[QuotaReservationId],
    ) -> CoreResult<PipelineOutcome> {
        let primary_qres_id = quota_reservation_ids.first().copied();
        // Step (g-1): Insert persistent job(s) / batch inside the SAME TX.
        let (batch_id, job_id, job_ids) = insert_jobs_and_batch_in_tx(
            tx,
            cmd,
            kind,
            batch_inner_kind,
            authz_ctx,
            quota_reservation_ids,
            trigger_source,
            policy_ctx,
            now,
        )
        .await?;

        // Step (f): Write redacted audit_logs intent record inside the SAME TX.
        let audit_entry = AuditLogEntry {
            occurred_at: now,
            actor_user_id: Some(cmd.principal.user_id),
            beneficiary_user_id: Some(authz_ctx.effective_owner_user_id),
            auth_identity_type: cmd.principal.identity_type,
            source_ip,
            entry_point: entry_point_for_identity(cmd.principal.identity_type),
            cloud_account_id: authz_ctx.cloud_account_id,
            region: authz_ctx.region.clone(),
            instance_id: authz_ctx.primary_instance_id,
            resource_generation: authz_ctx.primary_resource_generation,
            action: format!("command.{}", kind.job_action_str()),
            policy_id: policy_ctx.map(|(pid, _)| pid),
            threshold_evidence: None,
            before_state: Some(authz_ctx.before_state.clone()),
            after_state: Some(json!({
                "status": "queued",
                "job_id": job_id.map(|j| j.0),
                "batch_id": batch_id.map(|b| b.0),
                "quota_reservation_id": primary_qres_id.map(|q| q.0),
                "quota_reservation_ids": quota_reservation_ids.iter().map(|q| q.0).collect::<Vec<_>>(),
            })),
            request_id: Some(cmd.request_id.0.clone()),
            aws_request_id: None,
            job_id,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Intent,
            error_code: None,
        };
        let _audit_row = C07Repo::append_audit_in_tx(tx, &audit_entry).await?;

        // Step (g-2): Optional transactional notification_outbox inside the SAME TX.
        let outbox_id = if let Some(notif) = notification {
            let event_id = notif.event_id.unwrap_or_else(Uuid::new_v4);
            let outbox_in = EnqueueOutboxInput {
                tenant_user_id: Some(authz_ctx.effective_owner_user_id),
                channel_id: notif.channel_id,
                event_id,
                event_type: notif.event_type.clone(),
                severity: notif.severity,
                dedupe_key: notif.dedupe_key.clone(),
                payload_redacted: notif.payload_redacted.clone(),
                max_attempts: notif.max_attempts,
                next_attempt_at: Some(now),
            };
            let enq = C08Repo::enqueue_outbox_in_tx(tx, &outbox_in).await?;
            Some(enq.row.id.0)
        } else {
            None
        };

        let status_code = 202u16;
        let body = json!({
            "accepted": true,
            "action": cmd.action,
            "request_id": cmd.request_id.0,
            "job_id": job_id.map(|j| j.0),
            "job_ids": job_ids.iter().map(|j| j.0).collect::<Vec<_>>(),
            "batch_id": batch_id.map(|b| b.0),
            "quota_reservation_id": primary_qres_id.map(|q| q.0),
            "quota_reservation_ids": quota_reservation_ids.iter().map(|q| q.0).collect::<Vec<_>>(),
            "outbox_id": outbox_id,
            "status": "queued",
        });

        // Step (g-3): Finalize idempotency_keys row to 'terminal' inside the SAME TX.
        if let Some(ref idem_key) = cmd.idempotency_key {
            store_terminal_idempotency_in_tx(
                tx,
                cmd.principal.user_id,
                &cmd.action,
                idem_key.0.trim(),
                request_digest_bytes,
                status_code,
                &body,
                job_id,
                batch_id,
                now,
            )
            .await?;
        }

        Ok(PipelineOutcome::Committed(TypedCommandOutcome {
            status_code,
            replayed: false,
            job_id,
            batch_id,
            quota_reservation_id: primary_qres_id,
            outbox_id,
            body,
        }))
    }
    #[allow(clippy::too_many_arguments)]
    async fn authorize_command_targets_in_tx<'a>(
        &self,
        tx: &mut Transaction<'a, Postgres>,
        cmd: &CommandEnvelope,
        kind: CommandKind,
        batch_inner_kind: Option<CommandKind>,
        db_actor: &DbActorRow,
        now: DateTime<Utc>,
        is_replay: bool,
    ) -> CoreResult<CommandAuthzContext> {
        let principal_state = PrincipalAuthzState {
            principal: cmd.principal.clone(),
            expires_at: db_actor.expires_at,
        };

        if kind == CommandKind::BatchAction {
            let inner = batch_inner_kind.ok_or_else(|| {
                CoreError::new(ErrorCode::ValidationError, "missing batch inner action")
            })?;
            let instance_ids = extract_batch_instance_ids(cmd)?;
            if instance_ids.is_empty() || instance_ids.len() > 200 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "batch must contain between 1 and 200 target instances",
                ));
            }
            let expected_gens: HashMap<InstanceId, i64> = cmd
                .target_resources
                .iter()
                .filter_map(|r| {
                    Uuid::parse_str(&r.resource_id)
                        .ok()
                        .map(|id| (InstanceId(id), r.generation))
                })
                .collect();

            let mut target_rows = Vec::with_capacity(instance_ids.len());
            let mut grants_by_account: HashMap<AccountId, UserAccountGrant> = HashMap::new();
            let mut first_account: Option<AccountId> = None;
            let mut first_region: Option<String> = None;
            let mut first_owner: Option<UserId> = None;

            for inst_id in instance_ids {
                let inst = load_instance_authz_in_tx(tx, inst_id, is_replay).await?;
                let Some(inst) = inst else {
                    return Err(not_found_no_oracle());
                };
                if first_account.is_none() {
                    first_account = Some(inst.cloud_account_id);
                    first_region = Some(inst.region.clone());
                    first_owner = inst.tenant_user_id;
                }
                if !is_replay {
                    if let Some(&exp_gen) = expected_gens.get(&inst_id) {
                        if exp_gen >= 1 && inst.resource_generation != exp_gen {
                            return Err(CoreError::new(
                                ErrorCode::ResourceConflict,
                                format!(
                                    "resource_generation mismatch on {}: expected {exp_gen}, found {}",
                                    inst_id.0, inst.resource_generation
                                ),
                            ));
                        }
                    }
                    if inst.has_unknown_job {
                        return Err(CoreError::new(
                            ErrorCode::UnknownOutcome,
                            "instance has pending unknown_outcome/waiting_verification job",
                        ));
                    }
                    let is_breaker_emergency_stop = inner == CommandKind::StopInstance
                        && cmd.payload.get("safety_policy").and_then(Value::as_str)
                            == Some("breaker_emergency_force_stop")
                        && matches!(
                            cmd.principal.identity_type,
                            AuthIdentityType::System | AuthIdentityType::Scheduler
                        );
                    if matches!(
                        inner,
                        CommandKind::StartInstance
                            | CommandKind::StopInstance
                            | CommandKind::RebootInstance
                            | CommandKind::RotateIp
                            | CommandKind::DestroyInstance
                    ) && inst.has_active_maintenance_lock
                        && !is_breaker_emergency_stop
                    {
                        return Err(CoreError::new(
                            ErrorCode::ResourceConflict,
                            "instance has an active maintenance lock",
                        ));
                    }
                }
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    grants_by_account.entry(inst.cloud_account_id)
                {
                    let owner = inst.tenant_user_id.unwrap_or(cmd.principal.user_id);
                    if let Some(g) = load_grant_in_tx(tx, owner, inst.cloud_account_id).await? {
                        entry.insert(g);
                    }
                }
                let grant_opt = grants_by_account.get(&inst.cloud_account_id);
                let res_ctx = inst.to_resource_authz_context();
                if !is_replay {
                    authorize_resource_action(
                        &principal_state,
                        grant_opt,
                        Some(&res_ctx),
                        inner.authz_action(),
                        now,
                    )?;
                } else {
                    authorize_replay_resource_action(
                        &principal_state,
                        grant_opt,
                        &res_ctx,
                        inner.authz_action(),
                        now,
                    )?;
                }
                self.verify_account_and_credential_active(inst.cloud_account_id, None)
                    .await?;
                target_rows.push(inst);
            }

            if matches!(
                inner,
                CommandKind::DestroyInstance | CommandKind::AutoDestroyEnable
            ) && !cmd.principal.role.is_super_admin()
            {
                check_user_destroy_quota_flag_in_tx(
                    tx,
                    cmd.principal.user_id,
                    inner == CommandKind::AutoDestroyEnable,
                )
                .await?;
            }

            let primary_grant = first_account.and_then(|acc| grants_by_account.get(&acc).cloned());
            return Ok(CommandAuthzContext {
                effective_owner_user_id: first_owner.unwrap_or(cmd.principal.user_id),
                cloud_account_id: first_account,
                region: first_region,
                primary_instance_id: target_rows.first().map(|r| r.id),
                primary_resource_generation: target_rows.first().map(|r| r.resource_generation),
                primary_grant,
                grants_by_account,
                before_state: json!({
                    "batch_action": inner.job_action_str(),
                    "target_count": target_rows.len(),
                    "instance_ids": target_rows.iter().map(|r| r.id.0).collect::<Vec<_>>(),
                }),
                batch_targets: target_rows,
            });
        }

        if matches!(
            kind,
            CommandKind::CreateInstance | CommandKind::CloneInstance | CommandKind::RestoreSnapshot
        ) {
            let acc_id = parse_required_uuid(&cmd.payload, "cloud_account_id").map(AccountId)?;
            let region = cmd
                .payload
                .get("region")
                .and_then(Value::as_str)
                .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "region is required"))?
                .to_string();
            let bundle_id = cmd
                .payload
                .get("bundle_id")
                .and_then(Value::as_str)
                .unwrap_or("nano_3_0")
                .to_string();
            let blueprint_id = cmd
                .payload
                .get("blueprint_id")
                .and_then(Value::as_str)
                .unwrap_or("ubuntu_24_04")
                .to_string();

            let req_owner = parse_optional_uuid(&cmd.payload, "owner_user_id")?.map(UserId);
            let beneficiary = parse_optional_uuid(&cmd.payload, "beneficiary_user_id")?.map(UserId);
            let effective_owner =
                resolve_server_side_owner(&cmd.principal, req_owner, beneficiary)?;

            let grant = load_grant_in_tx(tx, effective_owner, acc_id).await?;
            let decision = authorize_create(
                &principal_state,
                grant.as_ref(),
                &CreateScopeRequest {
                    cloud_account_id: acc_id,
                    region: region.clone(),
                    bundle_id: Some(bundle_id.clone()),
                    blueprint_id: Some(blueprint_id.clone()),
                    requested_owner_user_id: req_owner,
                    beneficiary_user_id: beneficiary,
                },
                now,
            )?;

            let cred_id = parse_optional_uuid(&cmd.payload, "credential_id")?;
            self.verify_account_and_credential_active(acc_id, cred_id)
                .await?;

            return Ok(CommandAuthzContext {
                effective_owner_user_id: decision.effective_owner_user_id,
                cloud_account_id: Some(acc_id),
                region: Some(region),
                primary_instance_id: None,
                primary_resource_generation: None,
                primary_grant: grant.clone(),
                grants_by_account: grant.into_iter().map(|g| (g.cloud_account_id, g)).collect(),
                before_state: json!({
                    "cloud_account_id": acc_id.0,
                    "bundle_id": bundle_id,
                    "blueprint_id": blueprint_id,
                }),
                batch_targets: Vec::new(),
            });
        }

        if kind.is_instance_scoped() {
            let inst_id = extract_instance_id(cmd)?;
            let inst = load_instance_authz_in_tx(tx, inst_id, is_replay).await?;
            let Some(inst) = inst else {
                return Err(not_found_no_oracle());
            };
            let owner = inst.tenant_user_id.unwrap_or(cmd.principal.user_id);
            let grant = load_grant_in_tx(tx, owner, inst.cloud_account_id).await?;
            let res_ctx = inst.to_resource_authz_context();

            if !is_replay {
                if let Some(target_ref) = cmd
                    .target_resources
                    .iter()
                    .find(|r| r.resource_id == inst_id.0.to_string())
                {
                    if target_ref.generation >= 1
                        && inst.resource_generation != target_ref.generation
                    {
                        return Err(CoreError::new(
                            ErrorCode::ResourceConflict,
                            format!(
                                "resource_generation mismatch: expected {}, found {}",
                                target_ref.generation, inst.resource_generation
                            ),
                        ));
                    }
                }

                if let Some(exp_arn) = cmd.payload.get("expected_arn").and_then(Value::as_str) {
                    if inst.arn.as_deref() != Some(exp_arn) {
                        return Err(CoreError::new(
                            ErrorCode::ResourceConflict,
                            "instance ARN does not match expected ARN",
                        ));
                    }
                }

                if inst.has_unknown_job {
                    return Err(CoreError::new(
                        ErrorCode::UnknownOutcome,
                        "instance has pending unknown_outcome/waiting_verification job",
                    ));
                }

                let is_breaker_emergency_stop = kind == CommandKind::StopInstance
                    && cmd.payload.get("safety_policy").and_then(Value::as_str)
                        == Some("breaker_emergency_force_stop")
                    && matches!(
                        cmd.principal.identity_type,
                        AuthIdentityType::System | AuthIdentityType::Scheduler
                    );
                if matches!(
                    kind,
                    CommandKind::StartInstance
                        | CommandKind::StopInstance
                        | CommandKind::RebootInstance
                        | CommandKind::RotateIp
                        | CommandKind::DestroyInstance
                ) && inst.has_active_maintenance_lock
                    && !is_breaker_emergency_stop
                {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        "instance has an active maintenance lock",
                    ));
                }

                authorize_resource_action(
                    &principal_state,
                    grant.as_ref(),
                    Some(&res_ctx),
                    kind.authz_action(),
                    now,
                )?;
            } else {
                authorize_replay_resource_action(
                    &principal_state,
                    grant.as_ref(),
                    &res_ctx,
                    kind.authz_action(),
                    now,
                )?;
            }

            if matches!(
                kind,
                CommandKind::DestroyInstance | CommandKind::AutoDestroyEnable
            ) && !cmd.principal.role.is_super_admin()
            {
                check_user_destroy_quota_flag_in_tx(
                    tx,
                    cmd.principal.user_id,
                    kind == CommandKind::AutoDestroyEnable,
                )
                .await?;
            }

            let cred_id = parse_optional_uuid(&cmd.payload, "credential_id")?;
            self.verify_account_and_credential_active(inst.cloud_account_id, cred_id)
                .await?;

            return Ok(CommandAuthzContext {
                effective_owner_user_id: owner,
                cloud_account_id: Some(inst.cloud_account_id),
                region: Some(inst.region.clone()),
                primary_instance_id: Some(inst.id),
                primary_resource_generation: Some(inst.resource_generation),
                primary_grant: grant.clone(),
                grants_by_account: grant.into_iter().map(|g| (g.cloud_account_id, g)).collect(),
                before_state: json!({
                    "instance_id": inst.id.0,
                    "cloud_name": inst.cloud_name,
                    "arn": inst.arn,
                    "resource_generation": inst.resource_generation,
                    "power_state": inst.power_state,
                    "lifecycle_state": inst.lifecycle_state,
                    "destroy_protected": inst.destroy_protected,
                    "manual_lock": inst.manual_lock,
                    "circuit_breaker_locked": inst.circuit_breaker_locked,
                }),
                batch_targets: Vec::new(),
            });
        }

        // Administrative / account / quota / backup governance commands (`super_admin` enforced earlier).
        let cloud_account_id =
            parse_optional_uuid(&cmd.payload, "cloud_account_id")?.map(AccountId);
        let beneficiary = parse_optional_uuid(&cmd.payload, "beneficiary_user_id")?
            .map(UserId)
            .unwrap_or(cmd.principal.user_id);
        let region = cmd
            .payload
            .get("region")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        Ok(CommandAuthzContext {
            effective_owner_user_id: beneficiary,
            cloud_account_id,
            region,
            primary_instance_id: None,
            primary_resource_generation: None,
            primary_grant: None,
            grants_by_account: HashMap::new(),
            before_state: json!({
                "action": cmd.action,
                "target_resources": cmd.target_resources,
            }),
            batch_targets: Vec::new(),
        })
    }

    async fn verify_account_and_credential_active(
        &self,
        account_id: AccountId,
        expected_credential_id: Option<Uuid>,
    ) -> CoreResult<()> {
        let mut sys_tx = begin_worker_tx(&self.system_pool).await?;
        let acc_row =
            sqlx::query("SELECT is_enabled, deleted_at FROM cloud_accounts WHERE id = $1")
                .bind(account_id.0)
                .fetch_optional(&mut *sys_tx)
                .await
                .map_err(|e| map_sqlx_db_err("check cloud_accounts active", e))?;

        let Some(acc) = acc_row else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "cloud account not found",
            ));
        };
        let is_enabled: bool = acc
            .try_get("is_enabled")
            .map_err(|e| map_sqlx_db_err("is_enabled", e))?;
        let deleted_at: Option<DateTime<Utc>> = acc
            .try_get("deleted_at")
            .map_err(|e| map_sqlx_db_err("deleted_at", e))?;
        if deleted_at.is_some() || !is_enabled {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cloud account is disabled or deleted",
            ));
        }

        let cred_active: bool = if let Some(cid) = expected_credential_id {
            sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM cloud_credential_bindings
                    WHERE id = $1 AND cloud_account_id = $2
                      AND status = 'active' AND deleted_at IS NULL
                )",
            )
            .bind(cid)
            .bind(account_id.0)
            .fetch_one(&mut *sys_tx)
            .await
            .map_err(|e| map_sqlx_db_err("check specific credential active", e))?
        } else {
            sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1 FROM cloud_credential_bindings
                    WHERE cloud_account_id = $1
                      AND status = 'active' AND deleted_at IS NULL
                )",
            )
            .bind(account_id.0)
            .fetch_one(&mut *sys_tx)
            .await
            .map_err(|e| map_sqlx_db_err("check account active credential", e))?
        };
        sys_tx.commit().await.ok();

        if !cred_active {
            return Err(CoreError::new(
                ErrorCode::ProviderAccessDenied,
                "cloud account has no active, unrevoked credential",
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl CommandBus for PgCommandBus {
    async fn dispatch(&self, cmd: CommandEnvelope) -> CoreResult<CommandOutcome> {
        let outcome = self
            .dispatch_internal(cmd, None, TriggerSource::Api, None)
            .await?;
        Ok(outcome.into())
    }
}

enum PreQuotaOutcome {
    Replay(TypedCommandOutcome),
    Proceed(Box<CommandAuthzContext>),
}

enum PipelineOutcome {
    Replayed(TypedCommandOutcome),
    Committed(TypedCommandOutcome),
}

enum IdemTxResult {
    ProceedNew,
    Replay(TypedCommandOutcome),
}

struct DbActorRow {
    expires_at: Option<DateTime<Utc>>,
}

struct InstanceTxRow {
    id: InstanceId,
    cloud_account_id: AccountId,
    tenant_user_id: Option<UserId>,
    _aws_account_id: AwsAccountId,
    region: String,
    cloud_name: String,
    arn: Option<String>,
    resource_generation: i64,
    bundle_id: String,
    blueprint_id: String,
    power_state: InstancePowerState,
    lifecycle_state: InstanceLifecycleState,
    ownership_status: OwnershipStatus,
    destroy_protected: bool,
    manual_lock: bool,
    circuit_breaker_locked: bool,
    has_active_maintenance_lock: bool,
    has_unknown_job: bool,
}

impl InstanceTxRow {
    fn to_resource_authz_context(&self) -> ResourceAuthzContext {
        ResourceAuthzContext {
            resource_id: self.id.0,
            resource_kind: ResourceKind::Instance,
            cloud_account_id: self.cloud_account_id,
            tenant_user_id: self.tenant_user_id,
            region: self.region.clone(),
            bundle_id: Some(self.bundle_id.clone()),
            blueprint_id: Some(self.blueprint_id.clone()),
            resource_generation: self.resource_generation,
            lifecycle_state: self.lifecycle_state,
            ownership_status: self.ownership_status,
            destroy_protected: self.destroy_protected,
            manual_lock: self.manual_lock,
            circuit_breaker_locked: self.circuit_breaker_locked,
            monitoring_excluded: false,
        }
    }
}

struct CommandAuthzContext {
    effective_owner_user_id: UserId,
    cloud_account_id: Option<AccountId>,
    region: Option<String>,
    primary_instance_id: Option<InstanceId>,
    primary_resource_generation: Option<i64>,
    primary_grant: Option<UserAccountGrant>,
    grants_by_account: HashMap<AccountId, UserAccountGrant>,
    before_state: Value,
    batch_targets: Vec<InstanceTxRow>,
}
fn compute_command_request_digest(cmd: &CommandEnvelope) -> CoreResult<Vec<u8>> {
    let mut sorted = cmd.target_resources.clone();
    sorted.sort_by(|a, b| {
        let ka = serde_json::to_string(&a.resource_type).unwrap_or_default();
        let kb = serde_json::to_string(&b.resource_type).unwrap_or_default();
        ka.cmp(&kb)
            .then_with(|| a.resource_id.cmp(&b.resource_id))
            .then_with(|| a.generation.cmp(&b.generation))
    });
    let canonical = canonical_params_digest(&json!({
        "action": cmd.action,
        "target_resources": sorted,
        "payload": cmd.payload,
    }))?;
    decode_sha256_digest_bytes(&canonical)
}

async fn check_and_lock_idempotency_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_user_id: UserId,
    action_type: &str,
    idempotency_key: &str,
    request_digest: &[u8],
    now: DateTime<Utc>,
) -> CoreResult<IdemTxResult> {
    let initial_expiry = now + ChronoDuration::hours(24);
    let existing = sqlx::query(
        "SELECT id, action_type, request_digest, status, http_status, response_body,
                job_id, batch_id, expires_at
         FROM idempotency_keys
         WHERE actor_user_id = $1 AND idempotency_key = $2
         ORDER BY created_at DESC
         LIMIT 1
         FOR UPDATE",
    )
    .bind(actor_user_id.0)
    .bind(idempotency_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_db_err("select idempotency_keys for update", e))?;

    if let Some(row) = existing {
        let row_id: Uuid = row
            .try_get("id")
            .map_err(|e| map_sqlx_db_err("idem id", e))?;
        let stored_action: String = row
            .try_get("action_type")
            .map_err(|e| map_sqlx_db_err("idem action_type", e))?;
        let stored_digest: Vec<u8> = row
            .try_get("request_digest")
            .map_err(|e| map_sqlx_db_err("idem digest", e))?;
        let status: String = row
            .try_get("status")
            .map_err(|e| map_sqlx_db_err("idem status", e))?;
        let expires_at: DateTime<Utc> = row
            .try_get("expires_at")
            .map_err(|e| map_sqlx_db_err("idem expires_at", e))?;

        if expires_at <= now && status == "terminal" {
            sqlx::query(
                "UPDATE idempotency_keys
                 SET action_type = $2,
                     request_digest = $3,
                     status = 'in_progress',
                     http_status = NULL,
                     response_body = NULL,
                     job_id = NULL,
                     batch_id = NULL,
                     terminal_at = NULL,
                     expires_at = $4
                 WHERE id = $1",
            )
            .bind(row_id)
            .bind(action_type)
            .bind(request_digest)
            .bind(initial_expiry)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_sqlx_db_err("reset expired idempotency key", e))?;
            return Ok(IdemTxResult::ProceedNew);
        }

        if stored_action != action_type || stored_digest.as_slice() != request_digest {
            return Err(CoreError::new(
                ErrorCode::IdempotencyKeyConflict,
                "Idempotency-Key was previously used with a different action or request parameters",
            ));
        }

        if status == "terminal" {
            let http_status: i32 = row
                .try_get::<Option<i32>, _>("http_status")
                .map_err(|e| map_sqlx_db_err("idem http_status", e))?
                .unwrap_or(202);
            let body: Value = row
                .try_get::<Option<Value>, _>("response_body")
                .map_err(|e| map_sqlx_db_err("idem response_body", e))?
                .unwrap_or_else(|| json!({}));
            let job_id: Option<Uuid> = row
                .try_get("job_id")
                .map_err(|e| map_sqlx_db_err("idem job_id", e))?;
            let batch_id: Option<Uuid> = row
                .try_get("batch_id")
                .map_err(|e| map_sqlx_db_err("idem batch_id", e))?;
            let quota_reservation_id = body
                .get("quota_reservation_id")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
                .map(QuotaReservationId);
            let outbox_id = body
                .get("outbox_id")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok());

            return Ok(IdemTxResult::Replay(TypedCommandOutcome {
                status_code: u16::try_from(http_status).unwrap_or(202),
                replayed: true,
                job_id: job_id.map(JobId),
                batch_id: batch_id.map(BatchId),
                quota_reservation_id,
                outbox_id,
                body,
            }));
        }

        return Err(CoreError::new(
            ErrorCode::IdempotencyKeyConflict,
            "An identical request with this Idempotency-Key is currently in progress",
        ));
    }

    sqlx::query(
        "INSERT INTO idempotency_keys (
            actor_user_id, action_type, idempotency_key, request_digest, status, expires_at
         ) VALUES ($1, $2, $3, $4, 'in_progress', $5)",
    )
    .bind(actor_user_id.0)
    .bind(action_type)
    .bind(idempotency_key)
    .bind(request_digest)
    .bind(initial_expiry)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_db_err("insert in_progress idempotency key", e))?;

    Ok(IdemTxResult::ProceedNew)
}

#[allow(clippy::too_many_arguments)]
async fn store_terminal_idempotency_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_user_id: UserId,
    action_type: &str,
    idempotency_key: &str,
    request_digest: &[u8],
    http_status: u16,
    response_body: &Value,
    job_id: Option<JobId>,
    batch_id: Option<BatchId>,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    let expires_at = now + ChronoDuration::hours(24);
    sqlx::query(
        "INSERT INTO idempotency_keys (
            actor_user_id, action_type, idempotency_key, request_digest,
            status, http_status, response_body, job_id, batch_id, terminal_at, expires_at
         ) VALUES ($1, $2, $3, $4, 'terminal', $5, $6, $7, $8, $9, $10)
         ON CONFLICT (actor_user_id, action_type, idempotency_key) DO UPDATE
         SET status = 'terminal',
             http_status = EXCLUDED.http_status,
             response_body = EXCLUDED.response_body,
             job_id = EXCLUDED.job_id,
             batch_id = EXCLUDED.batch_id,
             terminal_at = EXCLUDED.terminal_at,
             expires_at = EXCLUDED.expires_at",
    )
    .bind(actor_user_id.0)
    .bind(action_type)
    .bind(idempotency_key)
    .bind(request_digest)
    .bind(i32::from(http_status))
    .bind(response_body)
    .bind(job_id.map(|j| j.0))
    .bind(batch_id.map(|b| b.0))
    .bind(now)
    .bind(expires_at)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_db_err("store terminal idempotency key", e))?;
    Ok(())
}

async fn load_and_verify_actor_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    now: DateTime<Utc>,
) -> CoreResult<DbActorRow> {
    let row = sqlx::query(
        "SELECT role, status, expires_at, token_version
         FROM users
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(principal.user_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_db_err("query actor in users", e))?
    .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "actor user does not exist"))?;

    let db_role_str: String = row
        .try_get("role")
        .map_err(|e| map_sqlx_db_err("actor role", e))?;
    let db_status_str: String = row
        .try_get("status")
        .map_err(|e| map_sqlx_db_err("actor status", e))?;
    let expires_at: Option<DateTime<Utc>> = row
        .try_get("expires_at")
        .map_err(|e| map_sqlx_db_err("actor expires_at", e))?;
    let token_version: i64 = row
        .try_get("token_version")
        .map_err(|e| map_sqlx_db_err("actor token_version", e))?;

    if db_status_str != "active" {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "actor user account is disabled or expired",
        ));
    }
    if expires_at.is_some_and(|exp| exp <= now) {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "actor user account validity has expired",
        ));
    }
    if db_role_str != principal.role.as_db_str() {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "actor role changed since credential issuance",
        ));
    }
    if token_version != principal.token_version {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "credential invalidated by token_version bump",
        ));
    }

    if principal.identity_type == AuthIdentityType::ApiToken {
        if let Some(tok_id) = principal.api_token_id {
            let tok_row = sqlx::query(
                "SELECT revoked_at, expires_at, user_token_version
                 FROM api_tokens
                 WHERE id = $1 AND user_id = $2",
            )
            .bind(tok_id.0)
            .bind(principal.user_id.0)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| map_sqlx_db_err("query api_tokens", e))?
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "API token does not exist"))?;

            let revoked_at: Option<DateTime<Utc>> = tok_row
                .try_get("revoked_at")
                .map_err(|e| map_sqlx_db_err("tok revoked_at", e))?;
            let tok_exp: DateTime<Utc> = tok_row
                .try_get("expires_at")
                .map_err(|e| map_sqlx_db_err("tok expires_at", e))?;
            let tok_tv: i64 = tok_row
                .try_get("user_token_version")
                .map_err(|e| map_sqlx_db_err("tok user_token_version", e))?;

            if revoked_at.is_some() || tok_exp <= now || tok_tv != token_version {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "API token has been revoked or expired",
                ));
            }
        }
    }

    Ok(DbActorRow { expires_at })
}

async fn verify_reauth_and_consume_confirmation_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    raw_token: Option<&str>,
    action: &str,
    target_resources: &[ResourceGenerationRef],
    payload: &Value,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    let last_reauth: Option<DateTime<Utc>> = if let Some(sess_id) = principal.session_id {
        let sess_row = sqlx::query(
            "SELECT last_reauth_at, revoked_at, expires_at
             FROM user_sessions
             WHERE id = $1 AND user_id = $2",
        )
        .bind(sess_id.0)
        .bind(principal.user_id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_sqlx_db_err("query user_sessions for reauth", e))?;

        match sess_row {
            Some(r) => {
                let revoked: Option<DateTime<Utc>> = r
                    .try_get("revoked_at")
                    .map_err(|e| map_sqlx_db_err("sess revoked_at", e))?;
                let exp: DateTime<Utc> = r
                    .try_get("expires_at")
                    .map_err(|e| map_sqlx_db_err("sess expires_at", e))?;
                if revoked.is_some() || exp <= now {
                    return Err(CoreError::new(
                        ErrorCode::Unauthorized,
                        "session expired or revoked",
                    ));
                }
                r.try_get("last_reauth_at")
                    .map_err(|e| map_sqlx_db_err("sess last_reauth_at", e))?
            }
            None => None,
        }
    } else {
        principal.last_reauth_at
    };

    let Some(reauth_ts) = last_reauth else {
        return Err(CoreError::new(
            ErrorCode::ReauthRequired,
            "recent re-authentication within 5 minutes is required",
        ));
    };
    let age_secs = (now - reauth_ts).num_seconds();
    if !(-5..=REAUTH_WINDOW_SECS).contains(&age_secs) {
        return Err(CoreError::new(
            ErrorCode::ReauthRequired,
            "re-authentication has expired; please re-authenticate within 5 minutes",
        ));
    }

    let raw = raw_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ConfirmationRequired,
                "X-Confirmation-Token header is required for this high-risk action",
            )
        })?;

    let token_hash = hash_confirmation_token(raw);
    let target_scope_str = compute_target_scope_digest_str(target_resources)?;
    let target_scope_digest = decode_sha256_digest_bytes(&target_scope_str)?;
    let params_str = canonical_params_digest(payload)?;
    let params_digest = decode_sha256_digest_bytes(&params_str)?;

    let row = sqlx::query(
        "SELECT id, user_id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
         FROM reauth_confirmations
         WHERE token_hash = $1
         FOR UPDATE",
    )
    .bind(&token_hash)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_db_err("select reauth_confirmations for update", e))?
    .ok_or_else(|| {
        CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "confirmation token is invalid or not found",
        )
    })?;

    let owner_id: Uuid = row
        .try_get("user_id")
        .map_err(|e| map_sqlx_db_err("conf user_id", e))?;
    if owner_id != principal.user_id.0 {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "confirmation token does not belong to current principal",
        ));
    }
    let consumed_at: Option<DateTime<Utc>> = row
        .try_get("consumed_at")
        .map_err(|e| map_sqlx_db_err("conf consumed_at", e))?;
    if consumed_at.is_some() {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "confirmation token has already been consumed",
        ));
    }
    let expires_at: DateTime<Utc> = row
        .try_get("expires_at")
        .map_err(|e| map_sqlx_db_err("conf expires_at", e))?;
    if expires_at <= now {
        return Err(CoreError::new(
            ErrorCode::ConfirmationExpired,
            "confirmation token has expired",
        ));
    }

    let stored_action: String = row
        .try_get("action_type")
        .map_err(|e| map_sqlx_db_err("conf action_type", e))?;
    let stored_scope: Vec<u8> = row
        .try_get("target_scope_digest")
        .map_err(|e| map_sqlx_db_err("conf target_scope_digest", e))?;
    let stored_params: Vec<u8> = row
        .try_get("params_digest")
        .map_err(|e| map_sqlx_db_err("conf params_digest", e))?;

    if stored_action != action
        || stored_scope.as_slice() != target_scope_digest.as_slice()
        || stored_params.as_slice() != params_digest.as_slice()
    {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "confirmation token does not match action, target scope, or parameters",
        ));
    }

    let conf_id: Uuid = row
        .try_get("id")
        .map_err(|e| map_sqlx_db_err("conf id", e))?;
    let updated = sqlx::query(
        "UPDATE reauth_confirmations
         SET consumed_at = $2
         WHERE id = $1
           AND user_id = $3
           AND consumed_at IS NULL
           AND expires_at > $2",
    )
    .bind(conf_id)
    .bind(now)
    .bind(principal.user_id.0)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_sqlx_db_err("consume reauth_confirmations", e))?;

    if updated.rows_affected() != 1 {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "confirmation token could not be consumed",
        ));
    }
    Ok(())
}

fn authorize_replay_resource_action(
    principal_state: &PrincipalAuthzState,
    grant: Option<&UserAccountGrant>,
    res: &ResourceAuthzContext,
    action: cp_domain::authz::AuthzAction,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    let principal = &principal_state.principal;
    authorize_principal_active(principal, principal_state.expires_at, now)?;

    if principal.role.is_readonly() && action.is_mutating() {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Read-only users cannot perform mutations",
        ));
    }

    if !principal.role.is_super_admin() {
        if res.ownership_status != OwnershipStatus::Assigned
            || res.tenant_user_id != Some(principal.user_id)
        {
            return Err(not_found_no_oracle());
        }
        if action.is_admin_only() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Super administrator role is required for this operation",
            ));
        }
        if let Some(required_action) = action.required_grant_action() {
            let Some(g) = grant else {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "No active account grant authorizes this operation",
                ));
            };
            if g.tenant_user_id != principal.user_id || g.cloud_account_id != res.cloud_account_id {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Account grant does not match target user and cloud account",
                ));
            }
            if g.status != GrantStatus::Active {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Account grant is revoked or frozen",
                ));
            }
            if g.expires_at.is_some_and(|exp| exp <= now) {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Account grant has expired",
                ));
            }
            if !g.allowed_actions.iter().any(|a| a == required_action) {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    format!("Action '{required_action}' is not in the account grant allowlist"),
                ));
            }
            if let Some(ref allowed) = g.allowed_regions {
                if !allowed.iter().any(|r| r == &res.region) {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        format!(
                            "Region '{}' is not in the account grant allowlist",
                            res.region
                        ),
                    ));
                }
            }
            if let (Some(ref allowed), Some(ref req_bundle)) = (&g.allowed_bundles, &res.bundle_id)
            {
                if !allowed.iter().any(|bnd| bnd == req_bundle) {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        format!("Bundle '{req_bundle}' is not in the account grant allowlist"),
                    ));
                }
            }
            if let (Some(ref allowed), Some(ref req_bp)) =
                (&g.allowed_blueprints, &res.blueprint_id)
            {
                if !allowed.iter().any(|bp| bp == req_bp) {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        format!("Blueprint '{req_bp}' is not in the account grant allowlist"),
                    ));
                }
            }
        }
    }
    Ok(())
}

async fn load_instance_authz_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    instance_id: InstanceId,
    include_deleted: bool,
) -> CoreResult<Option<InstanceTxRow>> {
    let row = sqlx::query(
        "SELECT
            i.id, i.cloud_account_id, i.tenant_user_id, i.aws_account_id, i.region,
            i.cloud_name, i.arn, i.resource_generation, i.bundle_id, i.blueprint_id,
            i.power_state, i.lifecycle_state, i.ownership_status,
            i.destroy_protected, i.manual_lock, i.circuit_breaker_locked,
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
            ) AS has_unknown_job
         FROM instances i
         WHERE i.id = $1 AND ($2 OR i.deleted_at IS NULL)",
    )
    .bind(instance_id.0)
    .bind(include_deleted)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_db_err("load instance authz in tx", e))?;

    let Some(r) = row else {
        return Ok(None);
    };

    let aws_acc_raw: String = r
        .try_get("aws_account_id")
        .map_err(|e| map_sqlx_db_err("inst aws_account_id", e))?;
    let aws_account_id = AwsAccountId::parse(&aws_acc_raw)
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, e))?;
    let power_str: String = r
        .try_get("power_state")
        .map_err(|e| map_sqlx_db_err("inst power_state", e))?;
    let lc_str: String = r
        .try_get("lifecycle_state")
        .map_err(|e| map_sqlx_db_err("inst lifecycle_state", e))?;
    let own_str: String = r
        .try_get("ownership_status")
        .map_err(|e| map_sqlx_db_err("inst ownership_status", e))?;

    Ok(Some(InstanceTxRow {
        id: InstanceId(r.try_get("id").map_err(|e| map_sqlx_db_err("inst id", e))?),
        cloud_account_id: AccountId(
            r.try_get("cloud_account_id")
                .map_err(|e| map_sqlx_db_err("inst cloud_account_id", e))?,
        ),
        tenant_user_id: r
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(|e| map_sqlx_db_err("inst tenant_user_id", e))?
            .map(UserId),
        _aws_account_id: aws_account_id,
        region: r
            .try_get("region")
            .map_err(|e| map_sqlx_db_err("inst region", e))?,
        cloud_name: r
            .try_get("cloud_name")
            .map_err(|e| map_sqlx_db_err("inst cloud_name", e))?,
        arn: r
            .try_get("arn")
            .map_err(|e| map_sqlx_db_err("inst arn", e))?,
        resource_generation: r
            .try_get("resource_generation")
            .map_err(|e| map_sqlx_db_err("inst resource_generation", e))?,
        bundle_id: r
            .try_get("bundle_id")
            .map_err(|e| map_sqlx_db_err("inst bundle_id", e))?,
        blueprint_id: r
            .try_get("blueprint_id")
            .map_err(|e| map_sqlx_db_err("inst blueprint_id", e))?,
        power_state: parse_power_state(&power_str)?,
        lifecycle_state: parse_lifecycle_state(&lc_str)?,
        ownership_status: parse_ownership_status(&own_str)?,
        destroy_protected: r
            .try_get("destroy_protected")
            .map_err(|e| map_sqlx_db_err("inst destroy_protected", e))?,
        manual_lock: r
            .try_get("manual_lock")
            .map_err(|e| map_sqlx_db_err("inst manual_lock", e))?,
        circuit_breaker_locked: r
            .try_get("circuit_breaker_locked")
            .map_err(|e| map_sqlx_db_err("inst circuit_breaker_locked", e))?,
        has_active_maintenance_lock: r
            .try_get("has_active_maintenance_lock")
            .map_err(|e| map_sqlx_db_err("inst has_active_maintenance_lock", e))?,
        has_unknown_job: r
            .try_get("has_unknown_job")
            .map_err(|e| map_sqlx_db_err("inst has_unknown_job", e))?,
    }))
}
async fn load_grant_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    account_id: AccountId,
) -> CoreResult<Option<UserAccountGrant>> {
    let row = sqlx::query(
        "SELECT id, tenant_user_id, cloud_account_id, allowed_actions,
                allowed_regions, allowed_bundles, allowed_blueprints,
                status, grant_version, expires_at
         FROM user_account_grants
         WHERE tenant_user_id = $1 AND cloud_account_id = $2",
    )
    .bind(user_id.0)
    .bind(account_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_db_err("load user_account_grants in tx", e))?;

    let Some(r) = row else {
        return Ok(None);
    };
    let status_str: String = r
        .try_get("status")
        .map_err(|e| map_sqlx_db_err("grant status", e))?;
    let status = match status_str.as_str() {
        "active" => GrantStatus::Active,
        "revoked" => GrantStatus::Revoked,
        "frozen" => GrantStatus::Frozen,
        other => {
            return Err(CoreError::new(
                ErrorCode::DatabaseError,
                format!("unexpected grant status: {other}"),
            ))
        }
    };

    Ok(Some(UserAccountGrant {
        id: cp_core::GrantId(
            r.try_get("id")
                .map_err(|e| map_sqlx_db_err("grant id", e))?,
        ),
        tenant_user_id: UserId(
            r.try_get("tenant_user_id")
                .map_err(|e| map_sqlx_db_err("grant tenant_user_id", e))?,
        ),
        cloud_account_id: AccountId(
            r.try_get("cloud_account_id")
                .map_err(|e| map_sqlx_db_err("grant cloud_account_id", e))?,
        ),
        allowed_actions: r
            .try_get("allowed_actions")
            .map_err(|e| map_sqlx_db_err("grant allowed_actions", e))?,
        allowed_regions: r
            .try_get("allowed_regions")
            .map_err(|e| map_sqlx_db_err("grant allowed_regions", e))?,
        allowed_bundles: r
            .try_get("allowed_bundles")
            .map_err(|e| map_sqlx_db_err("grant allowed_bundles", e))?,
        allowed_blueprints: r
            .try_get("allowed_blueprints")
            .map_err(|e| map_sqlx_db_err("grant allowed_blueprints", e))?,
        status,
        grant_version: r
            .try_get("grant_version")
            .map_err(|e| map_sqlx_db_err("grant grant_version", e))?,
        expires_at: r
            .try_get("expires_at")
            .map_err(|e| map_sqlx_db_err("grant expires_at", e))?,
    }))
}

async fn check_user_destroy_quota_flag_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    require_auto_destroy: bool,
) -> CoreResult<()> {
    let row = sqlx::query(
        "SELECT can_destroy, can_auto_destroy
         FROM user_quotas
         WHERE tenant_user_id = $1",
    )
    .bind(user_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| map_sqlx_db_err("check user_quotas destroy flag", e))?;

    let Some(r) = row else {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "user has no quota policy configured (default deny for destroy)",
        ));
    };
    let can_destroy: bool = r
        .try_get("can_destroy")
        .map_err(|e| map_sqlx_db_err("can_destroy", e))?;
    let can_auto_destroy: bool = r
        .try_get("can_auto_destroy")
        .map_err(|e| map_sqlx_db_err("can_auto_destroy", e))?;
    if !can_destroy {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "user quota policy forbids instance destruction",
        ));
    }
    if require_auto_destroy && !can_auto_destroy {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "user quota policy forbids auto-destruction",
        ));
    }
    Ok(())
}

fn build_quota_reservation_request(
    cmd: &CommandEnvelope,
    action_type: QuotaActionType,
    tenant_user_id: UserId,
    cloud_account_id: Option<AccountId>,
) -> CoreResult<cp_domain::quotas::QuotaReservationRequest> {
    let idem_key = cmd
        .idempotency_key
        .as_ref()
        .map(|k| k.0.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("cmd_{}", cmd.request_id.0));

    let currency = cmd
        .payload
        .get("currency")
        .and_then(Value::as_str)
        .map(Currency::parse)
        .transpose()?
        .unwrap_or(Currency::USD);

    let items = if action_type.is_instance_creation() {
        let region = cmd
            .payload
            .get("region")
            .and_then(Value::as_str)
            .unwrap_or("us-east-1")
            .to_string();
        let bundle_id = cmd
            .payload
            .get("bundle_id")
            .and_then(Value::as_str)
            .unwrap_or("nano_3_0")
            .to_string();
        let blueprint_id = cmd
            .payload
            .get("blueprint_id")
            .and_then(Value::as_str)
            .unwrap_or("ubuntu_24_04")
            .to_string();
        let count = cmd
            .payload
            .get("count")
            .and_then(Value::as_u64)
            .and_then(|c| u32::try_from(c).ok())
            .filter(|&c| c > 0)
            .unwrap_or(1);

        let unit_price = if let Some(minor) = cmd
            .payload
            .get("unit_monthly_price_minor")
            .and_then(Value::as_i64)
        {
            let scale = cmd
                .payload
                .get("unit_monthly_price_scale")
                .and_then(Value::as_u64)
                .and_then(|s| u8::try_from(s).ok())
                .unwrap_or(Money::DEFAULT_SCALE);
            let p_cur = cmd
                .payload
                .get("unit_monthly_price_currency")
                .and_then(Value::as_str)
                .map(Currency::parse)
                .transpose()?
                .unwrap_or(currency);
            Some(Money::new(minor, scale, p_cur)?)
        } else {
            None
        };

        vec![QuotaReservationItem {
            region,
            bundle_id,
            blueprint_id,
            unit_monthly_price: unit_price,
            count,
        }]
    } else {
        Vec::new()
    };

    let delta_count = if CommandKind::parse(&cmd.action).ok() == Some(CommandKind::BatchAction) {
        let batch_ids = extract_batch_instance_ids(cmd)?;
        if batch_ids.is_empty() || batch_ids.len() > 200 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "batch must contain between 1 and 200 target instances",
            ));
        }
        u32::try_from(batch_ids.len()).unwrap_or(200)
    } else {
        u32::try_from(cmd.target_resources.len().max(1)).unwrap_or(1)
    };

    Ok(cp_domain::quotas::QuotaReservationRequest {
        tenant_user_id,
        cloud_account_id,
        idempotency_key: idem_key,
        action_type,
        items,
        delta_count,
        currency_override: Some(currency),
    })
}

fn resolve_quota_request_currency(
    req: &cp_domain::quotas::QuotaReservationRequest,
) -> CoreResult<Currency> {
    let mut cur = req.currency_override;
    for item in &req.items {
        if let Some(price) = item.unit_monthly_price {
            if price.amount_minor < 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "unit_monthly_price must be non-negative",
                ));
            }
            match cur {
                Some(c) if c != price.currency => {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "all items in a quota reservation must share one currency",
                    ));
                }
                None => cur = Some(price.currency),
                _ => {}
            }
        }
    }
    Ok(cur.unwrap_or(Currency::USD))
}

fn is_allowed_in_list(list: &Option<Vec<String>>, value: &str) -> bool {
    match list {
        None => true,
        Some(allowed) => allowed.iter().any(|v| v == "*" || v == value),
    }
}

async fn evaluate_and_insert_quotas_in_tx(
    ltx: &mut LockedReservationTx<'_>,
    req: &cp_domain::quotas::QuotaReservationRequest,
    authz_ctx: &CommandAuthzContext,
    now: DateTime<Utc>,
) -> CoreResult<Vec<QuotaReservationId>> {
    let resolved_grant = authz_ctx.primary_grant.as_ref();
    let resolved_account_id = authz_ctx.cloud_account_id;
    let (instances_delta, daily_creates_delta, daily_ip_rotations_delta, ddns_bindings_delta) =
        match req.action_type {
            QuotaActionType::CreateInstance
            | QuotaActionType::RestoreSnapshot
            | QuotaActionType::CloneInstance => {
                if req.items.is_empty() {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "instance quota reservation requires at least one item",
                    ));
                }
                let mut total: i32 = 0;
                for item in &req.items {
                    let c = i32::try_from(item.count.max(1)).map_err(|_| {
                        CoreError::new(ErrorCode::ValidationError, "item count overflows i32")
                    })?;
                    total = total.checked_add(c).ok_or_else(|| {
                        CoreError::new(ErrorCode::ValidationError, "total count overflows i32")
                    })?;
                }
                (total, total, 0, 0)
            }
            QuotaActionType::RotateIp => {
                let c = i32::try_from(req.delta_count.max(1)).map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "rotate_ip count overflows i32")
                })?;
                (0, 0, c, 0)
            }
            QuotaActionType::BindDdns => {
                let c = i32::try_from(req.delta_count.max(1)).map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "bind_ddns count overflows i32")
                })?;
                (0, 0, 0, c)
            }
        };

    let resolved_currency = resolve_quota_request_currency(req)?;
    let mut total_cost_money = Money::new(0, Money::DEFAULT_SCALE, resolved_currency)?;
    for item in &req.items {
        if let Some(price) = item.unit_monthly_price {
            let cnt = i64::from(item.count);
            let scaled = price
                .amount_minor
                .checked_mul(cnt)
                .ok_or_else(|| CoreError::new(ErrorCode::ValidationError, "item cost overflow"))?;
            let item_money = Money::new(scaled, price.scale, price.currency)?;
            total_cost_money = total_cost_money.checked_add(&item_money)?;
        }
    }

    let next_day_utc = next_utc_midnight(now);
    let next_month_utc = next_utc_month_start(now);

    let subject = ltx
        .subject
        .as_ref()
        .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "target user does not exist"))?;
    if subject.deleted_at.is_some() {
        return Err(CoreError::new(ErrorCode::NotFound, "target user deleted"));
    }
    if subject.status == "expired" || subject.expires_at.is_some_and(|exp| exp <= now) {
        return Err(QuotaError::rejected(QuotaRejection {
            code: QuotaViolationCode::UserExpired,
            dimension: "expires_at".to_string(),
            limit: subject.expires_at.map(|d| d.to_rfc3339()),
            used: Some(now.to_rfc3339()),
            reserved: None,
            requested: None,
            reset_at_utc: None,
            message: "User account validity has expired".to_string(),
        })
        .into());
    }
    if subject.status == "disabled" {
        return Err(QuotaError::rejected(QuotaRejection {
            code: QuotaViolationCode::UserDisabled,
            dimension: "status".to_string(),
            limit: None,
            used: None,
            reserved: None,
            requested: None,
            reset_at_utc: None,
            message: "User account is disabled".to_string(),
        })
        .into());
    }

    let quota = ltx.quota.as_ref().ok_or_else(|| {
        let (code, dim) = match req.action_type {
            QuotaActionType::RotateIp => (
                QuotaViolationCode::QuotaExceededIpRotation,
                "daily_ip_rotations",
            ),
            QuotaActionType::BindDdns => (QuotaViolationCode::QuotaExceededDdns, "ddns_records"),
            _ => (QuotaViolationCode::QuotaExceededInstanceCount, "instances"),
        };
        CoreError::from(QuotaError::rejected(QuotaRejection {
            code,
            dimension: dim.to_string(),
            limit: Some("0".to_string()),
            used: Some("0".to_string()),
            reserved: Some("0".to_string()),
            requested: Some(req.delta_count.max(1).to_string()),
            reset_at_utc: None,
            message: "No user quota configured (default deny)".to_string(),
        }))
    })?;

    if let Some(valid_until) = quota.valid_until {
        if valid_until <= now {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::UserExpired,
                dimension: "valid_until".to_string(),
                limit: Some(valid_until.to_rfc3339()),
                used: Some(now.to_rfc3339()),
                reserved: None,
                requested: None,
                reset_at_utc: None,
                message: format!("User quota expired at {}", valid_until.to_rfc3339()),
            })
            .into());
        }
    }

    for item in &req.items {
        if !is_allowed_in_list(&quota.allowed_regions, &item.region)
            || resolved_grant.is_some_and(|g| !is_allowed_in_list(&g.allowed_regions, &item.region))
        {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaExceededRegion,
                dimension: "allowed_regions".to_string(),
                limit: Some(format!("{:?}", quota.allowed_regions)),
                used: None,
                reserved: None,
                requested: Some(item.region.clone()),
                reset_at_utc: None,
                message: format!("Region '{}' is not in allowed regions", item.region),
            })
            .into());
        }
        if !is_allowed_in_list(&quota.allowed_bundles, &item.bundle_id)
            || resolved_grant
                .is_some_and(|g| !is_allowed_in_list(&g.allowed_bundles, &item.bundle_id))
        {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaExceededBundle,
                dimension: "allowed_bundles".to_string(),
                limit: Some(format!("{:?}", quota.allowed_bundles)),
                used: None,
                reserved: None,
                requested: Some(item.bundle_id.clone()),
                reset_at_utc: None,
                message: format!("Bundle '{}' is not in allowed bundles", item.bundle_id),
            })
            .into());
        }
        if !is_allowed_in_list(&quota.allowed_blueprints, &item.blueprint_id)
            || resolved_grant
                .is_some_and(|g| !is_allowed_in_list(&g.allowed_blueprints, &item.blueprint_id))
        {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaExceededBlueprint,
                dimension: "allowed_blueprints".to_string(),
                limit: Some(format!("{:?}", quota.allowed_blueprints)),
                used: None,
                reserved: None,
                requested: Some(item.blueprint_id.clone()),
                reset_at_utc: None,
                message: format!(
                    "Blueprint '{}' is not in allowed blueprints",
                    item.blueprint_id
                ),
            })
            .into());
        }
        if let (Some(max_price), Some(unit_price)) =
            (quota.max_bundle_price, item.unit_monthly_price)
        {
            let max_norm = Money::from_decimal(max_price.to_decimal(), max_price.currency)?;
            let unit_norm = Money::from_decimal(unit_price.to_decimal(), unit_price.currency)?;
            if unit_price.currency != max_price.currency
                || unit_norm.amount_minor > max_norm.amount_minor
            {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededPrice,
                    dimension: "max_instance_price".to_string(),
                    limit: Some(format!("{} {}", max_price.to_decimal(), max_price.currency)),
                    used: None,
                    reserved: None,
                    requested: Some(format!(
                        "{} {}",
                        unit_price.to_decimal(),
                        unit_price.currency
                    )),
                    reset_at_utc: None,
                    message: "Requested bundle exceeds max_instance_price".to_string(),
                })
                .into());
            }
        }
    }

    if instances_delta > 0 {
        let used = ltx.counter.active_instances_count;
        let reserved = ltx.counter.reserved_instances_count;
        if used + reserved + instances_delta > quota.max_instances {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaExceededInstanceCount,
                dimension: "instances".to_string(),
                limit: Some(quota.max_instances.to_string()),
                used: Some(used.to_string()),
                reserved: Some(reserved.to_string()),
                requested: Some(instances_delta.to_string()),
                reset_at_utc: None,
                message: format!(
                    "Instance count quota exceeded: limit={}, used={}, reserved={}, requested={}",
                    quota.max_instances, used, reserved, instances_delta
                ),
            })
            .into());
        }
    }

    if daily_creates_delta > 0 {
        let used = ltx.counter.daily_creates_used;
        let reserved = ltx.counter.daily_creates_reserved;
        if used + reserved + daily_creates_delta > quota.max_daily_creates {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaExceededDailyCreates,
                dimension: "daily_creates".to_string(),
                limit: Some(quota.max_daily_creates.to_string()),
                used: Some(used.to_string()),
                reserved: Some(reserved.to_string()),
                requested: Some(daily_creates_delta.to_string()),
                reset_at_utc: Some(next_day_utc),
                message: format!(
                    "Daily create quota exceeded: limit={}, used={}, reserved={}, requested={}",
                    quota.max_daily_creates, used, reserved, daily_creates_delta
                ),
            })
            .into());
        }
    }

    if req.action_type.is_instance_creation() {
        if let Some(traffic_limit) = quota.monthly_traffic_bytes {
            if ltx.monthly_traffic_used_bytes >= traffic_limit {
                return Err(QuotaError::rejected(QuotaRejection {
                    code: QuotaViolationCode::QuotaExceededTraffic,
                    dimension: "monthly_traffic_bytes".to_string(),
                    limit: Some(traffic_limit.to_string()),
                    used: Some(ltx.monthly_traffic_used_bytes.to_string()),
                    reserved: Some("0".to_string()),
                    requested: Some("1".to_string()),
                    reset_at_utc: Some(next_month_utc),
                    message: "Monthly traffic quota exceeded".to_string(),
                })
                .into());
            }
        }
    }

    if req.action_type.is_instance_creation() {
        check_monthly_budget_in_tx(
            ltx,
            quota,
            total_cost_money,
            resolved_currency,
            next_month_utc,
        )?;
    }

    if daily_ip_rotations_delta > 0 {
        let used = ltx.counter.daily_ip_rotations_used;
        let reserved = ltx.counter.daily_ip_rotations_reserved;
        if used + reserved + daily_ip_rotations_delta > quota.max_daily_ip_rotations {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaExceededIpRotation,
                dimension: "daily_ip_rotations".to_string(),
                limit: Some(quota.max_daily_ip_rotations.to_string()),
                used: Some(used.to_string()),
                reserved: Some(reserved.to_string()),
                requested: Some(daily_ip_rotations_delta.to_string()),
                reset_at_utc: Some(next_day_utc),
                message: "Daily IP rotation quota exceeded".to_string(),
            })
            .into());
        }
    }

    if ddns_bindings_delta > 0 {
        let used = ltx.counter.ddns_bindings_used;
        let reserved = ltx.counter.ddns_bindings_reserved;
        if used + reserved + ddns_bindings_delta > quota.max_ddns_bindings {
            return Err(QuotaError::rejected(QuotaRejection {
                code: QuotaViolationCode::QuotaExceededDdns,
                dimension: "ddns_records".to_string(),
                limit: Some(quota.max_ddns_bindings.to_string()),
                used: Some(used.to_string()),
                reserved: Some(reserved.to_string()),
                requested: Some(ddns_bindings_delta.to_string()),
                reset_at_utc: None,
                message: "DDNS binding quota exceeded".to_string(),
            })
            .into());
        }
    }

    ltx.counter.reserved_instances_count = ltx
        .counter
        .reserved_instances_count
        .checked_add(instances_delta)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "reserved_instances_count overflow",
            )
        })?;
    ltx.counter.daily_creates_reserved = ltx
        .counter
        .daily_creates_reserved
        .checked_add(daily_creates_delta)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "daily_creates_reserved overflow",
            )
        })?;
    ltx.counter.daily_ip_rotations_reserved = ltx
        .counter
        .daily_ip_rotations_reserved
        .checked_add(daily_ip_rotations_delta)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "daily_ip_rotations_reserved overflow",
            )
        })?;
    ltx.counter.ddns_bindings_reserved = ltx
        .counter
        .ddns_bindings_reserved
        .checked_add(ddns_bindings_delta)
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::ValidationError,
                "ddns_bindings_reserved overflow",
            )
        })?;

    if resolved_currency == ltx.counter.budget_currency && ltx.month_utc == ltx.counter.budget_month
    {
        ltx.counter.monthly_cost_reserved = ltx
            .counter
            .monthly_cost_reserved
            .checked_add(&total_cost_money)?;
    }

    let mut inserted_ids = Vec::new();
    if authz_ctx.batch_targets.is_empty() {
        let reservation_account_id = if ltx.grant.is_some() || resolved_grant.is_some() {
            req.cloud_account_id.or(resolved_account_id)
        } else {
            None
        };
        let params = InsertQuotaReservationParams {
            tenant_user_id: req.tenant_user_id,
            cloud_account_id: reservation_account_id,
            idempotency_key: req.idempotency_key.clone(),
            action_type: req.action_type.as_db_str().to_string(),
            instances_delta,
            daily_creates_delta,
            daily_ip_rotations_delta,
            ddns_bindings_delta,
            cost_delta: total_cost_money.to_decimal(),
            cost_currency: resolved_currency,
            quota_date_utc: ltx.today_utc,
            quota_month_utc: ltx.month_utc,
        };
        let row = sqlx::query(
            "INSERT INTO quota_reservations (
                tenant_user_id, cloud_account_id, idempotency_key, action_type,
                instances_delta, daily_creates_delta, daily_ip_rotations_delta,
                ddns_bindings_delta, cost_delta, cost_currency, quota_date_utc, quota_month_utc, status
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'reserved')
             RETURNING id",
        )
        .bind(params.tenant_user_id.0)
        .bind(params.cloud_account_id.map(|a| a.0))
        .bind(&params.idempotency_key)
        .bind(&params.action_type)
        .bind(params.instances_delta)
        .bind(params.daily_creates_delta)
        .bind(params.daily_ip_rotations_delta)
        .bind(params.ddns_bindings_delta)
        .bind(params.cost_delta)
        .bind(params.cost_currency.as_str())
        .bind(params.quota_date_utc)
        .bind(params.quota_month_utc)
        .fetch_one(&mut *ltx.tx)
        .await
        .map_err(|e| map_sqlx_db_err("insert quota_reservations in tx", e))?;
        inserted_ids.push(QuotaReservationId(
            row.try_get("id")
                .map_err(|e| map_sqlx_db_err("res id", e))?,
        ));
    } else {
        // Insert 1 independent quota_reservations row per child job in the batch so
        // partial/mixed outcomes commit/release/hold each child independently!
        let target_count = i32::try_from(authz_ctx.batch_targets.len())
            .unwrap_or(1)
            .max(1);
        let unit_inst = if instances_delta > 0 {
            instances_delta / target_count
        } else {
            0
        };
        let unit_creates = if daily_creates_delta > 0 {
            daily_creates_delta / target_count
        } else {
            0
        };
        let unit_ip_rot = if daily_ip_rotations_delta > 0 {
            daily_ip_rotations_delta / target_count
        } else {
            0
        };
        let unit_ddns = if ddns_bindings_delta > 0 {
            ddns_bindings_delta / target_count
        } else {
            0
        };
        let unit_cost_minor = total_cost_money.amount_minor / i64::from(target_count);
        let unit_cost = Money::new(unit_cost_minor, total_cost_money.scale, resolved_currency)?;

        for inst in &authz_ctx.batch_targets {
            let child_acc = authz_ctx
                .grants_by_account
                .contains_key(&inst.cloud_account_id)
                .then_some(inst.cloud_account_id);
            let child_idem = format!("{}:{}", req.idempotency_key, inst.id.0);
            let row = sqlx::query(
                "INSERT INTO quota_reservations (
                    tenant_user_id, cloud_account_id, idempotency_key, action_type,
                    instances_delta, daily_creates_delta, daily_ip_rotations_delta,
                    ddns_bindings_delta, cost_delta, cost_currency, quota_date_utc, quota_month_utc, status
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'reserved')
                 RETURNING id",
            )
            .bind(req.tenant_user_id.0)
            .bind(child_acc.map(|a| a.0))
            .bind(&child_idem)
            .bind(req.action_type.as_db_str())
            .bind(unit_inst)
            .bind(unit_creates)
            .bind(unit_ip_rot)
            .bind(unit_ddns)
            .bind(unit_cost.to_decimal())
            .bind(resolved_currency.as_str())
            .bind(ltx.today_utc)
            .bind(ltx.month_utc)
            .fetch_one(&mut *ltx.tx)
            .await
            .map_err(|e| map_sqlx_db_err("insert batch child quota_reservations in tx", e))?;
            inserted_ids.push(QuotaReservationId(
                row.try_get("id")
                    .map_err(|e| map_sqlx_db_err("child res id", e))?,
            ));
        }
    }

    sqlx::query(
        "UPDATE user_quota_counters SET
            active_instances_count = $2,
            reserved_instances_count = $3,
            daily_create_utc_date = $4,
            daily_creates_used = $5,
            daily_creates_reserved = $6,
            daily_ip_rot_utc_date = $7,
            daily_ip_rotations_used = $8,
            daily_ip_rotations_reserved = $9,
            ddns_bindings_used = $10,
            ddns_bindings_reserved = $11,
            budget_month = $12,
            budget_currency = $13,
            monthly_cost_committed = $14,
            monthly_cost_reserved = $15,
            updated_at = now()
         WHERE tenant_user_id = $1",
    )
    .bind(ltx.counter.tenant_user_id.0)
    .bind(ltx.counter.active_instances_count)
    .bind(ltx.counter.reserved_instances_count)
    .bind(ltx.counter.daily_create_utc_date)
    .bind(ltx.counter.daily_creates_used)
    .bind(ltx.counter.daily_creates_reserved)
    .bind(ltx.counter.daily_ip_rot_utc_date)
    .bind(ltx.counter.daily_ip_rotations_used)
    .bind(ltx.counter.daily_ip_rotations_reserved)
    .bind(ltx.counter.ddns_bindings_used)
    .bind(ltx.counter.ddns_bindings_reserved)
    .bind(ltx.counter.budget_month)
    .bind(ltx.counter.budget_currency.as_str())
    .bind(ltx.counter.monthly_cost_committed.to_decimal())
    .bind(ltx.counter.monthly_cost_reserved.to_decimal())
    .execute(&mut *ltx.tx)
    .await
    .map_err(|e| map_sqlx_db_err("update user_quota_counters in tx", e))?;

    Ok(inserted_ids)
}
fn check_monthly_budget_in_tx(
    ltx: &LockedReservationTx<'_>,
    quota: &UserQuota,
    requested_cost: Money,
    resolved_currency: Currency,
    next_month_utc: DateTime<Utc>,
) -> CoreResult<()> {
    check_monthly_budget_and_pause_policies(
        quota,
        &ltx.counter,
        ltx.month_utc,
        &ltx.currency_aggregates,
        &ltx.currency_aggregate,
        &ltx.pause_budgets,
        requested_cost.to_decimal(),
        resolved_currency,
        next_month_utc,
    )
    .map_err(CoreError::from)
}

#[allow(clippy::too_many_arguments)]
async fn insert_jobs_and_batch_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    cmd: &CommandEnvelope,
    kind: CommandKind,
    batch_inner_kind: Option<CommandKind>,
    authz_ctx: &CommandAuthzContext,
    quota_reservation_ids: &[QuotaReservationId],
    trigger_source: TriggerSource,
    policy_ctx: Option<(Uuid, i64)>,
    now: DateTime<Utc>,
) -> CoreResult<(Option<BatchId>, Option<JobId>, Vec<JobId>)> {
    let is_breaker_emergency_stop = kind == CommandKind::StopInstance
        && cmd.payload.get("safety_policy").and_then(Value::as_str)
            == Some("breaker_emergency_force_stop");
    let priority_lane = if is_breaker_emergency_stop {
        JobPriorityLane::ProtectionCritical
    } else {
        cmd.payload
            .get("priority_lane")
            .and_then(Value::as_str)
            .map(parse_priority_lane)
            .unwrap_or_else(|| default_lane_for_kind(kind))
    };
    let lane_i16 = priority_lane_as_i16(priority_lane);
    let priority = cmd
        .payload
        .get("priority")
        .and_then(Value::as_i64)
        .and_then(|p| i32::try_from(p).ok())
        .unwrap_or(100);
    let max_attempts = cmd
        .payload
        .get("max_attempts")
        .and_then(Value::as_i64)
        .and_then(|m| i32::try_from(m).ok())
        .unwrap_or(4)
        .max(1);
    let deadline_at = now + ChronoDuration::seconds(300);
    let policy_version = policy_ctx
        .map(|(_, v)| v)
        .or_else(|| cmd.payload.get("policy_version").and_then(Value::as_i64));
    let dedupe_key = cmd
        .payload
        .get("dedupe_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if kind == CommandKind::BatchAction {
        let inner = batch_inner_kind.ok_or_else(|| {
            CoreError::new(ErrorCode::ValidationError, "missing batch inner action")
        })?;
        let total_items = i32::try_from(authz_ctx.batch_targets.len())
            .map_err(|_| CoreError::new(ErrorCode::ValidationError, "batch too large"))?;
        let batch_row = sqlx::query(
            "INSERT INTO job_batches (
                tenant_user_id, actor_user_id, action_type, total_items, status
             ) VALUES ($1, $2, $3, $4, 'queued')
             RETURNING id",
        )
        .bind(authz_ctx.effective_owner_user_id.0)
        .bind(cmd.principal.user_id.0)
        .bind(inner.job_action_str())
        .bind(total_items)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_sqlx_db_err("insert job_batches in tx", e))?;
        let batch_id = BatchId(
            batch_row
                .try_get("id")
                .map_err(|e| map_sqlx_db_err("batch id", e))?,
        );

        let sequential = cmd
            .payload
            .get("sequential")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut job_ids = Vec::with_capacity(authz_ctx.batch_targets.len());
        for (idx, inst) in authz_ctx.batch_targets.iter().enumerate() {
            let mut input_ref = cmd.payload.clone();
            if let Some(obj) = input_ref.as_object_mut() {
                obj.insert("cloud_name".to_string(), json!(inst.cloud_name));
                obj.insert("region".to_string(), json!(inst.region));
                if let Some(ref arn) = inst.arn {
                    obj.insert("expected_arn".to_string(), json!(arn));
                }
                obj.insert(
                    "expected_token_version".to_string(),
                    json!(cmd.principal.token_version),
                );
                obj.insert(
                    "expected_owner_user_id".to_string(),
                    json!(inst.tenant_user_id.map(|u| u.0)),
                );
                obj.insert("batch_index".to_string(), json!(idx));
                obj.insert("sequential".to_string(), json!(sequential));
                if let Some(qres_id) = quota_reservation_ids.get(idx).copied() {
                    obj.insert("quota_reservation_id".to_string(), json!(qres_id.0));
                }
                if let Some(gv) = authz_ctx.primary_grant.as_ref().map(|g| g.grant_version) {
                    obj.insert("expected_grant_version".to_string(), json!(gv));
                }
            }
            let item_dedupe = dedupe_key.as_ref().map(|dk| format!("{dk}:{}", inst.id.0));

            let job_id: Uuid = sqlx::query_scalar(
                "INSERT INTO jobs (
                    batch_id, tenant_user_id, actor_user_id, cloud_account_id, instance_id,
                    target_resource_generation, policy_version, action_type, trigger_source,
                    dedupe_key, status, priority_lane, priority, next_run_at, deadline_at,
                    max_attempts, input_ref, request_id
                 ) VALUES (
                    $1, $2, $3, $4, $5,
                    $6, $7, $8, $9,
                    $10, 'queued', $11, $12, $13, $14,
                    $15, $16, $17
                 )
                 RETURNING id",
            )
            .bind(batch_id.0)
            .bind(
                inst.tenant_user_id
                    .map(|u| u.0)
                    .unwrap_or(authz_ctx.effective_owner_user_id.0),
            )
            .bind(cmd.principal.user_id.0)
            .bind(inst.cloud_account_id.0)
            .bind(inst.id.0)
            .bind(inst.resource_generation)
            .bind(policy_version)
            .bind(inner.job_action_str())
            .bind(trigger_source_as_str(trigger_source))
            .bind(item_dedupe)
            .bind(lane_i16)
            .bind(priority)
            .bind(now)
            .bind(deadline_at)
            .bind(max_attempts)
            .bind(&input_ref)
            .bind(&cmd.request_id.0)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| map_sqlx_db_err("insert batch job in tx", e))?;

            job_ids.push(JobId(job_id));
        }

        return Ok((Some(batch_id), job_ids.first().copied(), job_ids));
    }

    let mut input_ref = cmd.payload.clone();
    if let Some(obj) = input_ref.as_object_mut() {
        obj.insert(
            "expected_token_version".to_string(),
            json!(cmd.principal.token_version),
        );
        obj.insert(
            "expected_owner_user_id".to_string(),
            json!(authz_ctx.effective_owner_user_id.0),
        );
        if let Some(qres_id) = quota_reservation_ids.first().copied() {
            obj.insert("quota_reservation_id".to_string(), json!(qres_id.0));
        }
        if let Some(gv) = authz_ctx.primary_grant.as_ref().map(|g| g.grant_version) {
            obj.insert("expected_grant_version".to_string(), json!(gv));
        }
        if let Some(arn) = authz_ctx.before_state.get("arn").and_then(Value::as_str) {
            obj.entry("expected_arn".to_string())
                .or_insert_with(|| json!(arn));
        }
        if let Some(cname) = authz_ctx
            .before_state
            .get("cloud_name")
            .and_then(Value::as_str)
        {
            obj.entry("cloud_name".to_string())
                .or_insert_with(|| json!(cname));
        }
        if let Some(ref reg) = authz_ctx.region {
            obj.entry("region".to_string())
                .or_insert_with(|| json!(reg));
        }
    }

    let job_uuid: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (
            batch_id, tenant_user_id, actor_user_id, cloud_account_id, instance_id,
            target_resource_generation, policy_version, action_type, trigger_source,
            dedupe_key, status, priority_lane, priority, next_run_at, deadline_at,
            max_attempts, input_ref, request_id
         ) VALUES (
            NULL, $1, $2, $3, $4,
            $5, $6, $7, $8,
            $9, 'queued', $10, $11, $12, $13,
            $14, $15, $16
         )
         RETURNING id",
    )
    .bind(authz_ctx.effective_owner_user_id.0)
    .bind(cmd.principal.user_id.0)
    .bind(authz_ctx.cloud_account_id.map(|a| a.0))
    .bind(authz_ctx.primary_instance_id.map(|i| i.0))
    .bind(authz_ctx.primary_resource_generation)
    .bind(policy_version)
    .bind(kind.job_action_str())
    .bind(trigger_source_as_str(trigger_source))
    .bind(dedupe_key)
    .bind(lane_i16)
    .bind(priority)
    .bind(now)
    .bind(deadline_at)
    .bind(max_attempts)
    .bind(&input_ref)
    .bind(&cmd.request_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| map_sqlx_db_err("insert job in tx", e))?;

    let job_id = JobId(job_uuid);
    Ok((None, Some(job_id), vec![job_id]))
}

fn extract_instance_id(cmd: &CommandEnvelope) -> CoreResult<InstanceId> {
    if let Some(id_str) = cmd
        .target_resources
        .iter()
        .find(|r| r.resource_type == ResourceKind::Instance)
        .map(|r| r.resource_id.as_str())
    {
        let uuid = Uuid::parse_str(id_str).map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                "invalid target instance UUID in target_resources",
            )
        })?;
        return Ok(InstanceId(uuid));
    }
    parse_required_uuid(&cmd.payload, "instance_id").map(InstanceId)
}

fn extract_batch_instance_ids(cmd: &CommandEnvelope) -> CoreResult<Vec<InstanceId>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for r in &cmd.target_resources {
        if r.resource_type == ResourceKind::Instance {
            let uuid = Uuid::parse_str(&r.resource_id).map_err(|_| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "invalid instance UUID in target_resources",
                )
            })?;
            let id = InstanceId(uuid);
            if seen.insert(id) {
                out.push(id);
            }
        }
    }
    if out.is_empty() {
        if let Some(arr) = cmd.payload.get("instance_ids").and_then(Value::as_array) {
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ValidationError,
                        "instance_ids must be an array of UUID strings",
                    )
                })?;
                let uuid = Uuid::parse_str(s).map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "invalid instance_id UUID")
                })?;
                let id = InstanceId(uuid);
                if seen.insert(id) {
                    out.push(id);
                }
            }
        }
    }
    Ok(out)
}

fn parse_required_uuid(payload: &Value, field: &str) -> CoreResult<Uuid> {
    let raw = payload.get(field).and_then(Value::as_str).ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("missing required UUID field '{field}'"),
        )
    })?;
    Uuid::parse_str(raw).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid UUID in field '{field}'"),
        )
    })
}

fn parse_optional_uuid(payload: &Value, field: &str) -> CoreResult<Option<Uuid>> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => Uuid::parse_str(s.trim()).map(Some).map_err(|_| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid UUID in field '{field}'"),
            )
        }),
        Some(_) => Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("field '{field}' must be a UUID string"),
        )),
    }
}

fn default_lane_for_kind(kind: CommandKind) -> JobPriorityLane {
    match kind {
        CommandKind::DestroyInstance | CommandKind::AutoDestroyEnable => {
            JobPriorityLane::ProtectionCritical
        }
        CommandKind::CreateInstance
        | CommandKind::CloneInstance
        | CommandKind::RestoreSnapshot
        | CommandKind::StartInstance
        | CommandKind::StopInstance
        | CommandKind::RebootInstance
        | CommandKind::RotateIp
        | CommandKind::UnlockProtection
        | CommandKind::LockProtection
        | CommandKind::BatchAction => JobPriorityLane::Interactive,
        _ => JobPriorityLane::Scheduled,
    }
}

fn parse_priority_lane(raw: &str) -> JobPriorityLane {
    match raw.trim() {
        "protection_critical" | "protection_breaker" => JobPriorityLane::ProtectionCritical,
        "interactive" => JobPriorityLane::Interactive,
        "scheduled" => JobPriorityLane::Scheduled,
        "background_collect" | "discovery_rollup" => JobPriorityLane::BackgroundCollect,
        _ => JobPriorityLane::Interactive,
    }
}

fn priority_lane_to_str(lane: JobPriorityLane) -> &'static str {
    match lane {
        JobPriorityLane::ProtectionCritical => "protection_critical",
        JobPriorityLane::Interactive => "interactive",
        JobPriorityLane::Scheduled => "scheduled",
        JobPriorityLane::BackgroundCollect => "background_collect",
    }
}

fn priority_lane_as_i16(lane: JobPriorityLane) -> i16 {
    match lane {
        JobPriorityLane::ProtectionCritical => 0,
        JobPriorityLane::Interactive => 1,
        JobPriorityLane::Scheduled => 2,
        JobPriorityLane::BackgroundCollect => 3,
    }
}

fn trigger_source_as_str(ts: TriggerSource) -> &'static str {
    match ts {
        TriggerSource::Api => "api",
        TriggerSource::Ui => "ui",
        TriggerSource::Schedule => "schedule",
        TriggerSource::TrafficPolicy => "traffic_policy",
        TriggerSource::CostPolicy => "cost_policy",
        TriggerSource::SystemSync => "system_sync",
        TriggerSource::Cli => "cli",
    }
}

fn entry_point_for_identity(id: AuthIdentityType) -> AuditEntryPoint {
    match id {
        AuthIdentityType::Session => AuditEntryPoint::Ui,
        AuthIdentityType::ApiToken => AuditEntryPoint::ApiToken,
        AuthIdentityType::Cli => AuditEntryPoint::Cli,
        AuthIdentityType::Scheduler => AuditEntryPoint::Scheduler,
        AuthIdentityType::System => AuditEntryPoint::Worker,
    }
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
            format!("unexpected power_state in DB: {other}"),
        )),
    }
}

fn parse_lifecycle_state(raw: &str) -> CoreResult<InstanceLifecycleState> {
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
            format!("unexpected lifecycle_state in DB: {other}"),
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
            format!("unexpected ownership_status in DB: {other}"),
        )),
    }
}

fn map_serde_err(e: serde_json::Error) -> CoreError {
    CoreError::new(
        ErrorCode::ValidationError,
        format!("JSON serialization error: {e}"),
    )
}

fn map_sqlx_db_err(op: &str, err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(
                ErrorCode::ResourceConflict,
                format!("{op}: duplicate active resource or dedupe conflict"),
            );
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("{op}: {err}"))
}
