//! Task C09: System info, operational metrics, encrypted backups, backup schedule,
//! verification, isolated restore, maintenance mode, and post-restore reconciliation routes.

use crate::common::{
    canonical_params_digest_str, canonical_request_digest, compute_target_scope_digest,
    digest_str_to_bytes, set_request_id_header, ApiError, AppState, AuthContext, ConfirmationToken,
    OptionalIdempotencyKey, PaginationParams, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::{
    extract::{Extension, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use cp_core::{
    AccountId, BackupId, BackupRecordEntity, CoreError, CoreResult, ErrorCode, JobState,
    MaintenanceAndReconciliationRepo, PaginationMeta, ReconciliationService, ResourceGenerationRef,
    ResourceKind,
};
use cp_db::repos::c09::{BackupScheduleConfigDto, C09Repo, DbIdempotencyResolution};
use cp_jobs::commands::SyncCommandSpec;
use cp_jobs::operations::{
    create_encrypted_backup, execute_isolated_restore, sha256_bytes, validate_backup_schedule,
    verify_backup_and_record, verify_backup_archive, BackupStorageSink, CloudReconcileProbe,
    LocalFilesystemBackupSink, OperationalMetrics, OperationsReconciliationService,
    OpsMetricsContext, RestoreBackupRequest, TracingBackupFailureNotifier,
    CURRENT_EXPECTED_SCHEMA_VERSION,
};
use cp_providers::secrets::{MasterKey, MasterKeyRing};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

static FALLBACK_START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// Runtime services injected via Axum `Extension<Arc<C09HttpServices>>` for C09 endpoints.
#[derive(Clone)]
pub struct C09HttpServices {
    pub repo: C09Repo,
    pub reconciliation: Arc<OperationsReconciliationService>,
    pub metrics: Arc<OperationalMetrics>,
    pub backup_dir: PathBuf,
    pub backup_key_ring: Option<MasterKeyRing>,
    pub master_key_for_check: Option<MasterKey>,
    pub database_url: Option<String>,
    pub target_restore_database_url: Option<String>,
    pub storage_sink: Arc<dyn BackupStorageSink>,
    pub expected_schema_version: String,
    pub dns_enabled: bool,
    pub notifications_enabled: bool,
    pub bootstrapped: Arc<AtomicBool>,
    pub started_at: Instant,
}

impl std::fmt::Debug for C09HttpServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C09HttpServices")
            .field("backup_dir", &self.backup_dir)
            .field("has_backup_key_ring", &self.backup_key_ring.is_some())
            .field("has_database_url", &self.database_url.is_some())
            .field("expected_schema_version", &self.expected_schema_version)
            .finish()
    }
}

impl C09HttpServices {
    #[must_use]
    pub fn new(repo: C09Repo, backup_dir: impl Into<PathBuf>) -> Self {
        let reconciliation = Arc::new(OperationsReconciliationService::new(repo.clone()));
        Self {
            repo,
            reconciliation,
            metrics: Arc::new(OperationalMetrics::new()),
            backup_dir: backup_dir.into(),
            backup_key_ring: None,
            master_key_for_check: None,
            database_url: None,
            target_restore_database_url: None,
            storage_sink: Arc::new(LocalFilesystemBackupSink),
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            dns_enabled: false,
            notifications_enabled: false,
            bootstrapped: Arc::new(AtomicBool::new(true)),
            started_at: Instant::now(),
        }
    }

    #[must_use]
    pub fn with_database_url(mut self, url: impl Into<String>) -> Self {
        let u = url.into();
        if self.target_restore_database_url.is_none() {
            self.target_restore_database_url = Some(u.clone());
        }
        self.database_url = Some(u);
        self
    }

    #[must_use]
    pub fn with_target_restore_database_url(mut self, url: impl Into<String>) -> Self {
        self.target_restore_database_url = Some(url.into());
        self
    }

    #[must_use]
    pub fn with_backup_key_ring(mut self, ring: MasterKeyRing) -> Self {
        self.backup_key_ring = Some(ring);
        self
    }

    #[must_use]
    pub fn with_master_key_for_check(mut self, key: MasterKey) -> Self {
        self.master_key_for_check = Some(key);
        self
    }

    #[must_use]
    pub fn with_storage_sink(mut self, sink: Arc<dyn BackupStorageSink>) -> Self {
        self.storage_sink = sink;
        self
    }

    #[must_use]
    pub fn with_reconcile_probe(mut self, probe: Arc<dyn CloudReconcileProbe>) -> Self {
        self.reconciliation =
            Arc::new(OperationsReconciliationService::new(self.repo.clone()).with_probe(probe));
        self
    }

    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<OperationalMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    #[must_use]
    pub fn with_expected_schema_version(mut self, version: impl Into<String>) -> Self {
        self.expected_schema_version = version.into();
        self
    }

    #[must_use]
    pub fn with_feature_flags(
        mut self,
        dns_enabled: bool,
        notifications_enabled: bool,
        bootstrapped: bool,
    ) -> Self {
        self.dns_enabled = dns_enabled;
        self.notifications_enabled = notifications_enabled;
        self.bootstrapped.store(bootstrapped, Ordering::SeqCst);
        self
    }
}

/// Pre-mounted zero-argument C09 router for `cp_http::routes::build_router`.
/// Note: `/system/health/live` and `/system/health/ready` are already mounted in `routes/mod.rs`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/system/info", get(get_system_info))
        .route("/system/metrics", get(get_system_metrics))
        .route("/system/backups", get(list_backups).post(create_backup))
        .route(
            "/system/backups/schedule",
            get(get_backup_schedule).put(update_backup_schedule),
        )
        .route("/system/backups/{id}/verify", post(verify_backup))
        .route("/system/backups/{id}/restore", post(restore_backup))
        .route(
            "/system/maintenance",
            get(get_maintenance_status).post(set_maintenance_mode),
        )
        .route("/system/reconciliation", get(get_reconciliation_state))
        .route("/system/reconciliation/run", post(run_reconciliation))
        .route(
            "/system/reconciliation/resume-mutations",
            post(resume_mutations),
        )
}

/// Convenience router attaching `C09HttpServices` as an Axum `Extension`.
pub fn router_with_services(services: Arc<C09HttpServices>) -> Router<AppState> {
    router().layer(Extension(services))
}

#[derive(Debug, Serialize)]
struct SystemInfoResponse {
    version: String,
    git_commit: String,
    arch: String,
    bootstrapped: bool,
    maintenance_mode: bool,
    uptime_seconds: u64,
    dns_enabled: bool,
    notifications_enabled: bool,
}

async fn get_system_info(
    State(app_state): State<AppState>,
    auth: AuthContext,
    services: Option<Extension<Arc<C09HttpServices>>>,
) -> Result<Response, ApiError> {
    let start = FALLBACK_START.get_or_init(Instant::now);
    let (bootstrapped, maintenance_mode, uptime_seconds, dns_enabled, notifications_enabled) =
        match services {
            Some(Extension(svc)) => {
                let maint = svc
                    .repo
                    .get_maintenance_status()
                    .await
                    .map(|m| m.enabled)
                    .unwrap_or(false);
                (
                    svc.bootstrapped.load(Ordering::SeqCst),
                    maint,
                    svc.started_at.elapsed().as_secs(),
                    svc.dns_enabled,
                    svc.notifications_enabled,
                )
            }
            None => (true, false, start.elapsed().as_secs(), false, false),
        };

    let body = SystemInfoResponse {
        version: app_state.version.to_string(),
        git_commit: option_env!("CLOUDPILOT_GIT_COMMIT")
            .unwrap_or("dev")
            .to_string(),
        arch: std::env::consts::ARCH.to_string(),
        bootstrapped,
        maintenance_mode,
        uptime_seconds,
        dns_enabled,
        notifications_enabled,
    };

    let mut resp = (StatusCode::OK, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
struct MetricsQuery {
    format: Option<String>,
}

async fn get_system_metrics(
    auth: AuthContext,
    Query(query): Query<MetricsQuery>,
    headers: HeaderMap,
    services: Option<Extension<Arc<C09HttpServices>>>,
) -> Result<Response, ApiError> {
    let started = Instant::now();
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let wants_json = query.format.as_deref() == Some("json")
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("application/json"));

    let (metrics, ctx) = match services {
        Some(Extension(svc)) => {
            let _ = svc
                .metrics
                .sample_from_repo(&svc.repo, Some(&auth.principal))
                .await;
            let maint = svc
                .repo
                .get_maintenance_status()
                .await
                .map(|m| m.enabled)
                .unwrap_or(false);
            let pool = svc.repo.pool();
            let ctx = OpsMetricsContext {
                bootstrapped: svc.bootstrapped.load(Ordering::SeqCst),
                maintenance_mode: maint,
                uptime_seconds: svc.started_at.elapsed().as_secs(),
                db_pool_size: pool.size(),
                db_pool_idle: pool.num_idle() as u32,
            };
            svc.metrics.record_http_request(200, started.elapsed());
            (Arc::clone(&svc.metrics), ctx)
        }
        None => {
            let metrics = Arc::new(OperationalMetrics::new());
            metrics.record_http_request(200, started.elapsed());
            let ctx = OpsMetricsContext {
                bootstrapped: true,
                maintenance_mode: false,
                uptime_seconds: FALLBACK_START.get_or_init(Instant::now).elapsed().as_secs(),
                db_pool_size: 0,
                db_pool_idle: 0,
            };
            (metrics, ctx)
        }
    };

    let mut resp = if wants_json {
        (StatusCode::OK, Json(metrics.render_json(&ctx))).into_response()
    } else {
        (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            metrics.render_prometheus(&ctx),
        )
            .into_response()
    };
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

#[derive(Debug, Serialize)]
struct BackupItemDto {
    id: String,
    status: cp_core::BackupStatus,
    encrypted: bool,
    size_bytes: i64,
    manifest_sha256: String,
    storage_target: String,
    key_version: i32,
    verified_at: Option<chrono::DateTime<Utc>>,
    created_at: chrono::DateTime<Utc>,
}

impl From<BackupRecordEntity> for BackupItemDto {
    fn from(e: BackupRecordEntity) -> Self {
        Self {
            id: e.id.to_string(),
            status: e.status,
            encrypted: true,
            size_bytes: e.size_bytes,
            manifest_sha256: e.manifest_sha256,
            storage_target: e.storage_target,
            key_version: e.encryption_key_version,
            verified_at: e.verified_at,
            created_at: e.started_at,
        }
    }
}

async fn list_backups(
    auth: AuthContext,
    pagination: PaginationParams,
    services: Option<Extension<Arc<C09HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;

    let resolved = pagination
        .resolve_sort(&["created_at"], "created_at", "id")
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let (items, next_cursor, has_more, total_count) = svc
        .repo
        .list_backups_paginated(
            &auth.principal,
            pagination.limit,
            pagination.cursor.as_deref(),
            resolved.sort_dir,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dto_items: Vec<BackupItemDto> = items.into_iter().map(BackupItemDto::from).collect();
    let payload = json!({
        "items": dto_items,
        "pagination": PaginationMeta {
            limit: pagination.limit,
            next_cursor,
            has_more,
            total_count: Some(total_count),
            sort_by: "created_at".to_string(),
            sort_dir: resolved.sort_dir,
        }
    });

    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
struct CreateBackupRequest {
    backup_type: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn run_c09_bus_mutation<T, F, Fut>(
    maybe_c12: Option<Extension<C12CommandDeps>>,
    svc: &C09HttpServices,
    auth: &AuthContext,
    idem_key: Option<cp_core::IdempotencyKey>,
    action: &str,
    target: Option<&str>,
    digest_params: &Value,
    bypass_maintenance_gate: bool,
    accepted_api_scopes: Vec<&'static str>,
    op: F,
) -> Result<Response, ApiError>
where
    T: serde::Serialize + Send,
    F: FnOnce() -> Fut + Send,
    Fut: std::future::Future<Output = CoreResult<(u16, T)>> + Send,
{
    let req_dig = canonical_request_digest(action, target, digest_params)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let request_digest =
        digest_str_to_bytes(&req_dig).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(Extension(c12)) = maybe_c12 {
        let spec = SyncCommandSpec {
            principal: auth.principal.clone(),
            request_id: auth.request_id.clone(),
            idempotency_key: idem_key,
            action: action.to_string(),
            request_digest,
            cloud_account_id: None,
            beneficiary_user_id: None,
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate,
            allow_readonly_self_service: false,
            accepted_api_scopes,
            audit_action: None,
        };
        let outcome = c12
            .bus
            .execute_sync_command(spec, op)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &auth.request_id));
    }

    if let Some(ref key) = idem_key {
        match svc
            .repo
            .begin_idempotency(&auth.principal, action, &key.0, &request_digest)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        {
            DbIdempotencyResolution::ProceedNew => {}
            DbIdempotencyResolution::Replay {
                http_status,
                response_body,
            } => {
                return Ok(replay_response(
                    http_status,
                    response_body,
                    &key.0,
                    &auth.request_id,
                ));
            }
            DbIdempotencyResolution::ConflictDigestMismatch
            | DbIdempotencyResolution::ConflictInProgress => {
                return Err(ApiError::new(
                    CoreError::new(
                        ErrorCode::IdempotencyKeyConflict,
                        format!("Idempotency-Key conflict for {action}"),
                    ),
                    auth.request_id.clone(),
                ));
            }
        }
    }

    let (status_code, body) = op()
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let body_json = serde_json::to_value(&body).map_err(|e| {
        ApiError::new(
            CoreError::new(
                ErrorCode::InternalError,
                format!("serialize response failed: {e}"),
            ),
            auth.request_id.clone(),
        )
    })?;
    if let Some(ref key) = idem_key {
        let _ = svc
            .repo
            .complete_idempotency(&auth.principal, action, &key.0, status_code, &body_json)
            .await;
    }

    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
    let mut resp = (status, Json(body_json)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn create_backup(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    services: Option<Extension<Arc<C09HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    body: Option<Json<CreateBackupRequest>>,
) -> Result<Response, ApiError> {
    let started = Instant::now();
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;

    let backup_type = body
        .as_ref()
        .and_then(|b| b.0.backup_type.as_deref())
        .unwrap_or("manual")
        .to_string();

    let svc_c = Arc::clone(&svc);
    let auth_c = auth.clone();
    let bt_c = backup_type.clone();
    run_c09_bus_mutation(
        maybe_c12,
        &svc,
        &auth,
        idem_key,
        "system.backup.create",
        None,
        &json!({ "backup_type": backup_type }),
        true,
        vec!["backups:write", "admin", "*"],
        move || async move {
            let db_url = svc_c.database_url.as_deref().ok_or_else(|| {
                CoreError::new(
                    ErrorCode::DatabaseError,
                    "Backup database connection URL is not configured",
                )
            })?;
            let key_ring = svc_c.backup_key_ring.as_ref().ok_or_else(|| {
                CoreError::new(
                    ErrorCode::EncryptionError,
                    "Dedicated backup_key keyring is not configured",
                )
            })?;
            let schedule = svc_c.repo.get_backup_schedule();
            let summary = create_encrypted_backup(
                &svc_c.repo,
                db_url,
                &svc_c.backup_dir,
                key_ring,
                svc_c.master_key_for_check.as_ref(),
                &bt_c,
                Some(&auth_c.principal),
                schedule.external_storage_uri.as_deref(),
                svc_c.storage_sink.as_ref(),
                Some(&TracingBackupFailureNotifier),
            )
            .await
            .inspect_err(|e| {
                svc_c
                    .metrics
                    .record_http_request(e.code.http_status(), started.elapsed());
            })?;

            svc_c
                .metrics
                .set_last_backup_timestamp(summary.manifest.created_at_utc.timestamp());
            svc_c.metrics.record_http_request(202, started.elapsed());

            Ok((
                StatusCode::ACCEPTED.as_u16(),
                json!({
                    "job_id": Value::Null,
                    "batch_id": Value::Null,
                    "status": JobState::Succeeded,
                    "status_url": "/api/v1/system/backups",
                    "message": format!("Encrypted backup {} created", summary.backup_id),
                    "backup_id": summary.backup_id.to_string(),
                    "manifest_sha256": summary.manifest.manifest_sha256,
                }),
            ))
        },
    )
    .await
}

async fn get_backup_schedule(
    auth: AuthContext,
    services: Option<Extension<Arc<C09HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;
    let cfg = svc.repo.get_backup_schedule();
    let mut resp = (StatusCode::OK, Json(cfg)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn update_backup_schedule(
    auth: AuthContext,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    services: Option<Extension<Arc<C09HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Json(payload): Json<BackupScheduleConfigDto>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_recent_reauth(Utc::now())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;

    validate_backup_schedule(&payload).map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let digest_params = serde_json::to_value(&payload).unwrap_or_else(|_| json!({}));
    let svc_c = Arc::clone(&svc);
    run_c09_bus_mutation(
        maybe_c12,
        &svc,
        &auth,
        idem_key,
        "system.backup.schedule.update",
        None,
        &digest_params,
        false,
        vec!["backups:write", "admin", "*"],
        move || async move {
            let updated = svc_c.repo.set_backup_schedule(payload)?;
            Ok((StatusCode::OK.as_u16(), updated))
        },
    )
    .await
}

async fn verify_backup(
    auth: AuthContext,
    Path(id_raw): Path<String>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    services: Option<Extension<Arc<C09HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;

    let backup_uuid = Uuid::parse_str(&id_raw).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "invalid backup id UUID"),
            auth.request_id.clone(),
        )
    })?;
    let backup_id = BackupId(backup_uuid);
    let svc_c = Arc::clone(&svc);
    let auth_c = auth.clone();
    let target = backup_id.to_string();
    run_c09_bus_mutation(
        maybe_c12,
        &svc,
        &auth,
        idem_key,
        "system.backup.verify",
        Some(&target),
        &json!({}),
        true,
        vec!["backups:write", "admin", "*"],
        move || async move {
            let record = svc_c
                .repo
                .get_backup_by_id(Some(&auth_c.principal), backup_id)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Backup record not found"))?;
            let key_ring = svc_c.backup_key_ring.as_ref().ok_or_else(|| {
                CoreError::new(
                    ErrorCode::EncryptionError,
                    "Dedicated backup_key keyring is not configured",
                )
            })?;
            let archive_path =
                resolve_archive_path(&svc_c.backup_dir, &record.entity.storage_target, backup_id);
            let report = verify_backup_and_record(
                &svc_c.repo,
                Some(&auth_c.principal),
                backup_id,
                archive_path,
                key_ring,
                &svc_c.expected_schema_version,
                Some(&TracingBackupFailureNotifier),
            )
            .await?;

            Ok((
                StatusCode::ACCEPTED.as_u16(),
                json!({
                    "job_id": Value::Null,
                    "batch_id": Value::Null,
                    "status": JobState::Succeeded,
                    "status_url": format!("/api/v1/system/backups/{backup_id}"),
                    "message": "Backup integrity and decryption verified without mutating live DB",
                    "backup_id": report.backup_id.to_string(),
                    "schema_version": report.schema_version,
                    "key_version": report.key_version,
                    "verified_at": report.verified_at,
                }),
            ))
        },
    )
    .await
}

#[derive(Debug, Deserialize)]
struct BackupRestoreHttpRequest {
    enable_maintenance_mode: bool,
    confirm_session_revocation: bool,
    #[serde(default = "default_true")]
    freeze_uncertain_grants: bool,
}

const fn default_true() -> bool {
    true
}

async fn restore_backup(
    auth: AuthContext,
    Path(id_raw): Path<String>,
    ConfirmationToken(confirm_token): ConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    services: Option<Extension<Arc<C09HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Json(body): Json<BackupRestoreHttpRequest>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_recent_reauth(Utc::now())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;

    if !body.enable_maintenance_mode || !body.confirm_session_revocation {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                "enable_maintenance_mode and confirm_session_revocation must both be true",
            ),
            auth.request_id.clone(),
        ));
    }

    let backup_uuid = Uuid::parse_str(&id_raw).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::ValidationError, "invalid backup id UUID"),
            auth.request_id.clone(),
        )
    })?;
    let backup_id = BackupId(backup_uuid);
    let target = backup_id.to_string();
    let digest_params = json!({
        "enable_maintenance_mode": body.enable_maintenance_mode,
        "confirm_session_revocation": body.confirm_session_revocation,
        "freeze_uncertain_grants": body.freeze_uncertain_grants,
    });
    let svc_c = Arc::clone(&svc);
    let auth_c = auth.clone();
    run_c09_bus_mutation(
        maybe_c12,
        &svc,
        &auth,
        idem_key,
        "system.backup.restore",
        Some(&target),
        &digest_params,
        true,
        vec!["backups:write", "admin", "*"],
        move || async move {
            let maint = svc_c.repo.get_maintenance_status().await?;
            if !maint.enabled {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "maintenance_mode must be enabled before restoring a backup",
                ));
            }
            let token_hash = sha256_bytes(confirm_token.as_bytes());
            let target_digest_str = compute_target_scope_digest(&[ResourceGenerationRef {
                resource_type: ResourceKind::Backup,
                resource_id: backup_id.to_string(),
                generation: 1,
            }])?;
            let target_digest = digest_str_to_bytes(&target_digest_str)?;
            let params_digest_str = canonical_params_digest_str(&json!({
                "enable_maintenance_mode": body.enable_maintenance_mode,
                "confirm_session_revocation": body.confirm_session_revocation,
                "freeze_uncertain_grants": body.freeze_uncertain_grants,
            }))?;
            let params_digest = digest_str_to_bytes(&params_digest_str)?;

            svc_c
                .repo
                .verify_confirmation_token(
                    &auth_c.principal,
                    &token_hash,
                    "system.backup.restore",
                    &target_digest,
                    &params_digest,
                    false,
                )
                .await?;

            let record = svc_c
                .repo
                .get_backup_by_id(Some(&auth_c.principal), backup_id)
                .await?
                .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "Backup record not found"))?;
            let key_ring = svc_c.backup_key_ring.as_ref().ok_or_else(|| {
                CoreError::new(
                    ErrorCode::EncryptionError,
                    "Dedicated backup_key keyring is not configured",
                )
            })?;
            let target_db_url = svc_c
                .target_restore_database_url
                .as_deref()
                .or(svc_c.database_url.as_deref())
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::DatabaseError,
                        "Target database URL for restore is not configured",
                    )
                })?;

            let archive_path =
                resolve_archive_path(&svc_c.backup_dir, &record.entity.storage_target, backup_id);
            verify_backup_archive(&archive_path, key_ring, &svc_c.expected_schema_version)?;

            svc_c
                .repo
                .verify_confirmation_token(
                    &auth_c.principal,
                    &token_hash,
                    "system.backup.restore",
                    &target_digest,
                    &params_digest,
                    true,
                )
                .await?;

            let outcome = execute_isolated_restore(
                &svc_c.repo,
                Some(&auth_c.principal),
                &RestoreBackupRequest {
                    archive_path,
                    target_database_url: target_db_url.to_string(),
                    backup_key_ring: key_ring.clone(),
                    master_key_for_check: svc_c.master_key_for_check.clone(),
                    expected_schema_version: svc_c.expected_schema_version.clone(),
                    require_maintenance_mode: true,
                    freeze_uncertain_grants: body.freeze_uncertain_grants,
                    confirmed_unrevoked_grants: None,
                    known_revoked_grants: None,
                },
                Some(&TracingBackupFailureNotifier),
            )
            .await?;

            Ok((
                StatusCode::ACCEPTED.as_u16(),
                json!({
                    "job_id": Value::Null,
                    "batch_id": Value::Null,
                    "status": JobState::Succeeded,
                    "status_url": "/api/v1/system/reconciliation",
                    "message": "Restore completed; all sessions/tokens invalidated and mutations paused for reconciliation",
                    "backup_id": outcome.backup_id.to_string(),
                    "lockdown": outcome.lockdown,
                }),
            ))
        },
    )
    .await
}

async fn get_maintenance_status(
    auth: AuthContext,
    services: Option<Extension<Arc<C09HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;
    let status = svc
        .repo
        .get_maintenance_status()
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let mut resp = (StatusCode::OK, Json(status)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct SetMaintenanceModeHttpRequest {
    enabled: bool,
    reason: Option<String>,
}

async fn set_maintenance_mode(
    auth: AuthContext,
    ConfirmationToken(confirm_token): ConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    services: Option<Extension<Arc<C09HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    Json(body): Json<SetMaintenanceModeHttpRequest>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_recent_reauth(Utc::now())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;

    let digest_params = json!({
        "enabled": body.enabled,
        "reason": body.reason,
    });
    let svc_c = Arc::clone(&svc);
    let auth_c = auth.clone();
    run_c09_bus_mutation(
        maybe_c12,
        &svc,
        &auth,
        idem_key,
        "system.maintenance.set",
        None,
        &digest_params,
        true,
        vec!["system:write", "admin", "*"],
        move || async move {
            let token_hash = sha256_bytes(confirm_token.as_bytes());
            let target_digest_str = compute_target_scope_digest(&[])?;
            let target_digest = digest_str_to_bytes(&target_digest_str)?;
            let params_digest_str = canonical_params_digest_str(&json!({
                "enabled": body.enabled,
                "reason": body.reason,
            }))?;
            let params_digest = digest_str_to_bytes(&params_digest_str)?;

            svc_c
                .repo
                .verify_confirmation_token(
                    &auth_c.principal,
                    &token_hash,
                    "system.maintenance.set",
                    &target_digest,
                    &params_digest,
                    true,
                )
                .await?;

            let status = svc_c
                .repo
                .set_maintenance_mode(&auth_c.principal, body.enabled, body.reason.as_deref())
                .await?;
            Ok((StatusCode::OK.as_u16(), status))
        },
    )
    .await
}

async fn get_reconciliation_state(
    auth: AuthContext,
    services: Option<Extension<Arc<C09HttpServices>>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;
    let state = svc
        .reconciliation
        .get_state(&auth.principal)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let mut resp = (StatusCode::OK, Json(state)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
struct RunReconciliationHttpRequest {
    account_ids: Option<Vec<String>>,
    #[serde(default = "default_true")]
    include_dns: bool,
    #[serde(default = "default_true")]
    include_jobs: bool,
    reason: Option<String>,
}

async fn run_reconciliation(
    auth: AuthContext,
    ConfirmationToken(confirm_token): ConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    services: Option<Extension<Arc<C09HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    body: Option<Json<RunReconciliationHttpRequest>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_recent_reauth(Utc::now())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;

    let req = body.map(|b| b.0).unwrap_or(RunReconciliationHttpRequest {
        account_ids: None,
        include_dns: true,
        include_jobs: true,
        reason: None,
    });

    let parsed_accounts = match req.account_ids.as_ref() {
        Some(raw_ids) => {
            let mut parsed = Vec::with_capacity(raw_ids.len());
            for s in raw_ids {
                let u = Uuid::parse_str(s).map_err(|_| {
                    ApiError::new(
                        CoreError::new(ErrorCode::ValidationError, "invalid account_id UUID"),
                        auth.request_id.clone(),
                    )
                })?;
                parsed.push(AccountId(u));
            }
            Some(parsed)
        }
        None => None,
    };

    let digest_params = json!({
        "account_ids": req.account_ids,
        "include_dns": req.include_dns,
        "include_jobs": req.include_jobs,
        "reason": req.reason,
    });
    let svc_c = Arc::clone(&svc);
    let auth_c = auth.clone();
    run_c09_bus_mutation(
        maybe_c12,
        &svc,
        &auth,
        idem_key,
        "system.reconciliation.run",
        None,
        &digest_params,
        true,
        vec!["system:write", "admin", "*"],
        move || async move {
            let token_hash = sha256_bytes(confirm_token.as_bytes());
            let target_digest_str = compute_target_scope_digest(&[])?;
            let target_digest = digest_str_to_bytes(&target_digest_str)?;
            let params_digest_str = canonical_params_digest_str(&json!({
                "account_ids": req.account_ids,
                "include_dns": req.include_dns,
                "include_jobs": req.include_jobs,
                "reason": req.reason,
            }))?;
            let params_digest = digest_str_to_bytes(&params_digest_str)?;

            svc_c
                .repo
                .verify_confirmation_token(
                    &auth_c.principal,
                    &token_hash,
                    "system.reconciliation.run",
                    &target_digest,
                    &params_digest,
                    true,
                )
                .await?;

            let state = svc_c
                .reconciliation
                .run_reconciliation(
                    &auth_c.principal,
                    parsed_accounts.as_deref(),
                    req.include_dns,
                    req.include_jobs,
                    req.reason.as_deref(),
                )
                .await?;

            Ok((
                StatusCode::ACCEPTED.as_u16(),
                json!({
                    "job_id": Value::Null,
                    "batch_id": Value::Null,
                    "status": JobState::Succeeded,
                    "status_url": "/api/v1/system/reconciliation",
                    "message": "Read-only reconciliation sweep completed",
                    "reconciliation_state": state,
                }),
            ))
        },
    )
    .await
}

#[derive(Debug, Default, Deserialize)]
struct ResumeMutationsHttpRequest {
    #[serde(default = "default_true")]
    confirm_reconciliation_reviewed: bool,
    note: Option<String>,
}

async fn resume_mutations(
    auth: AuthContext,
    ConfirmationToken(confirm_token): ConfirmationToken,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    services: Option<Extension<Arc<C09HttpServices>>>,
    maybe_c12: Option<Extension<C12CommandDeps>>,
    body: Option<Json<ResumeMutationsHttpRequest>>,
) -> Result<Response, ApiError> {
    auth.require_super_admin()
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    auth.require_recent_reauth(Utc::now())
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let svc = require_services(services, &auth)?;

    let req = body.map(|b| b.0).unwrap_or(ResumeMutationsHttpRequest {
        confirm_reconciliation_reviewed: true,
        note: None,
    });
    if !req.confirm_reconciliation_reviewed {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                "confirm_reconciliation_reviewed must be true to resume mutations",
            ),
            auth.request_id.clone(),
        ));
    }

    let digest_params = json!({
        "confirm_reconciliation_reviewed": req.confirm_reconciliation_reviewed,
        "note": req.note,
    });
    let svc_c = Arc::clone(&svc);
    let auth_c = auth.clone();
    run_c09_bus_mutation(
        maybe_c12,
        &svc,
        &auth,
        idem_key,
        "system.reconciliation.resume",
        None,
        &digest_params,
        true,
        vec!["system:write", "admin", "*"],
        move || async move {
            let token_hash = sha256_bytes(confirm_token.as_bytes());
            let target_digest_str = compute_target_scope_digest(&[])?;
            let target_digest = digest_str_to_bytes(&target_digest_str)?;
            let params_digest_str = canonical_params_digest_str(&json!({
                "confirm_reconciliation_reviewed": req.confirm_reconciliation_reviewed,
                "note": req.note,
            }))?;
            let params_digest = digest_str_to_bytes(&params_digest_str)?;

            svc_c
                .repo
                .verify_confirmation_token(
                    &auth_c.principal,
                    &token_hash,
                    "system.reconciliation.resume",
                    &target_digest,
                    &params_digest,
                    true,
                )
                .await?;

            let state = svc_c
                .reconciliation
                .resume_mutations(&auth_c.principal, req.note.as_deref())
                .await?;
            Ok((StatusCode::OK.as_u16(), state))
        },
    )
    .await
}

fn require_services(
    services: Option<Extension<Arc<C09HttpServices>>>,
    auth: &AuthContext,
) -> Result<Arc<C09HttpServices>, ApiError> {
    services.map(|Extension(s)| s).ok_or_else(|| {
        ApiError::new(
            CoreError::new(
                ErrorCode::DatabaseError,
                "C09 operations service extension is not mounted",
            ),
            auth.request_id.clone(),
        )
    })
}

fn resolve_archive_path(
    backup_dir: &std::path::Path,
    storage_target: &str,
    id: BackupId,
) -> PathBuf {
    let local_candidate = backup_dir.join(format!("{id}.cpbak"));
    if local_candidate.exists() {
        return local_candidate;
    }
    if let Some(p) = storage_target.strip_prefix("file://") {
        let path = PathBuf::from(p);
        if path.exists() {
            return path;
        }
    }
    local_candidate
}

#[allow(dead_code)]
fn replay_response(
    status_code: u16,
    body: Value,
    idem_key: &str,
    request_id: &cp_core::RequestId,
) -> Response {
    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
    let mut resp = (status, Json(body)).into_response();
    set_request_id_header(resp.headers_mut(), request_id);
    if let Ok(val) = HeaderValue::from_str(idem_key) {
        resp.headers_mut()
            .insert(X_IDEMPOTENCY_REPLAYED_HEADER.clone(), val);
    }
    resp
}
