//! Task D01: Compute instance creation, regional bundles/blueprints catalog,
//! cost & quota preview, and versioned launch templates HTTP routes (`VM-01`).

use crate::common::{
    canonical_request_digest, digest_str_to_bytes, set_request_id_header, ApiError, AppState,
    AuthContext, ExtractedRequestId, IdempotencyCompletion, IdempotencyRecordStatus,
    IdempotencyReplayEnvelope, IdempotencyResolution, IdempotencyStore, InMemoryIdempotencyStore,
    OptionalConfirmationToken, OptionalIdempotencyKey, PaginatedResponse, PaginationParams,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use crate::routes::c12::{sync_outcome_to_response, C12CommandDeps};
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use cp_core::{
    AccountId, AuthPrincipal, BatchId, CoreError, CoreResult, ErrorCode, InstancePlatform,
    JobPriorityLane, JobState, LightsailClient, PageRequest, QuotaReservationId, RequestId,
    SecretCipher,
};
use cp_db::repos::c02::C02Repo;
use cp_db::repos::c03::{C03Repo, PgPool};
use cp_db::repos::d01::{CreationBatchDetail, D01Repo};
use cp_domain::compute::create::{
    BlueprintCatalogItemDto, BundleCatalogItemDto, ComputeCreateService, CreateInstanceRequestDto,
    CreateTemplateRequestDto, InstancePreviewResponseDto, LaunchTemplateDto,
};
use cp_domain::quotas::{QuotaActionType, QuotaReservationItem, QuotaReservationRequest};
use cp_jobs::commands::{CreateInstanceCommand, PgCommandBus, SyncCommandSpec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

pub const CREATE_INSTANCE_ACTION: &str = "create_instance";
pub const CREATE_TEMPLATE_ACTION: &str = "create_template";
pub const UPDATE_TEMPLATE_ACTION: &str = "update_template";
pub const DELETE_TEMPLATE_ACTION: &str = "delete_template";
pub const CLONE_TEMPLATE_ACTION: &str = "clone_template";

#[derive(Clone)]
pub struct D01HttpDeps {
    pub service: Arc<ComputeCreateService>,
    pub idempotency: Arc<dyn IdempotencyStore>,
    pub command_bus: Option<Arc<PgCommandBus>>,
    pub auto_provision_on_create: bool,
}

impl std::fmt::Debug for D01HttpDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("D01HttpDeps")
            .field("service", &self.service)
            .field("has_command_bus", &self.command_bus.is_some())
            .field("auto_provision_on_create", &self.auto_provision_on_create)
            .finish()
    }
}

impl D01HttpDeps {
    #[must_use]
    pub fn from_pools(app_pool: PgPool, system_pool: PgPool) -> Self {
        let d01_repo = D01Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let c02_repo = C02Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let c03_repo = C03Repo::new(app_pool).with_system_pool(system_pool);
        let service = Arc::new(ComputeCreateService::new(d01_repo, c02_repo, c03_repo));
        Self::from_service(service)
    }

    #[must_use]
    pub fn from_service(service: Arc<ComputeCreateService>) -> Self {
        Self {
            service,
            idempotency: Arc::new(InMemoryIdempotencyStore::new()),
            command_bus: None,
            auto_provision_on_create: false,
        }
    }

    #[must_use]
    pub fn with_command_bus(mut self, bus: Arc<PgCommandBus>) -> Self {
        self.command_bus = Some(bus);
        self
    }

    #[must_use]
    pub fn with_idempotency_store(mut self, store: Arc<dyn IdempotencyStore>) -> Self {
        self.idempotency = store;
        self
    }

    #[must_use]
    pub fn with_lightsail_and_cipher(
        mut self,
        lightsail: Option<Arc<dyn LightsailClient>>,
        cipher: Option<Arc<dyn SecretCipher>>,
    ) -> Self {
        let mut svc = (*self.service).clone();
        if let Some(ls) = lightsail {
            svc = svc.with_lightsail(ls);
        }
        if let Some(c) = cipher {
            svc = svc.with_cipher(c);
        }
        self.service = Arc::new(svc);
        self
    }

    #[must_use]
    pub const fn with_auto_provision(mut self, enabled: bool) -> Self {
        self.auto_provision_on_create = enabled;
        self
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CatalogQuery {
    pub account_id: Option<String>,
    pub region: Option<String>,
    pub platform: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AsyncAcceptedDto {
    pub job_id: Option<String>,
    pub batch_id: Option<String>,
    pub status: JobState,
    pub status_url: String,
    pub message: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeletedTemplateDto {
    pub deleted: bool,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/catalog/bundles", get(list_bundles_handler))
        .route("/instances/bundles", get(list_bundles_handler))
        .route("/catalog/blueprints", get(list_blueprints_handler))
        .route("/instances/blueprints", get(list_blueprints_handler))
        .route("/instances/preview", post(preview_instance_handler))
        .route("/instances", post(create_instances_handler))
        .route("/instances/batches/{id}", get(get_creation_batch_handler))
        .route(
            "/templates",
            get(list_templates_handler).post(create_template_handler),
        )
        .route(
            "/templates/{id}",
            get(get_template_handler)
                .patch(update_template_handler)
                .delete(delete_template_handler),
        )
        .route("/templates/{id}/clone", post(clone_template_handler))
}

fn resolve_deps(
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    request_id: &RequestId,
) -> Result<(D01HttpDeps, Option<Arc<PgCommandBus>>), ApiError> {
    if let Some(Extension(deps)) = d01_ext {
        let bus = deps
            .command_bus
            .clone()
            .or_else(|| c12_ext.map(|Extension(c12)| c12.bus));
        return Ok((deps, bus));
    }
    if let Some(Extension(c12)) = c12_ext {
        let bus = Arc::clone(&c12.bus);
        let deps = D01HttpDeps::from_pools(bus.app_pool().clone(), bus.system_pool().clone())
            .with_command_bus(Arc::clone(&bus));
        return Ok((deps, Some(bus)));
    }
    Err(ApiError::new(
        CoreError::new(
            ErrorCode::InternalError,
            "D01 compute creation service is not configured",
        ),
        request_id.clone(),
    ))
}

fn require_read_scope(principal: &AuthPrincipal, request_id: &RequestId) -> Result<(), ApiError> {
    let ok = principal.has_scope("instances:read")
        || principal.has_scope("catalog:read")
        || principal.has_scope("templates:read")
        || principal.has_scope("read");
    if !ok {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "API token lacks read scope for compute catalog/templates",
            ),
            request_id.clone(),
        ));
    }
    Ok(())
}

fn require_write_role_and_scope(
    principal: &AuthPrincipal,
    scopes: &[&str],
    request_id: &RequestId,
) -> Result<(), ApiError> {
    if !principal.role.can_mutate() {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::Forbidden,
                "Read-only users cannot perform mutating operations",
            ),
            request_id.clone(),
        ));
    }
    let ok = scopes.iter().any(|s| principal.has_scope(s));
    if !ok {
        return Err(ApiError::new(
            CoreError::new(ErrorCode::Forbidden, "API token lacks required write scope"),
            request_id.clone(),
        ));
    }
    Ok(())
}

fn parse_optional_account_query(
    raw: Option<&str>,
    request_id: &RequestId,
) -> Result<Option<AccountId>, ApiError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => Uuid::parse_str(s).map(|u| Some(AccountId(u))).map_err(|_| {
            ApiError::new(
                CoreError::new(ErrorCode::ValidationError, "invalid account_id UUID")
                    .with_detail("account_id", "must be a valid UUID"),
                request_id.clone(),
            )
        }),
    }
}

fn parse_optional_platform_query(
    raw: Option<&str>,
    request_id: &RequestId,
) -> Result<Option<InstancePlatform>, ApiError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some("linux") => Ok(Some(InstancePlatform::Linux)),
        Some("windows") => Ok(Some(InstancePlatform::Windows)),
        Some(_) => Err(ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                "platform must be 'linux' or 'windows'",
            )
            .with_detail("platform", "must be 'linux' or 'windows'"),
            request_id.clone(),
        )),
    }
}

fn parse_uuid_path(raw: &str, field: &str, request_id: &RequestId) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        ApiError::new(
            CoreError::new(ErrorCode::ValidationError, format!("invalid {field} UUID"))
                .with_detail(field, "must be a valid UUID"),
            request_id.clone(),
        )
    })
}

fn parse_json_body<T: serde::de::DeserializeOwned>(
    bytes: &Bytes,
    request_id: &RequestId,
) -> Result<(T, Value), ApiError> {
    let raw_val: Value = serde_json::from_slice(bytes).map_err(|e| {
        ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid JSON body: {e}"),
            ),
            request_id.clone(),
        )
    })?;
    let typed: T = serde_json::from_value(raw_val.clone()).map_err(|e| {
        ApiError::new(
            CoreError::new(
                ErrorCode::ValidationError,
                format!("request validation failed: {e}"),
            ),
            request_id.clone(),
        )
    })?;
    Ok((typed, raw_val))
}

async fn list_bundles_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Query(q): Query<CatalogQuery>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth.principal, &request_id)?;
    let (deps, _) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    let account_id = parse_optional_account_query(q.account_id.as_deref(), &request_id)?;
    let platform = parse_optional_platform_query(q.platform.as_deref(), &request_id)?;

    let items: Vec<BundleCatalogItemDto> = deps
        .service
        .list_bundles(&auth.principal, account_id, q.region.as_deref(), platform)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut resp = (StatusCode::OK, Json(items)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn list_blueprints_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Query(q): Query<CatalogQuery>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth.principal, &request_id)?;
    let (deps, _) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    let account_id = parse_optional_account_query(q.account_id.as_deref(), &request_id)?;
    let platform = parse_optional_platform_query(q.platform.as_deref(), &request_id)?;

    let items: Vec<BlueprintCatalogItemDto> = deps
        .service
        .list_blueprints(&auth.principal, account_id, q.region.as_deref(), platform)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut resp = (StatusCode::OK, Json(items)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn preview_instance_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(_idem_key): OptionalIdempotencyKey,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_write_role_and_scope(
        &auth.principal,
        &["instances:write", "compute:create", "write", "*"],
        &request_id,
    )?;
    let (deps, _) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    let (req, _) = parse_json_body::<CreateInstanceRequestDto>(&body, &request_id)?;

    let preview: InstancePreviewResponseDto = deps
        .service
        .preview_create(&auth.principal, &req)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let mut resp = (StatusCode::OK, Json(preview)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn create_instances_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    OptionalConfirmationToken(confirmation_token): OptionalConfirmationToken,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_write_role_and_scope(
        &auth.principal,
        &["instances:write", "compute:create", "write", "*"],
        &request_id,
    )?;
    let (deps, bus_opt) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    let (req, raw_val) = parse_json_body::<CreateInstanceRequestDto>(&body, &request_id)?;

    let prepared = deps
        .service
        .prepare_create_command(&auth.principal, &req)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(bus) = bus_opt {
        let mut extra = serde_json::Map::new();
        extra.insert(
            "ip_address_type".to_string(),
            serde_json::to_value(prepared.ip_address_type).unwrap_or_else(|_| json!("dualstack")),
        );
        extra.insert("name_prefix".to_string(), json!(prepared.name_prefix));
        extra.insert("alias_prefix".to_string(), json!(prepared.alias_prefix));
        extra.insert(
            "protection_locked".to_string(),
            json!(prepared.protection_locked),
        );
        if let Some(kid) = prepared.ssh_key_id {
            extra.insert("ssh_key_id".to_string(), json!(kid));
        }
        if let Some(ref kp) = prepared.key_pair_name {
            extra.insert("key_pair_name".to_string(), json!(kp));
        }
        extra.insert(
            "generate_new_key".to_string(),
            json!(prepared.generate_new_key),
        );
        if let Some(ref sha) = prepared.user_data_sha256 {
            extra.insert("user_data_sha256".to_string(), json!(sha));
        }
        if let Some(tpl_id) = prepared.template_id {
            extra.insert("template_id".to_string(), json!(tpl_id));
        }
        if let Some(cred_id) = prepared.active_credential_id {
            extra.insert("credential_id".to_string(), json!(cred_id));
        }
        if !prepared.sanitized_tags.is_empty() {
            extra.insert("tags".to_string(), json!(prepared.sanitized_tags));
        }

        let outcome = bus
            .dispatch_create_instance(CreateInstanceCommand {
                principal: auth.principal.clone(),
                request_id: request_id.clone(),
                idempotency_key: idempotency_key.clone(),
                confirmation_token,
                source_ip: auth.source_ip,
                cloud_account_id: prepared.account_id,
                requested_owner_user_id: Some(prepared.effective_owner),
                region: prepared.region.clone(),
                availability_zone: prepared.availability_zone.clone(),
                bundle_id: prepared.bundle_id.clone(),
                blueprint_id: prepared.blueprint_id.clone(),
                cloud_name: prepared.name_prefix.clone(),
                unit_monthly_price: prepared.unit_monthly_price,
                currency: prepared.currency,
                count: prepared.count,
                dedupe_key: idempotency_key.as_ref().map(|k| k.0.clone()),
                priority_lane: JobPriorityLane::Interactive,
                notification: None,
                extra_payload: Value::Object(extra),
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;

        let qres_id = outcome
            .body
            .get("quota_reservation_id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
            .map(QuotaReservationId);

        let batch_id = if outcome.replayed {
            if let Some(qid) = qres_id {
                deps.service
                    .d01_repo()
                    .find_batch_by_quota_reservation(&auth.principal, qid)
                    .await
                    .ok()
                    .flatten()
                    .map(|b| b.id)
            } else {
                outcome.batch_id
            }
        } else {
            let new_batch_id = outcome.batch_id.unwrap_or_else(BatchId::new_v4);
            let batch_input = deps
                .service
                .build_batch_plan_input(&prepared, new_batch_id, qres_id);
            let _ = deps
                .service
                .d01_repo()
                .create_batch_and_plans(&auth.principal, &batch_input)
                .await
                .map_err(|e| ApiError::new(e, request_id.clone()))?;
            Some(new_batch_id)
        };

        let job_id_str = outcome.job_id.map(|j| j.0.to_string());
        let batch_id_str = batch_id.map(|b| b.0.to_string());
        let status_url = if let Some(ref bid) = batch_id_str {
            format!("/api/v1/instances/batches/{bid}")
        } else if let Some(ref jid) = job_id_str {
            format!("/api/v1/jobs/{jid}")
        } else {
            "/api/v1/jobs".to_string()
        };

        let dto = AsyncAcceptedDto {
            job_id: job_id_str,
            batch_id: batch_id_str,
            status: JobState::Queued,
            status_url,
            message: Some(if outcome.replayed {
                "Idempotent replay of instance creation request".to_string()
            } else {
                "Instance creation queued".to_string()
            }),
        };

        let mut resp = (StatusCode::ACCEPTED, Json(dto)).into_response();
        if outcome.replayed {
            resp.headers_mut().insert(
                X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
                HeaderValue::from_static("true"),
            );
        }
        set_request_id_header(resp.headers_mut(), &request_id);
        return Ok(resp);
    }

    // Fallback for isolated tests without PgCommandBus.
    let now = Utc::now();
    if let Some(ref idem_key) = idempotency_key {
        let digest = canonical_request_digest(CREATE_INSTANCE_ACTION, None, &raw_val)
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        match deps
            .idempotency
            .check_or_acquire(
                auth.principal.user_id,
                CREATE_INSTANCE_ACTION,
                idem_key,
                &digest,
                request_id.clone(),
                now,
            )
            .await?
        {
            IdempotencyResolution::Replay(replay) => {
                return Ok(replay_to_response(replay, &request_id));
            }
            IdempotencyResolution::Proceed => {}
        }
    }

    let idem_str = idempotency_key
        .as_ref()
        .map(|k| k.0.clone())
        .unwrap_or_else(|| format!("req_{}", request_id.0));

    let result: CoreResult<AsyncAcceptedDto> = async {
        if deps.auto_provision_on_create {
            let res = deps
                .service
                .create_and_provision(&auth.principal, &req, &idem_str)
                .await?;
            Ok(AsyncAcceptedDto {
                job_id: None,
                batch_id: Some(res.batch_id.0.to_string()),
                status: match res.status.as_str() {
                    "succeeded" => JobState::Succeeded,
                    "failed" => JobState::Failed,
                    "reconciling_unknown" => JobState::UnknownOutcome,
                    _ => JobState::Running,
                },
                status_url: format!("/api/v1/instances/batches/{}", res.batch_id.0),
                message: Some(format!(
                    "Provisioned {} succeeded, {} failed",
                    res.succeeded_count, res.failed_count
                )),
            })
        } else {
            let qres = deps
                .service
                .quota_service()
                .reserve_core(
                    &auth.principal,
                    QuotaReservationRequest::for_instance_op(
                        QuotaActionType::CreateInstance,
                        prepared.effective_owner,
                        prepared.account_id,
                        &idem_str,
                        vec![QuotaReservationItem {
                            region: prepared.region.clone(),
                            bundle_id: prepared.bundle_id.clone(),
                            blueprint_id: prepared.blueprint_id.clone(),
                            unit_monthly_price: prepared.unit_monthly_price,
                            count: prepared.count,
                        }],
                    ),
                )
                .await?;
            let batch_id = BatchId::new_v4();
            let batch_input =
                deps.service
                    .build_batch_plan_input(&prepared, batch_id, Some(qres.reservation_id));
            let _ = deps
                .service
                .d01_repo()
                .create_batch_and_plans(&auth.principal, &batch_input)
                .await?;
            Ok(AsyncAcceptedDto {
                job_id: None,
                batch_id: Some(batch_id.0.to_string()),
                status: JobState::Queued,
                status_url: format!("/api/v1/instances/batches/{}", batch_id.0),
                message: Some("Instance creation planned".to_string()),
            })
        }
    }
    .await;

    match result {
        Ok(dto) => {
            if let Some(ref idem_key) = idempotency_key {
                let body_val = serde_json::to_value(&dto).unwrap_or_else(|_| json!({}));
                let _ = deps
                    .idempotency
                    .record_response(
                        auth.principal.user_id,
                        CREATE_INSTANCE_ACTION,
                        idem_key,
                        IdempotencyCompletion {
                            status: IdempotencyRecordStatus::Terminal,
                            http_status: StatusCode::ACCEPTED,
                            response_body: body_val,
                            job_id: None,
                            batch_id: dto
                                .batch_id
                                .as_deref()
                                .and_then(|s| Uuid::parse_str(s).ok())
                                .map(BatchId),
                            now,
                        },
                    )
                    .await;
            }
            let mut resp = (StatusCode::ACCEPTED, Json(dto)).into_response();
            set_request_id_header(resp.headers_mut(), &request_id);
            Ok(resp)
        }
        Err(err) => Err(ApiError::new(err, request_id)),
    }
}

async fn get_creation_batch_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth.principal, &request_id)?;
    let (deps, _) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    let batch_uuid = parse_uuid_path(&id, "batch_id", &request_id)?;
    let detail: CreationBatchDetail = deps
        .service
        .d01_repo()
        .get_creation_batch(&auth.principal, BatchId(batch_uuid))
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "Creation batch not found"),
                request_id.clone(),
            )
        })?;

    let mut resp = (StatusCode::OK, Json(detail)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn list_templates_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    pagination: PaginationParams,
) -> Result<Response, ApiError> {
    require_read_scope(&auth.principal, &request_id)?;
    let (deps, _) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    if let Some(ref sb) = pagination.sort_by {
        if sb != "created_at" && sb != "name" {
            return Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    "sort_by must be 'created_at' or 'name'",
                )
                .with_detail("sort_by", "must be 'created_at' or 'name'"),
                request_id,
            ));
        }
    }

    let page_req = PageRequest {
        limit: pagination.limit,
        cursor: pagination.cursor.clone(),
        sort_by: pagination.sort_by.clone(),
        sort_dir: Some(pagination.sort_dir),
    };
    let (items, meta) = deps
        .service
        .list_templates(&auth.principal, &page_req)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    let payload = PaginatedResponse {
        items,
        pagination: meta,
    };
    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn get_template_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_read_scope(&auth.principal, &request_id)?;
    let (deps, _) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    let tpl_id = parse_uuid_path(&id, "template_id", &request_id)?;

    let tpl: LaunchTemplateDto = deps
        .service
        .get_template(&auth.principal, tpl_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "Launch template not found"),
                request_id.clone(),
            )
        })?;

    let mut resp = (StatusCode::OK, Json(tpl)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn create_template_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_write_role_and_scope(
        &auth.principal,
        &["templates:write", "instances:write", "write", "*"],
        &request_id,
    )?;
    let (deps, bus_opt) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    let (req, raw_val) = parse_json_body::<CreateTemplateRequestDto>(&body, &request_id)?;

    let digest_str = canonical_request_digest(CREATE_TEMPLATE_ACTION, None, &raw_val)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let digest_bytes =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(bus) = bus_opt {
        let principal = auth.principal.clone();
        let service = Arc::clone(&deps.service);
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key,
            action: CREATE_TEMPLATE_ACTION.to_string(),
            request_digest: digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: Some(req.region.clone()),
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["templates:write", "instances:write", "write", "*"],
            audit_action: Some("template.create".to_string()),
        };
        let outcome = bus
            .execute_sync_command(spec, move || async move {
                let tpl = service.create_template(&principal, req).await?;
                Ok((StatusCode::CREATED.as_u16(), tpl))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let now = Utc::now();
    if let Some(ref idem_key) = idempotency_key {
        match deps
            .idempotency
            .check_or_acquire(
                auth.principal.user_id,
                CREATE_TEMPLATE_ACTION,
                idem_key,
                &digest_str,
                request_id.clone(),
                now,
            )
            .await?
        {
            IdempotencyResolution::Replay(replay) => {
                return Ok(replay_to_response(replay, &request_id));
            }
            IdempotencyResolution::Proceed => {}
        }
    }

    let tpl = deps
        .service
        .create_template(&auth.principal, req)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(ref idem_key) = idempotency_key {
        let body_val = serde_json::to_value(&tpl).unwrap_or_else(|_| json!({}));
        let _ = deps
            .idempotency
            .record_response(
                auth.principal.user_id,
                CREATE_TEMPLATE_ACTION,
                idem_key,
                IdempotencyCompletion {
                    status: IdempotencyRecordStatus::Terminal,
                    http_status: StatusCode::CREATED,
                    response_body: body_val,
                    job_id: None,
                    batch_id: None,
                    now,
                },
            )
            .await;
    }

    let mut resp = (StatusCode::CREATED, Json(tpl)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn update_template_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_write_role_and_scope(
        &auth.principal,
        &["templates:write", "instances:write", "write", "*"],
        &request_id,
    )?;
    let (deps, bus_opt) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    let tpl_id = parse_uuid_path(&id, "template_id", &request_id)?;
    let (req, raw_val) = parse_json_body::<CreateTemplateRequestDto>(&body, &request_id)?;

    let tpl_id_str = tpl_id.to_string();
    let digest_str = canonical_request_digest(UPDATE_TEMPLATE_ACTION, Some(&tpl_id_str), &raw_val)
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let digest_bytes =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(bus) = bus_opt {
        let principal = auth.principal.clone();
        let service = Arc::clone(&deps.service);
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key,
            action: UPDATE_TEMPLATE_ACTION.to_string(),
            request_digest: digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: Some(req.region.clone()),
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["templates:write", "instances:write", "write", "*"],
            audit_action: Some("template.update".to_string()),
        };
        let outcome = bus
            .execute_sync_command(spec, move || async move {
                let tpl = service
                    .update_template(&principal, tpl_id, req)
                    .await?
                    .ok_or_else(|| {
                        CoreError::new(ErrorCode::NotFound, "Launch template not found")
                    })?;
                Ok((StatusCode::OK.as_u16(), tpl))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let now = Utc::now();
    if let Some(ref idem_key) = idempotency_key {
        match deps
            .idempotency
            .check_or_acquire(
                auth.principal.user_id,
                UPDATE_TEMPLATE_ACTION,
                idem_key,
                &digest_str,
                request_id.clone(),
                now,
            )
            .await?
        {
            IdempotencyResolution::Replay(replay) => {
                return Ok(replay_to_response(replay, &request_id));
            }
            IdempotencyResolution::Proceed => {}
        }
    }

    let tpl = deps
        .service
        .update_template(&auth.principal, tpl_id, req)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "Launch template not found"),
                request_id.clone(),
            )
        })?;

    if let Some(ref idem_key) = idempotency_key {
        let body_val = serde_json::to_value(&tpl).unwrap_or_else(|_| json!({}));
        let _ = deps
            .idempotency
            .record_response(
                auth.principal.user_id,
                UPDATE_TEMPLATE_ACTION,
                idem_key,
                IdempotencyCompletion {
                    status: IdempotencyRecordStatus::Terminal,
                    http_status: StatusCode::OK,
                    response_body: body_val,
                    job_id: None,
                    batch_id: None,
                    now,
                },
            )
            .await;
    }

    let mut resp = (StatusCode::OK, Json(tpl)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn delete_template_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write_role_and_scope(
        &auth.principal,
        &["templates:write", "instances:write", "write", "*"],
        &request_id,
    )?;
    let (deps, bus_opt) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    let tpl_id = parse_uuid_path(&id, "template_id", &request_id)?;

    let tpl_id_str = tpl_id.to_string();
    let digest_str =
        canonical_request_digest(DELETE_TEMPLATE_ACTION, Some(&tpl_id_str), &json!({}))
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let digest_bytes =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(bus) = bus_opt {
        let principal = auth.principal.clone();
        let service = Arc::clone(&deps.service);
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key,
            action: DELETE_TEMPLATE_ACTION.to_string(),
            request_digest: digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["templates:write", "instances:write", "write", "*"],
            audit_action: Some("template.delete".to_string()),
        };
        let outcome = bus
            .execute_sync_command(spec, move || async move {
                let deleted = service.delete_template(&principal, tpl_id).await?;
                if !deleted {
                    return Err(CoreError::new(
                        ErrorCode::NotFound,
                        "Launch template not found",
                    ));
                }
                Ok((
                    StatusCode::OK.as_u16(),
                    DeletedTemplateDto { deleted: true },
                ))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let now = Utc::now();
    if let Some(ref idem_key) = idempotency_key {
        match deps
            .idempotency
            .check_or_acquire(
                auth.principal.user_id,
                DELETE_TEMPLATE_ACTION,
                idem_key,
                &digest_str,
                request_id.clone(),
                now,
            )
            .await?
        {
            IdempotencyResolution::Replay(replay) => {
                return Ok(replay_to_response(replay, &request_id));
            }
            IdempotencyResolution::Proceed => {}
        }
    }

    let deleted = deps
        .service
        .delete_template(&auth.principal, tpl_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    if !deleted {
        return Err(ApiError::new(
            CoreError::new(ErrorCode::NotFound, "Launch template not found"),
            request_id,
        ));
    }

    let dto = DeletedTemplateDto { deleted: true };
    if let Some(ref idem_key) = idempotency_key {
        let body_val = serde_json::to_value(&dto).unwrap_or_else(|_| json!({}));
        let _ = deps
            .idempotency
            .record_response(
                auth.principal.user_id,
                DELETE_TEMPLATE_ACTION,
                idem_key,
                IdempotencyCompletion {
                    status: IdempotencyRecordStatus::Terminal,
                    http_status: StatusCode::OK,
                    response_body: body_val,
                    job_id: None,
                    batch_id: None,
                    now,
                },
            )
            .await;
    }

    let mut resp = (StatusCode::OK, Json(dto)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

async fn clone_template_handler(
    auth: AuthContext,
    ExtractedRequestId(request_id): ExtractedRequestId,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    d01_ext: Option<Extension<D01HttpDeps>>,
    c12_ext: Option<Extension<C12CommandDeps>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write_role_and_scope(
        &auth.principal,
        &["templates:write", "instances:write", "write", "*"],
        &request_id,
    )?;
    let (deps, bus_opt) = resolve_deps(d01_ext, c12_ext, &request_id)?;
    let tpl_id = parse_uuid_path(&id, "template_id", &request_id)?;

    let tpl_id_str = tpl_id.to_string();
    let digest_str = canonical_request_digest(CLONE_TEMPLATE_ACTION, Some(&tpl_id_str), &json!({}))
        .map_err(|e| ApiError::new(e, request_id.clone()))?;
    let digest_bytes =
        digest_str_to_bytes(&digest_str).map_err(|e| ApiError::new(e, request_id.clone()))?;

    if let Some(bus) = bus_opt {
        let principal = auth.principal.clone();
        let service = Arc::clone(&deps.service);
        let spec = SyncCommandSpec {
            principal: principal.clone(),
            request_id: request_id.clone(),
            idempotency_key,
            action: CLONE_TEMPLATE_ACTION.to_string(),
            request_digest: digest_bytes,
            cloud_account_id: None,
            beneficiary_user_id: Some(principal.user_id),
            region: None,
            source_ip: auth.source_ip,
            bypass_maintenance_gate: false,
            allow_readonly_self_service: false,
            accepted_api_scopes: vec!["templates:write", "instances:write", "write", "*"],
            audit_action: Some("template.clone".to_string()),
        };
        let outcome = bus
            .execute_sync_command(spec, move || async move {
                let tpl = service
                    .clone_template(&principal, tpl_id)
                    .await?
                    .ok_or_else(|| {
                        CoreError::new(ErrorCode::NotFound, "Launch template not found")
                    })?;
                Ok((StatusCode::CREATED.as_u16(), tpl))
            })
            .await
            .map_err(|e| ApiError::new(e, request_id.clone()))?;
        return Ok(sync_outcome_to_response(outcome, &request_id));
    }

    let now = Utc::now();
    if let Some(ref idem_key) = idempotency_key {
        match deps
            .idempotency
            .check_or_acquire(
                auth.principal.user_id,
                CLONE_TEMPLATE_ACTION,
                idem_key,
                &digest_str,
                request_id.clone(),
                now,
            )
            .await?
        {
            IdempotencyResolution::Replay(replay) => {
                return Ok(replay_to_response(replay, &request_id));
            }
            IdempotencyResolution::Proceed => {}
        }
    }

    let tpl = deps
        .service
        .clone_template(&auth.principal, tpl_id)
        .await
        .map_err(|e| ApiError::new(e, request_id.clone()))?
        .ok_or_else(|| {
            ApiError::new(
                CoreError::new(ErrorCode::NotFound, "Launch template not found"),
                request_id.clone(),
            )
        })?;

    if let Some(ref idem_key) = idempotency_key {
        let body_val = serde_json::to_value(&tpl).unwrap_or_else(|_| json!({}));
        let _ = deps
            .idempotency
            .record_response(
                auth.principal.user_id,
                CLONE_TEMPLATE_ACTION,
                idem_key,
                IdempotencyCompletion {
                    status: IdempotencyRecordStatus::Terminal,
                    http_status: StatusCode::CREATED,
                    response_body: body_val,
                    job_id: None,
                    batch_id: None,
                    now,
                },
            )
            .await;
    }

    let mut resp = (StatusCode::CREATED, Json(tpl)).into_response();
    set_request_id_header(resp.headers_mut(), &request_id);
    Ok(resp)
}

fn replay_to_response(replay: IdempotencyReplayEnvelope, request_id: &RequestId) -> Response {
    let body_bytes = serde_json::to_vec(&replay.body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (
        replay.status_code,
        [(CONTENT_TYPE, "application/json")],
        body_bytes,
    )
        .into_response();
    resp.headers_mut().insert(
        X_IDEMPOTENCY_REPLAYED_HEADER.clone(),
        HeaderValue::from_static("true"),
    );
    set_request_id_header(resp.headers_mut(), request_id);
    resp
}
