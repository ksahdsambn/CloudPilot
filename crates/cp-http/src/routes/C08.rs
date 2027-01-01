//! Task C08: Egress CIDR allowlist administration routes (`/api/v1/system/egress-allowlist`).

use crate::common::{
    canonical_request_digest, digest_str_to_bytes, require_recent_reauth, set_request_id_header,
    ApiError, AppState, AuthContext, OptionalIdempotencyKey, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use axum::{
    extract::{Extension, Path},
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get},
    Json, Router,
};
use chrono::{DateTime, Utc};
use cp_core::{CoreError, ErrorCode, ErrorDetail, RequestId};
use cp_db::db::begin_rls_tx;
use cp_db::repos::c08::{
    parse_and_validate_allowlist_entry, C08Repo, EgressAllowlistRow, IdempotencyLookup,
    NewEgressAllowlistEntry, TerminalIdempotencyRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use uuid::Uuid;

/// OpenAPI `EgressAllowlist` request/response payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAllowlistPayload {
    pub allowed_cidrs: Vec<String>,
    pub block_cloud_metadata: bool,
}

/// Extended entry DTO for administrative CRUD inspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAllowlistEntryDto {
    pub id: Uuid,
    pub cidr: String,
    pub purpose: String,
    pub description: String,
    pub created_by_user_id: String,
    pub created_at: DateTime<Utc>,
}

impl From<EgressAllowlistRow> for EgressAllowlistEntryDto {
    fn from(row: EgressAllowlistRow) -> Self {
        Self {
            id: row.id,
            cidr: row.cidr.to_string(),
            purpose: row.purpose,
            description: row.description,
            created_by_user_id: row.created_by_user_id.to_string(),
            created_at: row.created_at,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdateEgressAllowlistRequest {
    pub allowed_cidrs: Vec<String>,
    pub block_cloud_metadata: bool,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateEgressAllowlistEntryRequest {
    pub cidr: String,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub block_cloud_metadata: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct EgressAllowlistEntriesResponse {
    pub items: Vec<EgressAllowlistEntryDto>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/system/egress-allowlist",
            get(get_egress_allowlist)
                .put(update_egress_allowlist)
                .post(add_egress_allowlist_entry),
        )
        .route(
            "/system/egress-allowlist/entries",
            get(list_egress_allowlist_entries),
        )
        .route(
            "/system/egress-allowlist/{id}",
            delete(delete_egress_allowlist_entry),
        )
}

/// Convenience router attaching a [`C08Repo`] extension layer for standalone mounting or tests.
pub fn router_with_repo(repo: Arc<C08Repo>) -> Router<AppState> {
    router().layer(Extension(repo))
}

fn require_repo(
    repo: Option<Extension<Arc<C08Repo>>>,
    request_id: &RequestId,
) -> Result<Arc<C08Repo>, ApiError> {
    repo.map(|Extension(r)| r).ok_or_else(|| {
        ApiError::service_unavailable(
            request_id.clone(),
            "Egress allowlist repository is not configured",
        )
    })
}

fn ensure_super_admin(auth: &AuthContext) -> Result<(), ApiError> {
    if !auth.principal.role.is_super_admin() {
        return Err(ApiError::forbidden(
            auth.request_id.clone(),
            "FORBIDDEN",
            "Only super_admin may access or modify egress allowlist settings",
        ));
    }
    Ok(())
}

async fn get_egress_allowlist(
    auth: AuthContext,
    repo: Option<Extension<Arc<C08Repo>>>,
) -> Result<Response, ApiError> {
    ensure_super_admin(&auth)?;
    let repo = require_repo(repo, &auth.request_id)?;

    let rows = repo
        .list_allowlist(&auth.principal)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let payload = EgressAllowlistPayload {
        allowed_cidrs: rows.into_iter().map(|r| r.cidr.to_string()).collect(),
        block_cloud_metadata: true,
    };
    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn list_egress_allowlist_entries(
    auth: AuthContext,
    repo: Option<Extension<Arc<C08Repo>>>,
) -> Result<Response, ApiError> {
    ensure_super_admin(&auth)?;
    let repo = require_repo(repo, &auth.request_id)?;

    let rows = repo
        .list_allowlist(&auth.principal)
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let items: Vec<EgressAllowlistEntryDto> = rows.into_iter().map(Into::into).collect();
    let mut resp = (
        StatusCode::OK,
        Json(EgressAllowlistEntriesResponse { items }),
    )
        .into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn update_egress_allowlist(
    auth: AuthContext,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    repo: Option<Extension<Arc<C08Repo>>>,
    Json(req): Json<UpdateEgressAllowlistRequest>,
) -> Result<Response, ApiError> {
    ensure_super_admin(&auth)?;
    let now = Utc::now();
    require_recent_reauth(&auth.principal, now)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let repo = require_repo(repo, &auth.request_id)?;

    if !req.block_cloud_metadata {
        return Err(ApiError::validation(
            auth.request_id.clone(),
            "block_cloud_metadata must remain true; cloud metadata access is unconditionally blocked",
            vec![ErrorDetail {
                field: "block_cloud_metadata".to_string(),
                reason: "must be true".to_string(),
                code: Some("CLOUD_METADATA_UNCONDITIONALLY_BLOCKED".to_string()),
            }],
        ));
    }

    let purpose = req.purpose.as_deref().unwrap_or("all");
    let description = req.description.as_deref().unwrap_or("");
    let mut entries: Vec<NewEgressAllowlistEntry> = Vec::with_capacity(req.allowed_cidrs.len());
    let mut seen_cidrs = HashSet::new();

    for raw in &req.allowed_cidrs {
        let entry = parse_and_validate_allowlist_entry(raw, purpose, description)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        if seen_cidrs.insert(entry.cidr.to_string()) {
            entries.push(entry);
        }
    }
    entries.sort_by_key(|e| e.cidr);

    if let Some(idem_key) = idempotency_key {
        let canonical_params = json!({
            "allowed_cidrs": entries.iter().map(|e| e.cidr.to_string()).collect::<Vec<_>>(),
            "block_cloud_metadata": true,
            "purpose": purpose,
            "description": description,
        });
        let digest_str =
            canonical_request_digest("egress_allowlist.update", None, &canonical_params)
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        let digest_bytes = digest_str_to_bytes(&digest_str)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        let mut tx = begin_rls_tx(repo.pool(), &auth.principal)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        match C08Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            "egress_allowlist.update",
            &idem_key.0,
            &digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        {
            IdempotencyLookup::Replay {
                http_status,
                response_body,
            } => {
                tx.commit().await.map_err(|e| {
                    ApiError::new(
                        CoreError::new(ErrorCode::DatabaseError, e.to_string()),
                        auth.request_id.clone(),
                    )
                })?;
                let status = StatusCode::from_u16(http_status).unwrap_or(StatusCode::OK);
                let mut resp = (status, Json(response_body)).into_response();
                set_request_id_header(resp.headers_mut(), &auth.request_id);
                resp.headers_mut().insert(
                    X_IDEMPOTENCY_REPLAYED_HEADER,
                    HeaderValue::from_static("true"),
                );
                return Ok(resp);
            }
            IdempotencyLookup::Proceed => {}
        }

        let updated = C08Repo::replace_allowlist_in_tx(
            &mut tx,
            &auth.principal,
            &entries,
            Some(&auth.request_id.0),
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        let payload = EgressAllowlistPayload {
            allowed_cidrs: updated.into_iter().map(|r| r.cidr.to_string()).collect(),
            block_cloud_metadata: true,
        };
        let payload_val: Value = serde_json::to_value(&payload).map_err(|e| {
            ApiError::new(
                CoreError::new(ErrorCode::InternalError, e.to_string()),
                auth.request_id.clone(),
            )
        })?;

        C08Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: "egress_allowlist.update",
                idempotency_key: &idem_key.0,
                request_digest: &digest_bytes,
                http_status: StatusCode::OK.as_u16(),
                response_body: &payload_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        tx.commit().await.map_err(|e| {
            ApiError::new(
                CoreError::new(ErrorCode::DatabaseError, e.to_string()),
                auth.request_id.clone(),
            )
        })?;

        let mut resp = (StatusCode::OK, Json(payload)).into_response();
        set_request_id_header(resp.headers_mut(), &auth.request_id);
        return Ok(resp);
    }

    let updated = repo
        .replace_allowlist(
            &auth.principal,
            &entries,
            Some(&auth.request_id.0),
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let payload = EgressAllowlistPayload {
        allowed_cidrs: updated.into_iter().map(|r| r.cidr.to_string()).collect(),
        block_cloud_metadata: true,
    };
    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn add_egress_allowlist_entry(
    auth: AuthContext,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    repo: Option<Extension<Arc<C08Repo>>>,
    Json(req): Json<CreateEgressAllowlistEntryRequest>,
) -> Result<Response, ApiError> {
    ensure_super_admin(&auth)?;
    let now = Utc::now();
    require_recent_reauth(&auth.principal, now)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let repo = require_repo(repo, &auth.request_id)?;

    if req.block_cloud_metadata == Some(false) {
        return Err(ApiError::validation(
            auth.request_id.clone(),
            "block_cloud_metadata must remain true",
            vec![ErrorDetail {
                field: "block_cloud_metadata".to_string(),
                reason: "must be true".to_string(),
                code: Some("CLOUD_METADATA_UNCONDITIONALLY_BLOCKED".to_string()),
            }],
        ));
    }

    let entry = parse_and_validate_allowlist_entry(
        &req.cidr,
        req.purpose.as_deref().unwrap_or("all"),
        req.description.as_deref().unwrap_or(""),
    )
    .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if let Some(idem_key) = idempotency_key {
        let canonical_params = json!({
            "cidr": entry.cidr.to_string(),
            "purpose": entry.purpose,
            "description": entry.description,
            "block_cloud_metadata": true,
        });
        let digest_str = canonical_request_digest("egress_allowlist.add", None, &canonical_params)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        let digest_bytes = digest_str_to_bytes(&digest_str)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        let mut tx = begin_rls_tx(repo.pool(), &auth.principal)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        match C08Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            "egress_allowlist.add",
            &idem_key.0,
            &digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        {
            IdempotencyLookup::Replay {
                http_status,
                response_body,
            } => {
                tx.commit().await.map_err(|e| {
                    ApiError::new(
                        CoreError::new(ErrorCode::DatabaseError, e.to_string()),
                        auth.request_id.clone(),
                    )
                })?;
                let status = StatusCode::from_u16(http_status).unwrap_or(StatusCode::CREATED);
                let mut resp = (status, Json(response_body)).into_response();
                set_request_id_header(resp.headers_mut(), &auth.request_id);
                resp.headers_mut().insert(
                    X_IDEMPOTENCY_REPLAYED_HEADER,
                    HeaderValue::from_static("true"),
                );
                return Ok(resp);
            }
            IdempotencyLookup::Proceed => {}
        }

        let created = C08Repo::add_allowlist_entry_in_tx(
            &mut tx,
            &auth.principal,
            &entry,
            Some(&auth.request_id.0),
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        let dto = EgressAllowlistEntryDto::from(created);
        let dto_val: Value = serde_json::to_value(&dto).map_err(|e| {
            ApiError::new(
                CoreError::new(ErrorCode::InternalError, e.to_string()),
                auth.request_id.clone(),
            )
        })?;

        C08Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: "egress_allowlist.add",
                idempotency_key: &idem_key.0,
                request_digest: &digest_bytes,
                http_status: StatusCode::CREATED.as_u16(),
                response_body: &dto_val,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        tx.commit().await.map_err(|e| {
            ApiError::new(
                CoreError::new(ErrorCode::DatabaseError, e.to_string()),
                auth.request_id.clone(),
            )
        })?;

        let mut resp = (StatusCode::CREATED, Json(dto)).into_response();
        set_request_id_header(resp.headers_mut(), &auth.request_id);
        return Ok(resp);
    }

    let created = repo
        .add_allowlist_entry(
            &auth.principal,
            &entry,
            Some(&auth.request_id.0),
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    let dto = EgressAllowlistEntryDto::from(created);
    let mut resp = (StatusCode::CREATED, Json(dto)).into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}

async fn delete_egress_allowlist_entry(
    auth: AuthContext,
    Path(id): Path<Uuid>,
    OptionalIdempotencyKey(idempotency_key): OptionalIdempotencyKey,
    repo: Option<Extension<Arc<C08Repo>>>,
) -> Result<Response, ApiError> {
    ensure_super_admin(&auth)?;
    let now = Utc::now();
    require_recent_reauth(&auth.principal, now)
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
    let repo = require_repo(repo, &auth.request_id)?;

    if let Some(idem_key) = idempotency_key {
        let target_id = id.to_string();
        let digest_str =
            canonical_request_digest("egress_allowlist.delete", Some(&target_id), &json!({}))
                .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        let digest_bytes = digest_str_to_bytes(&digest_str)
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        let mut tx = begin_rls_tx(repo.pool(), &auth.principal)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        match C08Repo::check_idempotency_in_tx(
            &mut tx,
            auth.principal.user_id,
            "egress_allowlist.delete",
            &idem_key.0,
            &digest_bytes,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?
        {
            IdempotencyLookup::Replay { http_status, .. } => {
                tx.commit().await.map_err(|e| {
                    ApiError::new(
                        CoreError::new(ErrorCode::DatabaseError, e.to_string()),
                        auth.request_id.clone(),
                    )
                })?;
                let status = StatusCode::from_u16(http_status).unwrap_or(StatusCode::NO_CONTENT);
                let mut resp = status.into_response();
                set_request_id_header(resp.headers_mut(), &auth.request_id);
                resp.headers_mut().insert(
                    X_IDEMPOTENCY_REPLAYED_HEADER,
                    HeaderValue::from_static("true"),
                );
                return Ok(resp);
            }
            IdempotencyLookup::Proceed => {}
        }

        let deleted = C08Repo::delete_allowlist_entry_in_tx(
            &mut tx,
            &auth.principal,
            id,
            Some(&auth.request_id.0),
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        if !deleted {
            let _ = tx.rollback().await;
            return Err(ApiError::not_found(
                auth.request_id.clone(),
                format!("egress allowlist entry {id} not found"),
            ));
        }

        let empty = json!({});
        C08Repo::store_terminal_idempotency_in_tx(
            &mut tx,
            &TerminalIdempotencyRecord {
                actor_user_id: auth.principal.user_id,
                action_type: "egress_allowlist.delete",
                idempotency_key: &idem_key.0,
                request_digest: &digest_bytes,
                http_status: StatusCode::NO_CONTENT.as_u16(),
                response_body: &empty,
                now,
            },
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        tx.commit().await.map_err(|e| {
            ApiError::new(
                CoreError::new(ErrorCode::DatabaseError, e.to_string()),
                auth.request_id.clone(),
            )
        })?;

        let mut resp = StatusCode::NO_CONTENT.into_response();
        set_request_id_header(resp.headers_mut(), &auth.request_id);
        return Ok(resp);
    }

    let deleted = repo
        .delete_allowlist_entry(
            &auth.principal,
            id,
            Some(&auth.request_id.0),
            auth.source_ip,
        )
        .await
        .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

    if !deleted {
        return Err(ApiError::not_found(
            auth.request_id.clone(),
            format!("egress allowlist entry {id} not found"),
        ));
    }

    let mut resp = StatusCode::NO_CONTENT.into_response();
    set_request_id_header(resp.headers_mut(), &auth.request_id);
    Ok(resp)
}
