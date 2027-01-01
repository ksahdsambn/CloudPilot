//! `Idempotency-Key` header extraction, canonical request digest (`sha256:...`),
//! and replay / conflict (`409 IDEMPOTENCY_KEY_CONFLICT`) envelope helpers (`API-01`).

use crate::common::error::ApiError;
use crate::common::request_id::{extract_or_generate_request_id, set_request_id_header};
use async_trait::async_trait;
use axum::{
    extract::FromRequestParts,
    http::{request::Parts, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use cp_core::{
    vectors::canonical_params_digest, BatchId, CoreError, CoreResult, ErrorCode, IdempotencyKey,
    JobId, RequestId, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use tokio::sync::Mutex;

/// Canonical HTTP header name for client idempotency keys (`openapi.yaml`).
pub const IDEMPOTENCY_KEY_HEADER: HeaderName = HeaderName::from_static("idempotency-key");
/// Response header indicating an idempotent replay response was served.
pub const X_IDEMPOTENCY_REPLAYED_HEADER: HeaderName =
    HeaderName::from_static("x-idempotency-replayed");

/// Minimum `Idempotency-Key` length (`openapi.yaml`).
pub const MIN_IDEMPOTENCY_KEY_LEN: usize = 8;
/// Maximum `Idempotency-Key` length (`openapi.yaml`).
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
/// Minimum post-terminal retention window (24 hours per `API-01` and `0007` constraint).
pub const IDEMPOTENCY_RETENTION_HOURS: i64 = 24;

/// Validate an `Idempotency-Key` header string (`8..=128` printable ASCII graphic characters).
pub fn validate_idempotency_key_str(raw: &str) -> CoreResult<IdempotencyKey> {
    let trimmed = raw.trim();
    if trimmed.len() < MIN_IDEMPOTENCY_KEY_LEN
        || trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN
        || !trimmed.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Idempotency-Key must be 8..=128 printable ASCII characters",
        )
        .with_detail(
            "Idempotency-Key",
            "must be between 8 and 128 non-whitespace ASCII characters",
        ));
    }
    Ok(IdempotencyKey(trimmed.to_string()))
}

/// Extract optional `Idempotency-Key` from `HeaderMap`.
pub fn extract_optional_idempotency_key(headers: &HeaderMap) -> CoreResult<Option<IdempotencyKey>> {
    let Some(header_val) = headers.get(&IDEMPOTENCY_KEY_HEADER) else {
        return Ok(None);
    };
    let raw = header_val.to_str().map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "Idempotency-Key header must be valid ASCII",
        )
        .with_detail("Idempotency-Key", "invalid header encoding")
    })?;
    validate_idempotency_key_str(raw).map(Some)
}

/// Required `Idempotency-Key` Axum extractor (rejects missing or invalid with `422 VALIDATION_ERROR`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExtractedIdempotencyKey(pub IdempotencyKey);

impl<S> FromRequestParts<S> for ExtractedIdempotencyKey
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(|| extract_or_generate_request_id(&parts.headers));

        match extract_optional_idempotency_key(&parts.headers) {
            Ok(Some(key)) => Ok(Self(key)),
            Ok(None) => Err(ApiError::new(
                CoreError::new(
                    ErrorCode::ValidationError,
                    "Idempotency-Key header is required for this mutating request",
                )
                .with_detail("Idempotency-Key", "header is required"),
                request_id,
            )),
            Err(err) => Err(ApiError::new(err, request_id)),
        }
    }
}

/// Optional `Idempotency-Key` Axum extractor (returns `None` when absent, `422` if malformed).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OptionalIdempotencyKey(pub Option<IdempotencyKey>);

impl<S> FromRequestParts<S> for OptionalIdempotencyKey
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(|| extract_or_generate_request_id(&parts.headers));

        extract_optional_idempotency_key(&parts.headers)
            .map(Self)
            .map_err(|err| ApiError::new(err, request_id))
    }
}

/// Compute canonical SHA-256 JSON parameter digest (`"sha256:<hex>"`) matching
/// `cp_core::vectors::canonical_params_digest`.
pub fn canonical_params_digest_str(params: &Value) -> CoreResult<String> {
    canonical_params_digest(params)
}

/// Compute canonical SHA-256 request digest (`"sha256:<hex>"`) over `(action, target, params)`.
pub fn canonical_request_digest(
    action: &str,
    target: Option<&str>,
    params: &Value,
) -> CoreResult<String> {
    let envelope = match target {
        Some(t) => json!({
            "action": action,
            "target": t,
            "params": params,
        }),
        None => json!({
            "action": action,
            "params": params,
        }),
    };
    canonical_params_digest(&envelope)
}

/// Convert `"sha256:<64-hex>"` into raw 32-byte digest for PostgreSQL `bytea` storage.
pub fn digest_str_to_bytes(digest: &str) -> CoreResult<Vec<u8>> {
    let hex_part = digest.strip_prefix("sha256:").ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            "digest must use 'sha256:<hex>' prefix",
        )
    })?;
    if hex_part.len() != 64 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "sha256 digest hex payload must be 64 characters",
        ));
    }
    let mut out = Vec::with_capacity(32);
    let bytes = hex_part.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = decode_hex_nibble(bytes[i])?;
        let lo = decode_hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Convert raw 32-byte SHA-256 digest back into `"sha256:<64-hex>"`.
pub fn bytes_to_digest_str(bytes: &[u8]) -> CoreResult<String> {
    if bytes.len() != 32 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "raw sha256 digest must be exactly 32 bytes",
        ));
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256:");
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(s)
}

fn decode_hex_nibble(b: u8) -> CoreResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CoreError::new(
            ErrorCode::ValidationError,
            "invalid hex character in digest",
        )),
    }
}

/// Compute default idempotency expiration timestamp (`now + 24h`).
#[must_use]
pub fn default_idempotency_expiry(now: DateTime<Utc>) -> DateTime<Utc> {
    now + Duration::hours(IDEMPOTENCY_RETENTION_HOURS)
}

/// Lifecycle state of an idempotency record matching `migrations/0007` `idempotency_keys`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdempotencyRecordStatus {
    InProgress,
    Terminal,
}

/// Stored idempotency record scoped to `(actor_user_id, action_type, idempotency_key)`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub actor_user_id: UserId,
    pub action_type: String,
    pub idempotency_key: IdempotencyKey,
    pub request_digest: String,
    pub status: IdempotencyRecordStatus,
    pub http_status: Option<u16>,
    pub response_body: Option<Value>,
    pub job_id: Option<JobId>,
    pub batch_id: Option<BatchId>,
    pub terminal_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Outcome metadata persisted into an [`IdempotencyStore`] once a mutating handler responds.
#[derive(Clone, Debug)]
pub struct IdempotencyCompletion {
    pub http_status: StatusCode,
    pub response_body: Value,
    pub status: IdempotencyRecordStatus,
    pub job_id: Option<JobId>,
    pub batch_id: Option<BatchId>,
    pub now: DateTime<Utc>,
}

/// Replayed HTTP response envelope for a matching `Idempotency-Key` + `request_digest`.
#[derive(Clone, Debug)]
pub struct IdempotencyReplayEnvelope {
    pub status_code: StatusCode,
    pub body: Value,
    pub idempotency_key: IdempotencyKey,
    pub request_id: RequestId,
}

impl IntoResponse for IdempotencyReplayEnvelope {
    fn into_response(self) -> Response {
        let mut response = (self.status_code, Json(self.body)).into_response();
        set_request_id_header(response.headers_mut(), &self.request_id);
        if let Ok(val) = HeaderValue::from_str(&self.idempotency_key.0) {
            response.headers_mut().insert(IDEMPOTENCY_KEY_HEADER, val);
        }
        response.headers_mut().insert(
            X_IDEMPOTENCY_REPLAYED_HEADER,
            HeaderValue::from_static("true"),
        );
        response
    }
}

/// Decision produced when evaluating an incoming request against an idempotency record.
#[derive(Clone, Debug)]
pub enum IdempotencyResolution {
    /// No active matching record exists; execute the mutation and persist the outcome.
    Proceed,
    /// An identical prior request exists with a stored response envelope; replay it safely.
    Replay(IdempotencyReplayEnvelope),
}

/// Evaluate whether an incoming mutating request should proceed, replay a cached response,
/// or fail with `409 IDEMPOTENCY_KEY_CONFLICT` (digest/action/actor mismatch) or `409 RESOURCE_CONFLICT`
/// (in-flight duplicate without stored response yet).
pub fn resolve_idempotency_record(
    existing: Option<&IdempotencyRecord>,
    actor_user_id: UserId,
    action_type: &str,
    incoming_digest: &str,
    request_id: RequestId,
    now: DateTime<Utc>,
) -> Result<IdempotencyResolution, ApiError> {
    let Some(record) = existing else {
        return Ok(IdempotencyResolution::Proceed);
    };

    if record.expires_at <= now {
        return Ok(IdempotencyResolution::Proceed);
    }

    if record.actor_user_id != actor_user_id
        || record.action_type != action_type
        || record.request_digest != incoming_digest
    {
        return Err(ApiError::new(
            CoreError::new(
                ErrorCode::IdempotencyKeyConflict,
                "Idempotency-Key was already used with a different action or request parameters",
            ),
            request_id,
        ));
    }

    if let (Some(code), Some(body)) = (record.http_status, record.response_body.clone()) {
        let status_code = StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
        return Ok(IdempotencyResolution::Replay(IdempotencyReplayEnvelope {
            status_code,
            body,
            idempotency_key: record.idempotency_key.clone(),
            request_id,
        }));
    }

    Err(ApiError::new(
        CoreError::new(
            ErrorCode::ResourceConflict,
            "A request with this Idempotency-Key is currently in progress",
        ),
        request_id,
    ))
}

/// Pluggable async idempotency store interface for Stage C/D routes and tests.
#[async_trait]
pub trait IdempotencyStore: Send + Sync {
    async fn check_or_acquire(
        &self,
        actor_user_id: UserId,
        action_type: &str,
        key: &IdempotencyKey,
        request_digest: &str,
        request_id: RequestId,
        now: DateTime<Utc>,
    ) -> Result<IdempotencyResolution, ApiError>;

    async fn record_response(
        &self,
        actor_user_id: UserId,
        action_type: &str,
        key: &IdempotencyKey,
        completion: IdempotencyCompletion,
    ) -> CoreResult<()>;
}

/// Bounded in-memory [`IdempotencyStore`] implementation for testing and local verification.
#[derive(Debug, Default)]
pub struct InMemoryIdempotencyStore {
    records: Mutex<HashMap<(UserId, String, String), IdempotencyRecord>>,
}

impl InMemoryIdempotencyStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl IdempotencyStore for InMemoryIdempotencyStore {
    async fn check_or_acquire(
        &self,
        actor_user_id: UserId,
        action_type: &str,
        key: &IdempotencyKey,
        request_digest: &str,
        request_id: RequestId,
        now: DateTime<Utc>,
    ) -> Result<IdempotencyResolution, ApiError> {
        let mut guard = self.records.lock().await;
        guard.retain(|_, v| v.expires_at > now);

        let map_key = (actor_user_id, action_type.to_string(), key.0.clone());
        let resolution = resolve_idempotency_record(
            guard.get(&map_key),
            actor_user_id,
            action_type,
            request_digest,
            request_id,
            now,
        )?;

        if matches!(resolution, IdempotencyResolution::Proceed) {
            guard.insert(
                map_key,
                IdempotencyRecord {
                    actor_user_id,
                    action_type: action_type.to_string(),
                    idempotency_key: key.clone(),
                    request_digest: request_digest.to_string(),
                    status: IdempotencyRecordStatus::InProgress,
                    http_status: None,
                    response_body: None,
                    job_id: None,
                    batch_id: None,
                    terminal_at: None,
                    expires_at: default_idempotency_expiry(now),
                    created_at: now,
                },
            );
        }

        Ok(resolution)
    }

    async fn record_response(
        &self,
        actor_user_id: UserId,
        action_type: &str,
        key: &IdempotencyKey,
        completion: IdempotencyCompletion,
    ) -> CoreResult<()> {
        let mut guard = self.records.lock().await;
        let map_key = (actor_user_id, action_type.to_string(), key.0.clone());
        let entry = guard.get_mut(&map_key).ok_or_else(|| {
            CoreError::new(
                ErrorCode::NotFound,
                "idempotency key record not found during completion",
            )
        })?;
        entry.http_status = Some(completion.http_status.as_u16());
        entry.response_body = Some(completion.response_body);
        entry.status = completion.status;
        entry.job_id = completion.job_id;
        entry.batch_id = completion.batch_id;
        if completion.status == IdempotencyRecordStatus::Terminal {
            entry.terminal_at = Some(completion.now);
            entry.expires_at = default_idempotency_expiry(completion.now);
        }
        Ok(())
    }
}
