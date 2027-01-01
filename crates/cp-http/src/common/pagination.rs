//! Pagination query extraction, strict bounds validation (default 50, max 200),
//! keyset/offset cursor codecs, stable tie-breaker sorting, and `PaginatedResponse<T>`.

use crate::common::error::ApiError;
use crate::common::request_id::extract_or_generate_request_id;
use axum::{
    extract::{FromRequestParts, Query},
    http::request::Parts,
};
use cp_core::{
    CoreError, CoreResult, ErrorCode, ErrorDetail, PageRequest, PaginationMeta, RequestId, SortDir,
};
use serde::{Deserialize, Serialize};

/// Default page size (`API-01`).
pub const DEFAULT_PAGE_LIMIT: u32 = 50;
/// Maximum allowed page size (`API-01`).
pub const MAX_PAGE_LIMIT: u32 = 200;
/// Maximum cursor string length (`openapi.yaml` `CursorParam`).
pub const MAX_CURSOR_LEN: usize = 512;

/// Raw string query representation so malformed numeric/enum parameters yield
/// `422 VALIDATION_ERROR` instead of Axum's default `400 Bad Request`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct RawPaginationQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub offset: Option<String>,
    pub sort_by: Option<String>,
    pub sort_dir: Option<String>,
}

/// Validated pagination parameters extracted from query strings.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PaginationParams {
    pub limit: u32,
    pub cursor: Option<String>,
    pub offset: Option<u64>,
    pub sort_by: Option<String>,
    pub sort_dir: SortDir,
}

impl Default for PaginationParams {
    fn default() -> Self {
        Self {
            limit: DEFAULT_PAGE_LIMIT,
            cursor: None,
            offset: None,
            sort_by: None,
            sort_dir: SortDir::Desc,
        }
    }
}

impl PaginationParams {
    /// Construct and validate pagination parameters directly (useful outside Axum extractors).
    pub fn new(
        limit: Option<u32>,
        cursor: Option<String>,
        offset: Option<u64>,
        sort_by: Option<String>,
        sort_dir: Option<SortDir>,
    ) -> CoreResult<Self> {
        let params = Self {
            limit: limit.unwrap_or(DEFAULT_PAGE_LIMIT),
            cursor: cursor.map(|c| c.trim().to_string()),
            offset,
            sort_by: sort_by
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            sort_dir: sort_dir.unwrap_or(SortDir::Desc),
        };
        params.validate()?;
        Ok(params)
    }

    /// Parse and validate from raw query parameter strings.
    pub fn from_raw(raw: &RawPaginationQuery) -> CoreResult<Self> {
        let mut details = Vec::new();

        let limit = match raw.limit.as_deref().map(str::trim) {
            None | Some("") => DEFAULT_PAGE_LIMIT,
            Some(s) => match s.parse::<u32>() {
                Ok(v) if (1..=MAX_PAGE_LIMIT).contains(&v) => v,
                Ok(0) => {
                    details.push(ErrorDetail {
                        field: "limit".to_string(),
                        reason: "limit must be between 1 and 200".to_string(),
                        code: Some("OUT_OF_RANGE".to_string()),
                    });
                    0
                }
                Ok(_) => {
                    details.push(ErrorDetail {
                        field: "limit".to_string(),
                        reason: format!("limit must not exceed {MAX_PAGE_LIMIT}"),
                        code: Some("OUT_OF_RANGE".to_string()),
                    });
                    0
                }
                Err(_) => {
                    details.push(ErrorDetail {
                        field: "limit".to_string(),
                        reason: "limit must be a positive integer between 1 and 200".to_string(),
                        code: Some("INVALID_INTEGER".to_string()),
                    });
                    0
                }
            },
        };

        let offset = match raw.offset.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(s) => match s.parse::<u64>() {
                Ok(v) => Some(v),
                Err(_) => {
                    details.push(ErrorDetail {
                        field: "offset".to_string(),
                        reason: "offset must be a non-negative integer".to_string(),
                        code: Some("INVALID_INTEGER".to_string()),
                    });
                    None
                }
            },
        };

        let cursor = match raw.cursor.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(c) if c.len() > MAX_CURSOR_LEN => {
                details.push(ErrorDetail {
                    field: "cursor".to_string(),
                    reason: format!("cursor length must not exceed {MAX_CURSOR_LEN}"),
                    code: Some("MAX_LENGTH".to_string()),
                });
                None
            }
            Some(c) => Some(c.to_string()),
        };

        let sort_dir = match raw.sort_dir.as_deref().map(str::trim) {
            None | Some("") => SortDir::Desc,
            Some(s) if s.eq_ignore_ascii_case("asc") => SortDir::Asc,
            Some(s) if s.eq_ignore_ascii_case("desc") => SortDir::Desc,
            Some(_) => {
                details.push(ErrorDetail {
                    field: "sort_dir".to_string(),
                    reason: "sort_dir must be 'asc' or 'desc'".to_string(),
                    code: Some("INVALID_ENUM".to_string()),
                });
                SortDir::Desc
            }
        };

        let sort_by = match raw.sort_by.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(s) if is_safe_sort_field(s) => Some(s.to_string()),
            Some(_) => {
                details.push(ErrorDetail {
                    field: "sort_by".to_string(),
                    reason: "sort_by contains invalid characters".to_string(),
                    code: Some("INVALID_SORT_FIELD".to_string()),
                });
                None
            }
        };

        if !details.is_empty() {
            let mut err =
                CoreError::new(ErrorCode::ValidationError, "Invalid pagination parameters");
            err.details = details;
            return Err(err);
        }

        Ok(Self {
            limit,
            cursor,
            offset,
            sort_by,
            sort_dir,
        })
    }

    /// Validate structural invariants on `PaginationParams`.
    pub fn validate(&self) -> CoreResult<()> {
        let mut details = Vec::new();
        if self.limit == 0 || self.limit > MAX_PAGE_LIMIT {
            details.push(ErrorDetail {
                field: "limit".to_string(),
                reason: format!("limit must be between 1 and {MAX_PAGE_LIMIT}"),
                code: Some("OUT_OF_RANGE".to_string()),
            });
        }
        if let Some(ref cursor) = self.cursor {
            if cursor.is_empty() || cursor.len() > MAX_CURSOR_LEN {
                details.push(ErrorDetail {
                    field: "cursor".to_string(),
                    reason: format!("cursor length must be between 1 and {MAX_CURSOR_LEN}"),
                    code: Some("INVALID_CURSOR".to_string()),
                });
            }
        }
        if let Some(ref sort_by) = self.sort_by {
            if !is_safe_sort_field(sort_by) {
                details.push(ErrorDetail {
                    field: "sort_by".to_string(),
                    reason: "sort_by contains invalid characters".to_string(),
                    code: Some("INVALID_SORT_FIELD".to_string()),
                });
            }
        }
        if !details.is_empty() {
            let mut err =
                CoreError::new(ErrorCode::ValidationError, "Invalid pagination parameters");
            err.details = details;
            return Err(err);
        }
        Ok(())
    }

    /// Resolve `sort_by` against an allowlist and enforce a stable unique tie-breaker column
    /// (e.g. `"id"`) so pagination never skips or duplicates rows under ties.
    pub fn resolve_sort(
        &self,
        allowed_fields: &[&str],
        default_field: &str,
        tie_breaker: &str,
    ) -> CoreResult<ResolvedSort> {
        let requested = self.sort_by.as_deref().unwrap_or(default_field);
        if !allowed_fields.contains(&requested) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported sort_by field: {requested}"),
            )
            .with_detail(
                "sort_by",
                format!("must be one of: {}", allowed_fields.join(", ")),
            ));
        }
        Ok(ResolvedSort {
            sort_by: requested.to_string(),
            sort_dir: self.sort_dir,
            tie_breaker: tie_breaker.to_string(),
        })
    }

    /// Convert into `cp_core::PageRequest` for repository calls.
    #[must_use]
    pub fn to_page_request(&self) -> PageRequest {
        PageRequest {
            limit: self.limit,
            cursor: self.cursor.clone(),
            sort_by: self.sort_by.clone(),
            sort_dir: Some(self.sort_dir),
        }
    }

    /// Decode an opaque keyset cursor if present.
    pub fn decode_keyset_cursor(&self) -> CoreResult<Option<KeysetCursor>> {
        match self.cursor.as_deref() {
            None => Ok(None),
            Some(raw) => KeysetCursor::decode(raw).map(Some),
        }
    }

    /// Resolve effective offset from explicit `offset` or an offset-encoded `cursor`.
    pub fn resolve_offset(&self) -> CoreResult<u64> {
        if let Some(offset) = self.offset {
            return Ok(offset);
        }
        if let Some(raw) = self.cursor.as_deref() {
            let decoded = KeysetCursor::decode(raw)?;
            return decoded.as_offset().ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    "cursor does not contain an offset",
                )
                .with_detail("cursor", "invalid offset cursor")
            });
        }
        Ok(0)
    }
}

impl From<&PaginationParams> for PageRequest {
    fn from(params: &PaginationParams) -> Self {
        params.to_page_request()
    }
}

impl<S> FromRequestParts<S> for PaginationParams
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(|| extract_or_generate_request_id(&parts.headers));

        let Query(raw) = Query::<RawPaginationQuery>::from_request_parts(parts, state)
            .await
            .map_err(|rej| ApiError::from_query_rejection(rej, request_id.clone()))?;

        Self::from_raw(&raw).map_err(|err| ApiError::new(err, request_id))
    }
}

/// Validated sort specification guaranteed to include a unique tie-breaker column.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ResolvedSort {
    pub sort_by: String,
    pub sort_dir: SortDir,
    pub tie_breaker: String,
}

impl ResolvedSort {
    /// Returns ordered `(column, direction)` pairs with the stable unique tie-breaker always included.
    #[must_use]
    pub fn order_by_pairs(&self) -> Vec<(&str, SortDir)> {
        if self.sort_by == self.tie_breaker {
            vec![(self.sort_by.as_str(), self.sort_dir)]
        } else {
            vec![
                (self.sort_by.as_str(), self.sort_dir),
                (self.tie_breaker.as_str(), self.sort_dir),
            ]
        }
    }

    /// Formats a safe SQL `ORDER BY` fragment from pre-validated allowlisted identifiers.
    #[must_use]
    pub fn to_sql_order_by(&self) -> String {
        let dir = match self.sort_dir {
            SortDir::Asc => "ASC",
            SortDir::Desc => "DESC",
        };
        if self.sort_by == self.tie_breaker {
            format!("{} {}", self.sort_by, dir)
        } else {
            format!("{} {}, {} {}", self.sort_by, dir, self.tie_breaker, dir)
        }
    }
}

#[must_use]
fn is_safe_sort_field(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
}

/// Opaque keyset/offset cursor payload serialized as URL-safe base64 JSON.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct KeysetCursor {
    pub sort_value: serde_json::Value,
    pub tie_id: String,
}

impl KeysetCursor {
    #[must_use]
    pub fn new(sort_value: serde_json::Value, tie_id: impl Into<String>) -> Self {
        Self {
            sort_value,
            tie_id: tie_id.into(),
        }
    }

    #[must_use]
    pub fn from_offset(offset: u64) -> Self {
        Self {
            sort_value: serde_json::Value::Number(offset.into()),
            tie_id: "__offset__".to_string(),
        }
    }

    #[must_use]
    pub fn as_offset(&self) -> Option<u64> {
        if self.tie_id == "__offset__" {
            self.sort_value.as_u64()
        } else {
            None
        }
    }

    pub fn encode(&self) -> CoreResult<String> {
        let json = serde_json::to_vec(self).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to encode cursor: {e}"),
            )
        })?;
        let encoded = base64url_encode(&json);
        if encoded.len() > MAX_CURSOR_LEN {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "encoded cursor exceeds maximum length",
            ));
        }
        Ok(encoded)
    }

    pub fn decode(raw: &str) -> CoreResult<Self> {
        if raw.is_empty() || raw.len() > MAX_CURSOR_LEN {
            return Err(
                CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")
                    .with_detail("cursor", "cursor is empty or exceeds maximum length"),
            );
        }
        let bytes = base64url_decode(raw).ok_or_else(|| {
            CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")
                .with_detail("cursor", "malformed cursor encoding")
        })?;
        serde_json::from_slice::<Self>(&bytes).map_err(|_| {
            CoreError::new(ErrorCode::ValidationError, "invalid pagination cursor")
                .with_detail("cursor", "malformed cursor payload")
        })
    }
}

/// Unified OpenAPI list envelope (`{ items, pagination }`).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PaginatedResponse<T> {
    pub items: Vec<T>,
    pub pagination: PaginationMeta,
}

impl<T> PaginatedResponse<T> {
    #[must_use]
    pub fn new(items: Vec<T>, pagination: PaginationMeta) -> Self {
        Self { items, pagination }
    }

    /// Build a paginated response from a slice of `limit + 1` fetched rows using keyset cursoring.
    pub fn from_keyset_rows<F>(
        mut rows: Vec<T>,
        params: &PaginationParams,
        sort: &ResolvedSort,
        total_count: Option<i64>,
        cursor_fn: F,
    ) -> CoreResult<Self>
    where
        F: FnOnce(&T) -> KeysetCursor,
    {
        let limit = params.limit as usize;
        let has_more = rows.len() > limit;
        if has_more {
            rows.truncate(limit);
        }
        let next_cursor = if has_more {
            rows.last().map(cursor_fn).map(|c| c.encode()).transpose()?
        } else {
            None
        };
        Ok(Self {
            items: rows,
            pagination: PaginationMeta {
                limit: params.limit,
                next_cursor,
                has_more,
                total_count,
                sort_by: sort.sort_by.clone(),
                sort_dir: sort.sort_dir,
            },
        })
    }

    /// Build a paginated response from an in-memory slice using offset/cursor pagination.
    pub fn paginate_slice(
        all_items: &[T],
        params: &PaginationParams,
        sort: &ResolvedSort,
    ) -> CoreResult<Self>
    where
        T: Clone,
    {
        let offset = params.resolve_offset()?;
        let total = all_items.len();
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(total);
        let limit = params.limit as usize;
        let end = start.saturating_add(limit).min(total);
        let items = all_items[start..end].to_vec();
        let has_more = end < total;
        let next_cursor = if has_more {
            Some(KeysetCursor::from_offset(end as u64).encode()?)
        } else {
            None
        };
        Ok(Self {
            items,
            pagination: PaginationMeta {
                limit: params.limit,
                next_cursor,
                has_more,
                total_count: i64::try_from(total).ok(),
                sort_by: sort.sort_by.clone(),
                sort_dir: sort.sort_dir,
            },
        })
    }
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };

        out.push(B64URL[(b0 >> 2) as usize] as char);
        out.push(B64URL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(B64URL[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(B64URL[(b2 & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim_end_matches('=');
    if trimmed.len() % 4 == 1 {
        return None;
    }
    let mut vals = Vec::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i < vals.len() {
        let v0 = vals[i];
        let v1 = *vals.get(i + 1)?;
        out.push((v0 << 2) | (v1 >> 4));
        if let Some(&v2) = vals.get(i + 2) {
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
            if let Some(&v3) = vals.get(i + 3) {
                out.push(((v2 & 0x03) << 6) | v3);
            }
        }
        i += 4;
    }
    Some(out)
}
