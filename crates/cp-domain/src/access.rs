//! Task C11: API token scopes/rotation/revocation, sliding-window rate limits,
//! 5-minute re-authentication, single-use confirmation tokens, and scheduled policy guards.

use crate::authz::AuthzAction;
use crate::identity::crypto::{generate_prefixed_token, sha256_bytes};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use cp_core::{
    vectors::canonical_params_digest, ApiTokenId, AuthIdentityType, AuthPrincipal, Clock,
    CoreError, CoreResult, ErrorCode, ResourceGenerationRef, Role, UserId, UserStatus,
};
use cp_db::repos::c11::{
    ApiTokenRow, AuditContext, AuthenticatedTokenLookup, C11Repo, CreateApiTokenDbParams,
    InsertConfirmationDbParams, ListApiTokensParams, UserAuthzSnapshot, UserGrantSnapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const DEFAULT_API_TOKEN_RATE_LIMIT_RPM: i32 = 120;
pub const MIN_API_TOKEN_RATE_LIMIT_RPM: i32 = 1;
pub const MAX_API_TOKEN_RATE_LIMIT_RPM: i32 = 6000;
pub const MAX_API_TOKEN_NAME_LEN: usize = 128;
pub const MAX_API_TOKEN_SCOPES: usize = 64;
pub const API_TOKEN_SECRET_PREFIX: &str = "cp_tok_";
pub const API_TOKEN_MASKED_PREFIX_LEN: usize = 15;
pub const CONFIRMATION_TOKEN_PREFIX: &str = "cp_cnf_";
pub const REAUTH_WINDOW_SECS: i64 = 300;
pub const CONFIRMATION_TTL_SECS: i64 = 300;
pub const RATE_LIMIT_WINDOW_SECS: i64 = 60;
const RATE_LIMIT_SHARDS: usize = 16;
const MAX_BUCKETS_PER_SHARD: usize = 1024;

pub fn access_module_ready() -> CoreResult<()> {
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct AccessRequestMeta {
    pub request_id: Option<String>,
    pub source_ip: Option<IpAddr>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ApiTokenSummary {
    pub id: Uuid,
    pub name: String,
    pub prefix: String,
    pub scopes: Vec<String>,
    pub rate_limit_per_min: i32,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing)]
    pub last_used_ip: Option<IpAddr>,
    pub revoked: bool,
    pub created_at: DateTime<Utc>,
}

impl From<ApiTokenRow> for ApiTokenSummary {
    fn from(row: ApiTokenRow) -> Self {
        Self {
            id: row.id,
            name: row.name,
            prefix: row.token_prefix,
            scopes: row.scopes,
            rate_limit_per_min: row.rate_limit_rpm,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
            last_used_ip: row.last_used_ip,
            revoked: row.revoked_at.is_some(),
            created_at: row.created_at,
        }
    }
}

#[derive(Clone)]
pub struct IssuedApiToken {
    pub token: ApiTokenSummary,
    pub plaintext_secret: Zeroizing<String>,
}

impl fmt::Debug for IssuedApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedApiToken")
            .field("token", &self.token)
            .field("plaintext_secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct CreateApiTokenInput {
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub rate_limit_per_min: Option<i32>,
}

#[derive(Clone, Debug)]
pub struct AuthenticatedApiToken {
    pub principal: AuthPrincipal,
    pub rate_limit_per_min: i32,
    pub token_prefix: String,
    pub declared_scopes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveTokenPermissions {
    pub token_id: Uuid,
    pub user_id: UserId,
    pub current_role: Role,
    pub declared_scopes: Vec<String>,
    pub effective_scopes: Vec<String>,
    pub active_account_grants: Vec<Uuid>,
}

#[derive(Clone, Debug)]
pub struct IssueConfirmationInput {
    pub action: String,
    pub resources: Vec<ResourceGenerationRef>,
    pub params_digest: String,
}

#[derive(Clone)]
pub struct IssuedConfirmation {
    pub confirmation_token: Zeroizing<String>,
    pub principal_id: UserId,
    pub expires_at: DateTime<Utc>,
    pub single_use: bool,
    pub bound_action: String,
    pub bound_resources: Vec<ResourceGenerationRef>,
    pub params_digest: String,
}

impl fmt::Debug for IssuedConfirmation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedConfirmation")
            .field("confirmation_token", &"[REDACTED]")
            .field("principal_id", &self.principal_id)
            .field("expires_at", &self.expires_at)
            .field("single_use", &self.single_use)
            .field("bound_action", &self.bound_action)
            .field("bound_resources", &self.bound_resources)
            .field("params_digest", &self.params_digest)
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ScopeTier {
    Read,
    MemberWrite,
    SuperAdminOnly,
}

#[must_use]
pub fn classify_scope_tier(scope: &str) -> ScopeTier {
    if matches!(
        scope,
        "*" | "admin"
            | "accounts:write"
            | "accounts:sync"
            | "accounts:manage"
            | "users:read"
            | "users:write"
            | "quotas:read"
            | "quotas:write"
            | "backups:read"
            | "backups:write"
            | "system:read"
            | "system:write"
    ) || scope.starts_with("users:")
        || scope.starts_with("backups:")
        || scope.starts_with("system:")
        || scope.starts_with("quotas:")
    {
        return ScopeTier::SuperAdminOnly;
    }

    if scope == "read"
        || scope == "logs:export"
        || scope == "audit:export"
        || scope.ends_with(":read")
    {
        return ScopeTier::Read;
    }

    ScopeTier::MemberWrite
}

#[must_use]
pub fn required_grant_action_for_scope(scope: &str) -> Option<&'static [&'static str]> {
    match scope {
        "instances:create" => Some(&["create"]),
        "instances:destroy" => Some(&["destroy"]),
        "snapshots:write" => Some(&["snapshot"]),
        "network:write" => Some(&["firewall", "static_ip"]),
        "dns:write" => Some(&["dns"]),
        "instances:write" => Some(&[
            "create",
            "start",
            "stop",
            "reboot",
            "rotate_ip",
            "snapshot",
            "firewall",
            "static_ip",
            "destroy",
        ]),
        _ => None,
    }
}

fn is_valid_scope_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub fn validate_and_normalize_scopes(raw_scopes: &[String]) -> CoreResult<Vec<String>> {
    if raw_scopes.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "scopes must contain at least 1 item",
        )
        .with_detail("scopes", "must not be empty"));
    }
    if raw_scopes.len() > MAX_API_TOKEN_SCOPES {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("scopes must not exceed {MAX_API_TOKEN_SCOPES} items"),
        )
        .with_detail("scopes", "too many scopes"));
    }

    let mut seen = HashSet::with_capacity(raw_scopes.len());
    let mut normalized = Vec::with_capacity(raw_scopes.len());

    for raw in raw_scopes {
        let s = raw.trim();
        let valid = if s == "*" || s == "read" || s == "write" || s == "admin" {
            true
        } else if s.len() <= 64 {
            match s.split_once(':') {
                Some((domain, action)) => {
                    is_valid_scope_segment(domain) && is_valid_scope_segment(action)
                }
                None => false,
            }
        } else {
            false
        };

        if !valid {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid API token scope: {s}"),
            )
            .with_detail(
                "scopes",
                "each scope must be '*', 'read', 'write', 'admin', or '<domain>:<action>'",
            ));
        }

        if seen.insert(s.to_string()) {
            normalized.push(s.to_string());
        }
    }

    Ok(normalized)
}

pub fn validate_requested_scopes_for_user(
    scopes: &[String],
    user: &UserAuthzSnapshot,
) -> CoreResult<()> {
    for scope in scopes {
        let tier = classify_scope_tier(scope);
        match user.role {
            Role::SuperAdmin => {}
            Role::Member => {
                if tier == ScopeTier::SuperAdminOnly {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        format!("member role cannot create API token with admin scope '{scope}'"),
                    ));
                }
                if let Some(allowed_any) = required_grant_action_for_scope(scope) {
                    let has_matching_grant = user.active_grants.iter().any(|g| {
                        g.allowed_actions
                            .iter()
                            .any(|a| allowed_any.contains(&a.as_str()))
                    });
                    if !has_matching_grant {
                        return Err(CoreError::new(
                            ErrorCode::Forbidden,
                            format!(
                                "user lacks an active account grant permitting scope '{scope}'"
                            ),
                        ));
                    }
                }
            }
            Role::Readonly => {
                if tier != ScopeTier::Read {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        format!(
                            "readonly role cannot create API token with mutating or admin scope '{scope}'"
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Compute effective API token scopes as the strict intersection of the token's declared scopes,
/// the owning user's current role ceiling, and the user's currently active account grants.
#[must_use]
pub fn compute_effective_token_scopes(
    declared_scopes: &[String],
    current_role: Role,
    active_grants: &[UserGrantSnapshot],
) -> Vec<String> {
    let mut effective = Vec::with_capacity(declared_scopes.len());
    for scope in declared_scopes {
        let tier = classify_scope_tier(scope);
        let permitted_by_role = match current_role {
            Role::SuperAdmin => true,
            Role::Member => tier != ScopeTier::SuperAdminOnly,
            Role::Readonly => tier == ScopeTier::Read,
        };
        if !permitted_by_role {
            continue;
        }
        if current_role == Role::Member {
            if let Some(allowed_any) = required_grant_action_for_scope(scope) {
                let has_matching_grant = active_grants.iter().any(|g| {
                    g.allowed_actions
                        .iter()
                        .any(|a| allowed_any.contains(&a.as_str()))
                });
                if !has_matching_grant {
                    continue;
                }
            }
        }
        effective.push(scope.clone());
    }
    effective
}

/// Enforce combined `AuthPrincipal` scope + current role + account grant intersection.
pub fn authorize_api_token_action(
    principal: &AuthPrincipal,
    required_scope: &str,
    action: AuthzAction,
    account_grant: Option<&UserGrantSnapshot>,
) -> CoreResult<()> {
    if principal.status != UserStatus::Active {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "user account is disabled or expired",
        ));
    }
    if !principal.has_scope(required_scope) {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            format!("missing required API token scope: {required_scope}"),
        ));
    }
    if action.is_mutating() && !principal.role.can_mutate() {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "readonly role cannot perform mutating operations",
        ));
    }
    if action.is_admin_only() && !principal.role.is_super_admin() {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "super_admin role is required for this operation",
        ));
    }
    if !principal.role.is_super_admin() {
        if let Some(req_grant_action) = action.required_grant_action() {
            let Some(grant) = account_grant else {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "user lacks an active account grant for this resource",
                ));
            };
            if !grant.allowed_actions.iter().any(|a| a == req_grant_action) {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    format!("user account grant does not permit action '{req_grant_action}'"),
                ));
            }
        }
    }
    Ok(())
}

/// Compute deterministic SHA-256 hex digest (`"sha256:<hex>"`) over sorted `ResourceGenerationRef`s.
pub fn compute_target_scope_digest_str(resources: &[ResourceGenerationRef]) -> CoreResult<String> {
    let mut sorted = resources.to_vec();
    sorted.sort_by(|a, b| {
        let ka = serde_json::to_string(&a.resource_type).unwrap_or_default();
        let kb = serde_json::to_string(&b.resource_type).unwrap_or_default();
        ka.cmp(&kb)
            .then_with(|| a.resource_id.cmp(&b.resource_id))
            .then_with(|| a.generation.cmp(&b.generation))
    });
    canonical_params_digest(&json!({ "resources": sorted }))
}

pub fn decode_sha256_digest_bytes(digest: &str) -> CoreResult<Vec<u8>> {
    let hex_part = digest.strip_prefix("sha256:").ok_or_else(|| {
        CoreError::new(
            ErrorCode::ValidationError,
            "params_digest must use 'sha256:<64-hex>' format",
        )
        .with_detail("params_digest", "must start with 'sha256:'")
    })?;
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "params_digest must contain exactly 64 lowercase hex characters",
        )
        .with_detail("params_digest", "must be 64 lowercase hex characters"));
    }
    hex::decode(hex_part).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "invalid hex encoding in params_digest",
        )
    })
}

pub fn mask_token_prefix(plaintext_secret: &str) -> String {
    let visible: String = plaintext_secret
        .chars()
        .take(API_TOKEN_MASKED_PREFIX_LEN)
        .collect();
    format!("{visible}...")
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RateLimitKey {
    ApiToken(Uuid),
    UserAction(UserId),
}

impl RateLimitKey {
    fn shard_index(self) -> usize {
        let bytes = match self {
            Self::ApiToken(id) => id.into_bytes(),
            Self::UserAction(uid) => uid.0.into_bytes(),
        };
        (bytes[0] as usize) % RATE_LIMIT_SHARDS
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitQuota {
    pub limit: u32,
    pub remaining: u32,
    pub reset_after_secs: u64,
}

#[derive(Debug, Default)]
struct RateLimitBucket {
    hits: VecDeque<DateTime<Utc>>,
    last_seen: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct RateLimitShard {
    buckets: HashMap<RateLimitKey, RateLimitBucket>,
}

/// Sharded, bounded in-memory sliding-window rate limiter (`60s` window).
#[derive(Debug)]
pub struct SlidingWindowRateLimiter {
    shards: [Mutex<RateLimitShard>; RATE_LIMIT_SHARDS],
    max_buckets_per_shard: usize,
}

impl Default for SlidingWindowRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl SlidingWindowRateLimiter {
    #[must_use]
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(RateLimitShard::default())),
            max_buckets_per_shard: MAX_BUCKETS_PER_SHARD,
        }
    }

    pub fn check_and_record(
        &self,
        key: RateLimitKey,
        limit_per_min: u32,
        now: DateTime<Utc>,
    ) -> CoreResult<RateLimitQuota> {
        let limit = limit_per_min.max(1);
        let window_start = now - Duration::seconds(RATE_LIMIT_WINDOW_SECS);
        let shard_idx = key.shard_index();
        let mut shard = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if !shard.buckets.contains_key(&key) && shard.buckets.len() >= self.max_buckets_per_shard {
            shard
                .buckets
                .retain(|_, b| b.last_seen > window_start && !b.hits.is_empty());
            if shard.buckets.len() >= self.max_buckets_per_shard {
                if let Some(oldest_key) = shard
                    .buckets
                    .iter()
                    .min_by_key(|(_, b)| b.last_seen)
                    .map(|(k, _)| *k)
                {
                    shard.buckets.remove(&oldest_key);
                }
            }
        }

        let bucket = shard.buckets.entry(key).or_default();
        bucket.last_seen = now;
        while let Some(&front) = bucket.hits.front() {
            if front <= window_start {
                bucket.hits.pop_front();
            } else {
                break;
            }
        }

        let current_count = bucket.hits.len() as u32;
        if current_count >= limit {
            let oldest = bucket.hits.front().copied().unwrap_or(now);
            let expires_at = oldest + Duration::seconds(RATE_LIMIT_WINDOW_SECS);
            let retry_after_secs = (expires_at - now)
                .num_seconds()
                .clamp(1, RATE_LIMIT_WINDOW_SECS) as u64;
            return Err(CoreError::new(
                ErrorCode::RateLimited,
                format!("rate limit of {limit} requests/min exceeded"),
            )
            .with_detail("retry_after_secs", retry_after_secs.to_string()));
        }

        bucket.hits.push_back(now);
        let used = bucket.hits.len() as u32;
        let oldest = bucket.hits.front().copied().unwrap_or(now);
        let reset_after_secs = ((oldest + Duration::seconds(RATE_LIMIT_WINDOW_SECS)) - now)
            .num_seconds()
            .clamp(1, RATE_LIMIT_WINDOW_SECS) as u64;

        Ok(RateLimitQuota {
            limit,
            remaining: limit.saturating_sub(used),
            reset_after_secs,
        })
    }

    pub fn clear_bucket(&self, key: RateLimitKey) {
        let mut shard = self.shards[key.shard_index()]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        shard.buckets.remove(&key);
    }
}

/// Reusable high-risk confirmation verification & atomic consumption contract
/// shared across C02, C03, C04, C09, C11, and C12.
#[async_trait]
pub trait ConfirmationService: Send + Sync {
    async fn verify_and_consume_confirmation(
        &self,
        principal: &AuthPrincipal,
        raw_confirmation_token: &str,
        expected_action: &str,
        expected_resources: &[ResourceGenerationRef],
        expected_params: &Value,
    ) -> CoreResult<()>;

    async fn verify_and_consume_confirmation_digests(
        &self,
        principal: &AuthPrincipal,
        raw_confirmation_token: &str,
        expected_action: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
    ) -> CoreResult<()>;
}

#[derive(Clone)]
pub struct AccessService {
    repo: C11Repo,
    clock: Arc<dyn Clock>,
    rate_limiter: Arc<SlidingWindowRateLimiter>,
}

impl fmt::Debug for AccessService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessService")
            .field("repo", &self.repo)
            .finish()
    }
}

impl AccessService {
    #[must_use]
    pub fn new(repo: C11Repo, clock: Arc<dyn Clock>) -> Self {
        Self {
            repo,
            clock,
            rate_limiter: Arc::new(SlidingWindowRateLimiter::new()),
        }
    }

    #[must_use]
    pub fn with_rate_limiter(mut self, rate_limiter: Arc<SlidingWindowRateLimiter>) -> Self {
        self.rate_limiter = rate_limiter;
        self
    }

    #[must_use]
    pub fn repo(&self) -> &C11Repo {
        &self.repo
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    #[must_use]
    pub fn rate_limiter(&self) -> &Arc<SlidingWindowRateLimiter> {
        &self.rate_limiter
    }

    pub async fn create_api_token(
        &self,
        principal: &AuthPrincipal,
        input: CreateApiTokenInput,
        meta: &AccessRequestMeta,
    ) -> CoreResult<IssuedApiToken> {
        let now = self.clock.now_utc();
        let name = input.name.trim();
        if name.is_empty() || name.len() > MAX_API_TOKEN_NAME_LEN {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("token name must be 1..={MAX_API_TOKEN_NAME_LEN} characters"),
            )
            .with_detail("name", "must be between 1 and 128 characters"));
        }

        if input.expires_at <= now {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "expires_at must be in the future",
            )
            .with_detail("expires_at", "must be later than current time"));
        }

        let rate_limit_rpm = input
            .rate_limit_per_min
            .unwrap_or(DEFAULT_API_TOKEN_RATE_LIMIT_RPM);
        if !(MIN_API_TOKEN_RATE_LIMIT_RPM..=MAX_API_TOKEN_RATE_LIMIT_RPM).contains(&rate_limit_rpm)
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "rate_limit_per_min must be between {MIN_API_TOKEN_RATE_LIMIT_RPM} and {MAX_API_TOKEN_RATE_LIMIT_RPM}"
                ),
            )
            .with_detail("rate_limit_per_min", "must be between 1 and 6000"));
        }

        let scopes = validate_and_normalize_scopes(&input.scopes)?;
        let user = self.repo.fetch_user_authz_snapshot(principal, now).await?;
        if !user.is_active_at(now) {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account is disabled or expired",
            ));
        }
        if !user.is_mfa_satisfied() {
            return Err(CoreError::new(
                ErrorCode::MfaRequired,
                "MFA enrollment is required before creating API tokens",
            ));
        }
        validate_requested_scopes_for_user(&scopes, &user)?;

        let plaintext_secret = generate_prefixed_token(API_TOKEN_SECRET_PREFIX)?;
        let prefix = mask_token_prefix(plaintext_secret.as_str());
        let token_hash = sha256_bytes(plaintext_secret.as_bytes());
        let audit = AuditContext {
            auth_identity_type: principal.identity_type,
            source_ip: meta.source_ip,
            request_id: meta.request_id.as_deref(),
        };

        let row = self
            .repo
            .create_api_token(
                principal,
                CreateApiTokenDbParams {
                    name,
                    token_prefix: &prefix,
                    token_hash: &token_hash,
                    scopes: &scopes,
                    rate_limit_rpm,
                    expires_at: input.expires_at,
                    now,
                },
                &audit,
            )
            .await?;

        Ok(IssuedApiToken {
            token: row.into(),
            plaintext_secret,
        })
    }

    pub async fn list_api_tokens(
        &self,
        principal: &AuthPrincipal,
        params: &ListApiTokensParams,
    ) -> CoreResult<Vec<ApiTokenSummary>> {
        let rows = self.repo.list_api_tokens(principal, params).await?;
        Ok(rows.into_iter().map(ApiTokenSummary::from).collect())
    }

    pub async fn revoke_api_token(
        &self,
        principal: &AuthPrincipal,
        token_id: Uuid,
        reason: &str,
        meta: &AccessRequestMeta,
    ) -> CoreResult<ApiTokenSummary> {
        let now = self.clock.now_utc();
        let audit = AuditContext {
            auth_identity_type: principal.identity_type,
            source_ip: meta.source_ip,
            request_id: meta.request_id.as_deref(),
        };
        let row = self
            .repo
            .revoke_api_token(principal, token_id, reason, now, &audit)
            .await?;
        self.rate_limiter
            .clear_bucket(RateLimitKey::ApiToken(token_id));
        Ok(row.into())
    }

    pub async fn rotate_api_token(
        &self,
        principal: &AuthPrincipal,
        token_id: Uuid,
        meta: &AccessRequestMeta,
    ) -> CoreResult<IssuedApiToken> {
        let now = self.clock.now_utc();
        let user = self.repo.fetch_user_authz_snapshot(principal, now).await?;
        if !user.is_active_at(now) {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account is disabled or expired",
            ));
        }

        let existing = self
            .repo
            .get_api_token(principal, token_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "API token not found"))?;
        validate_requested_scopes_for_user(&existing.scopes, &user)?;

        let plaintext_secret = generate_prefixed_token(API_TOKEN_SECRET_PREFIX)?;
        let new_prefix = mask_token_prefix(plaintext_secret.as_str());
        let new_hash = sha256_bytes(plaintext_secret.as_bytes());
        let audit = AuditContext {
            auth_identity_type: principal.identity_type,
            source_ip: meta.source_ip,
            request_id: meta.request_id.as_deref(),
        };

        let outcome = self
            .repo
            .rotate_api_token(principal, token_id, &new_prefix, &new_hash, now, &audit)
            .await?;
        self.rate_limiter
            .clear_bucket(RateLimitKey::ApiToken(outcome.old_token_id));

        Ok(IssuedApiToken {
            token: outcome.new_token.into(),
            plaintext_secret,
        })
    }

    pub async fn authenticate_api_token(
        &self,
        raw_token: &str,
        meta: &AccessRequestMeta,
    ) -> CoreResult<AuthenticatedApiToken> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "missing API token credential",
            ));
        }
        let now = self.clock.now_utc();
        let token_hash = sha256_bytes(trimmed.as_bytes());
        let row = match self
            .repo
            .authenticate_api_token(&token_hash, meta.source_ip, now)
            .await?
        {
            AuthenticatedTokenLookup::Valid(r) => *r,
            AuthenticatedTokenLookup::UserExpired(_) => {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "user account has expired",
                ));
            }
            AuthenticatedTokenLookup::Invalid => {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "invalid, expired, or revoked API token",
                ));
            }
        };

        let effective_scopes = compute_effective_token_scopes(
            &row.token_scopes,
            row.user.role,
            &row.user.active_grants,
        );

        let mfa_verified = row.user.is_mfa_satisfied();
        let principal = AuthPrincipal {
            user_id: row.user.user_id,
            external_id: row.user.external_id,
            username: row.user.username,
            role: row.user.role,
            status: row.user.status,
            token_version: row.user.token_version,
            identity_type: AuthIdentityType::ApiToken,
            session_id: None,
            api_token_id: Some(ApiTokenId(row.api_token_id)),
            scopes: effective_scopes,
            iana_timezone: row.user.iana_timezone,
            mfa_verified,
            last_reauth_at: None,
        };

        Ok(AuthenticatedApiToken {
            principal,
            rate_limit_per_min: row.rate_limit_rpm,
            token_prefix: row.token_prefix,
            declared_scopes: row.token_scopes,
        })
    }

    pub fn enforce_api_token_rate_limit(
        &self,
        token_id: Uuid,
        rate_limit_per_min: i32,
    ) -> CoreResult<RateLimitQuota> {
        let now = self.clock.now_utc();
        let limit = u32::try_from(rate_limit_per_min.max(1)).unwrap_or(1);
        self.rate_limiter
            .check_and_record(RateLimitKey::ApiToken(token_id), limit, now)
    }

    pub async fn authenticate_api_token_with_rate_limit(
        &self,
        raw_token: &str,
        meta: &AccessRequestMeta,
    ) -> CoreResult<AuthenticatedApiToken> {
        let authed = self.authenticate_api_token(raw_token, meta).await?;
        let token_id = authed
            .principal
            .api_token_id
            .ok_or_else(|| CoreError::new(ErrorCode::InternalError, "missing api_token_id"))?;
        let _ = self.enforce_api_token_rate_limit(token_id.0, authed.rate_limit_per_min)?;
        Ok(authed)
    }

    pub async fn effective_token_permissions(
        &self,
        principal: &AuthPrincipal,
        token_id: Uuid,
    ) -> CoreResult<EffectiveTokenPermissions> {
        let now = self.clock.now_utc();
        let token = self
            .repo
            .get_api_token(principal, token_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "API token not found"))?;
        if token.revoked_at.is_some() || token.expires_at <= now {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "API token is revoked or expired",
            ));
        }
        let user = self.repo.fetch_user_authz_snapshot(principal, now).await?;
        if !user.is_active_at(now) || token.user_token_version != user.token_version {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "API token invalidated by user state or token_version",
            ));
        }
        let effective_scopes =
            compute_effective_token_scopes(&token.scopes, user.role, &user.active_grants);
        Ok(EffectiveTokenPermissions {
            token_id: token.id,
            user_id: user.user_id,
            current_role: user.role,
            declared_scopes: token.scopes,
            effective_scopes,
            active_account_grants: user
                .active_grants
                .iter()
                .map(|g| g.cloud_account_id)
                .collect(),
        })
    }

    pub async fn issue_confirmation(
        &self,
        principal: &AuthPrincipal,
        input: IssueConfirmationInput,
        meta: &AccessRequestMeta,
    ) -> CoreResult<IssuedConfirmation> {
        if !principal.role.can_mutate() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "read-only users cannot issue high-risk confirmation tokens",
            ));
        }
        if matches!(
            principal.identity_type,
            AuthIdentityType::Scheduler | AuthIdentityType::System
        ) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "automated identities cannot issue interactive confirmation tokens",
            ));
        }

        let now = self.clock.now_utc();
        // When `principal.session_id.is_some()`, `get_session_last_reauth_at` queries `user_sessions`
        // and is strictly authoritative (revoked/expired sessions yield `None` with no in-memory fallback).
        let Some(last_reauth) = self.repo.get_session_last_reauth_at(principal, now).await? else {
            return Err(CoreError::new(
                ErrorCode::ReauthRequired,
                "recent re-authentication within 5 minutes is required",
            ));
        };
        let age_secs = (now - last_reauth).num_seconds();
        if !(-5..=REAUTH_WINDOW_SECS).contains(&age_secs) {
            return Err(CoreError::new(
                ErrorCode::ReauthRequired,
                "re-authentication has expired; please re-authenticate within 5 minutes",
            ));
        }

        let action = input.action.trim();
        if action.is_empty()
            || action.len() > 128
            || !action
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "invalid confirmation action identifier",
            )
            .with_detail("action", "must be 1..=128 safe identifier characters"));
        }

        for r in &input.resources {
            if r.resource_id.trim().is_empty() || r.resource_id.len() > 256 || r.generation < 0 {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "invalid resource generation reference",
                )
                .with_detail(
                    "resources",
                    "each resource_id must be non-empty and generation >= 0",
                ));
            }
        }

        let params_digest_trimmed = input.params_digest.trim().to_string();
        let params_digest_bytes = decode_sha256_digest_bytes(&params_digest_trimmed)?;
        let target_scope_digest_str = compute_target_scope_digest_str(&input.resources)?;
        let target_scope_digest_bytes = decode_sha256_digest_bytes(&target_scope_digest_str)?;

        let confirmation_token = generate_prefixed_token(CONFIRMATION_TOKEN_PREFIX)?;
        let token_hash = sha256_bytes(confirmation_token.as_bytes());
        let expires_at = now + Duration::seconds(CONFIRMATION_TTL_SECS);
        let audit = AuditContext {
            auth_identity_type: principal.identity_type,
            source_ip: meta.source_ip,
            request_id: meta.request_id.as_deref(),
        };

        let _row = self
            .repo
            .insert_reauth_confirmation(
                principal,
                InsertConfirmationDbParams {
                    token_hash: &token_hash,
                    action_type: action,
                    target_scope_digest: &target_scope_digest_bytes,
                    params_digest: &params_digest_bytes,
                    expires_at,
                    now,
                },
                &audit,
            )
            .await?;

        Ok(IssuedConfirmation {
            confirmation_token,
            principal_id: principal.user_id,
            expires_at,
            single_use: true,
            bound_action: action.to_string(),
            bound_resources: input.resources,
            params_digest: params_digest_trimmed,
        })
    }

    pub async fn verify_and_consume_confirmation(
        &self,
        principal: &AuthPrincipal,
        raw_confirmation_token: &str,
        expected_action: &str,
        expected_resources: &[ResourceGenerationRef],
        expected_params: &Value,
    ) -> CoreResult<()> {
        let target_scope_str = compute_target_scope_digest_str(expected_resources)?;
        let target_scope_bytes = decode_sha256_digest_bytes(&target_scope_str)?;
        let params_str = canonical_params_digest(expected_params)?;
        let params_bytes = decode_sha256_digest_bytes(&params_str)?;

        self.verify_and_consume_confirmation_digests(
            principal,
            raw_confirmation_token,
            expected_action,
            &target_scope_bytes,
            &params_bytes,
        )
        .await
    }

    pub async fn verify_and_consume_confirmation_digests(
        &self,
        principal: &AuthPrincipal,
        raw_confirmation_token: &str,
        expected_action: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
    ) -> CoreResult<()> {
        if matches!(
            principal.identity_type,
            AuthIdentityType::Scheduler | AuthIdentityType::System
        ) {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "scheduled or automated executions must not rely on interactive confirmation tokens",
            ));
        }

        let trimmed = raw_confirmation_token.trim();
        if trimmed.len() < 16
            || trimmed.len() > 256
            || !trimmed.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(CoreError::new(
                ErrorCode::ConfirmationMismatch,
                "invalid confirmation token format",
            ));
        }

        let token_hash = sha256_bytes(trimmed.as_bytes());
        let now = self.clock.now_utc();
        self.repo
            .verify_and_consume_confirmation(
                principal,
                &token_hash,
                expected_action,
                target_scope_digest,
                params_digest,
                now,
            )
            .await
    }
}

#[async_trait]
impl ConfirmationService for AccessService {
    async fn verify_and_consume_confirmation(
        &self,
        principal: &AuthPrincipal,
        raw_confirmation_token: &str,
        expected_action: &str,
        expected_resources: &[ResourceGenerationRef],
        expected_params: &Value,
    ) -> CoreResult<()> {
        self.verify_and_consume_confirmation(
            principal,
            raw_confirmation_token,
            expected_action,
            expected_resources,
            expected_params,
        )
        .await
    }

    async fn verify_and_consume_confirmation_digests(
        &self,
        principal: &AuthPrincipal,
        raw_confirmation_token: &str,
        expected_action: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
    ) -> CoreResult<()> {
        self.verify_and_consume_confirmation_digests(
            principal,
            raw_confirmation_token,
            expected_action,
            target_scope_digest,
            params_digest,
        )
        .await
    }
}

/// Execution-time guard for scheduled / automated policies (`API-01`).
///
/// Enforces that scheduled/automated policies:
/// 1. Persist a verified `policy_version` (`>= 1`) and fail if it changed (`409 ResourceConflict`).
/// 2. Re-authorize the owning user and account grant at execution time.
/// 3. NEVER rely on stale interactive `reauth_confirmations` tokens.
#[derive(Clone, Debug)]
pub struct ScheduledPolicyExecutionInput<'a> {
    pub execution_identity: AuthIdentityType,
    pub interactive_confirmation_token: Option<&'a str>,
    pub persisted_policy_version: i64,
    pub current_policy_version: i64,
    pub policy_enabled: bool,
    pub user: &'a UserAuthzSnapshot,
    pub required_action: AuthzAction,
    pub target_account_id: Uuid,
    pub expected_grant_version: Option<i64>,
    pub now: DateTime<Utc>,
}

pub fn verify_scheduled_policy_execution(
    input: &ScheduledPolicyExecutionInput<'_>,
) -> CoreResult<()> {
    if !matches!(
        input.execution_identity,
        AuthIdentityType::Scheduler | AuthIdentityType::System
    ) {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "scheduled policy execution requires scheduler or system identity",
        ));
    }
    if input.interactive_confirmation_token.is_some() {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "scheduled policies must authorize via verified policy version, not interactive confirmation tokens",
        ));
    }
    if !input.policy_enabled {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "scheduled policy is disabled",
        ));
    }
    if input.persisted_policy_version < 1
        || input.persisted_policy_version != input.current_policy_version
    {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "persisted policy version does not match current verified policy version",
        ));
    }
    if !input.user.is_active_at(input.now) {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "policy owner account is disabled, deleted, or expired at execution time",
        ));
    }
    if input.required_action.is_mutating() && !input.user.role.can_mutate() {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "policy owner role no longer permits mutating execution",
        ));
    }
    if input.required_action.is_admin_only() && !input.user.role.is_super_admin() {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "policy owner no longer holds super_admin role",
        ));
    }
    if !input.user.role.is_super_admin() {
        let grant = input
            .user
            .active_grants
            .iter()
            .find(|g| g.cloud_account_id == input.target_account_id)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::Forbidden,
                    "policy owner lacks an active account grant at execution time",
                )
            })?;
        if let Some(expected_ver) = input.expected_grant_version {
            if grant.grant_version != expected_ver {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "account grant version changed since policy was verified",
                ));
            }
        }
        if let Some(req_action) = input.required_action.required_grant_action() {
            if !grant.allowed_actions.iter().any(|a| a == req_action) {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "account grant no longer permits action '{req_action}' at execution time"
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cp_core::ResourceKind;

    fn make_user_snapshot(role: Role, grants: Vec<UserGrantSnapshot>) -> UserAuthzSnapshot {
        UserAuthzSnapshot {
            user_id: UserId::new_v4(),
            external_id: Uuid::new_v4(),
            username: "tester".to_string(),
            role,
            status: UserStatus::Active,
            token_version: 1,
            iana_timezone: "UTC".to_string(),
            mfa_required: role == Role::SuperAdmin,
            mfa_enrolled: role == Role::SuperAdmin,
            expires_at: None,
            deleted_at: None,
            active_grants: grants,
        }
    }

    #[test]
    fn scope_validation_and_role_grant_capping() {
        let acc = Uuid::new_v4();
        let member_start_only = make_user_snapshot(
            Role::Member,
            vec![UserGrantSnapshot {
                cloud_account_id: acc,
                allowed_actions: vec!["start".to_string(), "stop".to_string()],
                allowed_regions: None,
                grant_version: 1,
                expires_at: None,
            }],
        );

        let scopes = validate_and_normalize_scopes(&[
            "instances:read".to_string(),
            "instances:write".to_string(),
        ])
        .unwrap();
        assert!(validate_requested_scopes_for_user(&scopes, &member_start_only).is_ok());

        // Member cannot request admin scope or ungranted create/destroy.
        assert!(
            validate_requested_scopes_for_user(&["admin".to_string()], &member_start_only).is_err()
        );
        assert!(validate_requested_scopes_for_user(
            &["instances:create".to_string()],
            &member_start_only
        )
        .is_err());
        assert!(validate_requested_scopes_for_user(
            &["instances:destroy".to_string()],
            &member_start_only
        )
        .is_err());

        // Readonly cannot request write scopes.
        let readonly = make_user_snapshot(Role::Readonly, vec![]);
        assert!(
            validate_requested_scopes_for_user(&["instances:read".to_string()], &readonly).is_ok()
        );
        assert!(
            validate_requested_scopes_for_user(&["instances:write".to_string()], &readonly)
                .is_err()
        );

        // Effective intersection drops write scopes when user is demoted or grants revoked.
        let declared = vec![
            "instances:read".to_string(),
            "instances:write".to_string(),
            "instances:create".to_string(),
        ];
        assert_eq!(
            compute_effective_token_scopes(
                &declared,
                Role::Member,
                &member_start_only.active_grants
            ),
            vec!["instances:read".to_string(), "instances:write".to_string()]
        );
        assert_eq!(
            compute_effective_token_scopes(&declared, Role::Member, &[]),
            vec!["instances:read".to_string()]
        );
        assert_eq!(
            compute_effective_token_scopes(
                &declared,
                Role::Readonly,
                &member_start_only.active_grants
            ),
            vec!["instances:read".to_string()]
        );
    }

    #[test]
    fn sliding_window_rate_limiter_enforces_limit_and_recovers() {
        let limiter = SlidingWindowRateLimiter::new();
        let key = RateLimitKey::ApiToken(Uuid::new_v4());
        let t0 = DateTime::parse_from_rfc3339("2026-12-31T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        assert!(limiter.check_and_record(key, 2, t0).is_ok());
        assert!(limiter
            .check_and_record(key, 2, t0 + Duration::seconds(10))
            .is_ok());

        let err = limiter
            .check_and_record(key, 2, t0 + Duration::seconds(20))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::RateLimited);
        let retry_secs: u64 = err
            .details
            .iter()
            .find(|d| d.field == "retry_after_secs")
            .unwrap()
            .reason
            .parse()
            .unwrap();
        assert_eq!(retry_secs, 40);

        // Once 60s passes after oldest hit, slot opens again.
        assert!(limiter
            .check_and_record(key, 2, t0 + Duration::seconds(61))
            .is_ok());
    }

    #[test]
    fn target_scope_digest_is_order_independent() {
        let r1 = ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: "inst_a".to_string(),
            generation: 2,
        };
        let r2 = ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: "inst_b".to_string(),
            generation: 5,
        };
        let d_ab = compute_target_scope_digest_str(&[r1.clone(), r2.clone()]).unwrap();
        let d_ba = compute_target_scope_digest_str(&[r2, r1]).unwrap();
        assert_eq!(d_ab, d_ba);
        assert!(d_ab.starts_with("sha256:"));
    }

    #[test]
    fn scheduled_policy_guard_rejects_interactive_tokens_and_stale_versions() {
        let acc = Uuid::new_v4();
        let now = Utc::now();
        let user = make_user_snapshot(
            Role::Member,
            vec![UserGrantSnapshot {
                cloud_account_id: acc,
                allowed_actions: vec!["stop".to_string()],
                allowed_regions: None,
                grant_version: 3,
                expires_at: None,
            }],
        );

        let ok = verify_scheduled_policy_execution(&ScheduledPolicyExecutionInput {
            execution_identity: AuthIdentityType::Scheduler,
            interactive_confirmation_token: None,
            persisted_policy_version: 2,
            current_policy_version: 2,
            policy_enabled: true,
            user: &user,
            required_action: AuthzAction::StopInstance,
            target_account_id: acc,
            expected_grant_version: Some(3),
            now,
        });
        assert!(ok.is_ok());

        let with_interactive_token =
            verify_scheduled_policy_execution(&ScheduledPolicyExecutionInput {
                execution_identity: AuthIdentityType::Scheduler,
                interactive_confirmation_token: Some("cp_cnf_stale_token_12345678"),
                persisted_policy_version: 2,
                current_policy_version: 2,
                policy_enabled: true,
                user: &user,
                required_action: AuthzAction::StopInstance,
                target_account_id: acc,
                expected_grant_version: Some(3),
                now,
            });
        assert_eq!(
            with_interactive_token.unwrap_err().code,
            ErrorCode::ConfirmationMismatch
        );

        let stale_policy = verify_scheduled_policy_execution(&ScheduledPolicyExecutionInput {
            execution_identity: AuthIdentityType::Scheduler,
            interactive_confirmation_token: None,
            persisted_policy_version: 1,
            current_policy_version: 2,
            policy_enabled: true,
            user: &user,
            required_action: AuthzAction::StopInstance,
            target_account_id: acc,
            expected_grant_version: Some(3),
            now,
        });
        assert_eq!(stale_policy.unwrap_err().code, ErrorCode::ResourceConflict);
    }
}
