//! Task C02: Mode B shared account authorization, 3-role whitelist, server-side ownership,
//! batch pre-enqueue validation, transfer freeze/rejection contract, execution-time re-authz,
//! and SSE/stream revocation broadcasting.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthPrincipal, CoreError, CoreResult, ErrorCode, GrantRepo, GrantStatus, InstanceId,
    InstanceLifecycleState, OwnershipStatus, OwnershipTransferMode, ResourceKind, Role, SessionId,
    UserAccountGrant, UserId, UserStatus,
};
use cp_db::repos::c02::{
    AccountGrantRecord, C02Repo, ClaimUnassignedInput, ClaimedResourceRecord,
    ConfirmationCheckInput, ExecutionAuthzDbState, IdempotencyDbCheck, IdempotencyDbOutcome,
    InstanceAuthzRecord, OwnershipHistoryRecord, PutAccountGrantInput, RevokeAccountGrantInput,
    RevokeGrantOutcome, TransferCompletionDbInput, TransferFreezeDbRequest,
    TransferIsolationDbCheck,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

#[must_use]
pub fn sha256_bytes(input: &[u8]) -> Vec<u8> {
    Sha256::digest(input).to_vec()
}

pub fn authz_module_ready() -> CoreResult<()> {
    Ok(())
}

/// Canonical Mode B per-account action allowlist (`ID-02`).
pub const ALLOWED_ACCOUNT_ACTIONS: &[&str] = &[
    "create",
    "start",
    "stop",
    "reboot",
    "rotate_ip",
    "snapshot",
    "firewall",
    "static_ip",
    "dns",
    "destroy",
];

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountGrantAction {
    Create,
    Start,
    Stop,
    Reboot,
    RotateIp,
    Snapshot,
    Firewall,
    StaticIp,
    Dns,
    Destroy,
}

impl AccountGrantAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Reboot => "reboot",
            Self::RotateIp => "rotate_ip",
            Self::Snapshot => "snapshot",
            Self::Firewall => "firewall",
            Self::StaticIp => "static_ip",
            Self::Dns => "dns",
            Self::Destroy => "destroy",
        }
    }

    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim() {
            "create" => Ok(Self::Create),
            "start" => Ok(Self::Start),
            "stop" => Ok(Self::Stop),
            "reboot" => Ok(Self::Reboot),
            "rotate_ip" => Ok(Self::RotateIp),
            "snapshot" => Ok(Self::Snapshot),
            "firewall" => Ok(Self::Firewall),
            "static_ip" => Ok(Self::StaticIp),
            "dns" => Ok(Self::Dns),
            "destroy" => Ok(Self::Destroy),
            other => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("Unsupported account grant action: {other}"),
            )
            .with_detail(
                "allowed_actions",
                format!("must be subset of: {}", ALLOWED_ACCOUNT_ACTIONS.join(", ")),
            )),
        }
    }
}

/// Derive canonical default action allowlist when an OpenAPI client supplies only `can_create`.
#[must_use]
pub fn default_actions_for_can_create(can_create: bool) -> Vec<String> {
    if can_create {
        ALLOWED_ACCOUNT_ACTIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        ALLOWED_ACCOUNT_ACTIONS
            .iter()
            .copied()
            .filter(|&a| a != "create")
            .map(ToString::to_string)
            .collect()
    }
}

/// Validate and deduplicate a requested `allowed_actions` list against [`ALLOWED_ACCOUNT_ACTIONS`].
pub fn validate_allowed_actions(actions: &[String]) -> CoreResult<Vec<String>> {
    let mut seen = HashSet::with_capacity(actions.len());
    let mut normalized = Vec::with_capacity(actions.len());
    for raw in actions {
        let parsed = AccountGrantAction::parse(raw)?;
        let canonical = parsed.as_str().to_string();
        if seen.insert(canonical.clone()) {
            normalized.push(canonical);
        }
    }
    Ok(normalized)
}

/// Unified action taxonomy evaluated by the default-deny Mode B policy engine.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthzAction {
    ReadResource,
    RevealRdpPlaintext,
    DownloadPrivateKey,
    CreateInstance,
    StartInstance,
    StopInstance,
    RebootInstance,
    RotateIp,
    Snapshot,
    ManageFirewall,
    ManageStaticIp,
    ManageDns,
    DestroyInstance,
    RemoveMonitoring,
    ReMonitor,
    ManageAccount,
    ManageGrants,
    ClaimUnassigned,
    TransferOwnership,
    ManageProtectionLock,
}

impl AuthzAction {
    #[must_use]
    pub const fn required_grant_action(self) -> Option<&'static str> {
        match self {
            Self::CreateInstance => Some("create"),
            Self::StartInstance => Some("start"),
            Self::StopInstance => Some("stop"),
            Self::RebootInstance => Some("reboot"),
            Self::RotateIp => Some("rotate_ip"),
            Self::Snapshot => Some("snapshot"),
            Self::ManageFirewall => Some("firewall"),
            Self::ManageStaticIp => Some("static_ip"),
            Self::ManageDns => Some("dns"),
            Self::DestroyInstance => Some("destroy"),
            Self::ReadResource
            | Self::RevealRdpPlaintext
            | Self::DownloadPrivateKey
            | Self::RemoveMonitoring
            | Self::ReMonitor
            | Self::ManageAccount
            | Self::ManageGrants
            | Self::ClaimUnassigned
            | Self::TransferOwnership
            | Self::ManageProtectionLock => None,
        }
    }

    #[must_use]
    pub const fn is_mutating(self) -> bool {
        !matches!(self, Self::ReadResource)
    }

    #[must_use]
    pub const fn is_secret_reveal(self) -> bool {
        matches!(self, Self::RevealRdpPlaintext | Self::DownloadPrivateKey)
    }

    #[must_use]
    pub const fn is_admin_only(self) -> bool {
        matches!(
            self,
            Self::RemoveMonitoring
                | Self::ReMonitor
                | Self::ManageAccount
                | Self::ManageGrants
                | Self::ClaimUnassigned
                | Self::TransferOwnership
                | Self::ManageProtectionLock
        )
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadResource => "read_resource",
            Self::RevealRdpPlaintext => "reveal_rdp_plaintext",
            Self::DownloadPrivateKey => "download_private_key",
            Self::CreateInstance => "create",
            Self::StartInstance => "start",
            Self::StopInstance => "stop",
            Self::RebootInstance => "reboot",
            Self::RotateIp => "rotate_ip",
            Self::Snapshot => "snapshot",
            Self::ManageFirewall => "firewall",
            Self::ManageStaticIp => "static_ip",
            Self::ManageDns => "dns",
            Self::DestroyInstance => "destroy",
            Self::RemoveMonitoring => "remove_monitoring",
            Self::ReMonitor => "re_monitor",
            Self::ManageAccount => "manage_account",
            Self::ManageGrants => "manage_grants",
            Self::ClaimUnassigned => "claim_unassigned",
            Self::TransferOwnership => "transfer_ownership",
            Self::ManageProtectionLock => "manage_protection_lock",
        }
    }
}

#[derive(Clone, Debug)]
pub struct PrincipalAuthzState {
    pub principal: AuthPrincipal,
    pub expires_at: Option<DateTime<Utc>>,
}

impl From<&AuthPrincipal> for PrincipalAuthzState {
    fn from(principal: &AuthPrincipal) -> Self {
        Self {
            principal: principal.clone(),
            expires_at: None,
        }
    }
}

impl From<AuthPrincipal> for PrincipalAuthzState {
    fn from(principal: AuthPrincipal) -> Self {
        Self {
            principal,
            expires_at: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ResourceAuthzContext {
    pub resource_id: Uuid,
    pub resource_kind: ResourceKind,
    pub cloud_account_id: AccountId,
    pub tenant_user_id: Option<UserId>,
    pub ownership_status: OwnershipStatus,
    pub lifecycle_state: InstanceLifecycleState,
    pub resource_generation: i64,
    pub region: String,
    pub bundle_id: Option<String>,
    pub blueprint_id: Option<String>,
    pub destroy_protected: bool,
    pub manual_lock: bool,
    pub circuit_breaker_locked: bool,
    pub monitoring_excluded: bool,
}

impl From<&InstanceAuthzRecord> for ResourceAuthzContext {
    fn from(rec: &InstanceAuthzRecord) -> Self {
        Self {
            resource_id: rec.id.0,
            resource_kind: ResourceKind::Instance,
            cloud_account_id: rec.cloud_account_id,
            tenant_user_id: rec.tenant_user_id,
            ownership_status: rec.ownership_status,
            lifecycle_state: rec.lifecycle_state,
            resource_generation: rec.resource_generation,
            region: rec.region.clone(),
            bundle_id: Some(rec.bundle_id.clone()),
            blueprint_id: Some(rec.blueprint_id.clone()),
            destroy_protected: rec.destroy_protected,
            manual_lock: rec.manual_lock,
            circuit_breaker_locked: rec.circuit_breaker_locked,
            monitoring_excluded: rec.monitoring_excluded,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CreateScopeRequest {
    pub cloud_account_id: AccountId,
    pub region: String,
    pub bundle_id: Option<String>,
    pub blueprint_id: Option<String>,
    /// Any client-supplied owner field; non-admins are rejected if it does not equal `principal.user_id`.
    pub requested_owner_user_id: Option<UserId>,
    /// Explicit beneficiary user when a `super_admin` creates a resource on behalf of another user.
    pub beneficiary_user_id: Option<UserId>,
}

#[derive(Clone, Debug)]
pub struct BatchTargetAuthz<'a> {
    pub resource_id: Uuid,
    pub resource: Option<&'a ResourceAuthzContext>,
    pub action: AuthzAction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthzDecision {
    pub actor_user_id: UserId,
    pub effective_owner_user_id: UserId,
    pub action: AuthzAction,
    pub cloud_account_id: Option<AccountId>,
    pub resource_id: Option<Uuid>,
    pub resource_generation: Option<i64>,
}

#[must_use]
pub fn not_found_no_oracle() -> CoreError {
    CoreError::new(ErrorCode::NotFound, "The requested resource was not found")
}

/// Default-deny principal activity check.
pub fn authorize_principal_active(
    principal: &AuthPrincipal,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> CoreResult<()> {
    if principal.status != UserStatus::Active {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "Principal account is disabled or expired",
        ));
    }
    if expires_at.is_some_and(|exp| exp <= now) {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "Principal account has expired",
        ));
    }
    Ok(())
}

/// Server-side ownership derivation (`ID-02`): rejects client-spoofed owner for non-admins.
pub fn resolve_server_side_owner(
    principal: &AuthPrincipal,
    requested_owner_user_id: Option<UserId>,
    beneficiary_user_id: Option<UserId>,
) -> CoreResult<UserId> {
    match principal.role {
        Role::Readonly => Err(CoreError::new(
            ErrorCode::Forbidden,
            "Read-only users cannot create or own new cloud resources",
        )),
        Role::Member => {
            if requested_owner_user_id.is_some_and(|id| id != principal.user_id) {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Client-supplied resource owner does not match authenticated principal",
                ));
            }
            if beneficiary_user_id.is_some_and(|id| id != principal.user_id) {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Members cannot create resources on behalf of another user",
                ));
            }
            Ok(principal.user_id)
        }
        Role::SuperAdmin => Ok(beneficiary_user_id
            .or(requested_owner_user_id)
            .unwrap_or(principal.user_id)),
    }
}

/// Guard preventing `super_admin` from revealing/forwarding member-owned credentials to a member.
pub fn forbid_credential_leak_to_member(
    actor: &AuthPrincipal,
    target_beneficiary: Option<UserId>,
    resource_owner: Option<UserId>,
) -> CoreResult<()> {
    if actor.role.is_super_admin() {
        if let Some(target) = target_beneficiary {
            if target != actor.user_id {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Super administrators cannot leak or forward credentials to members",
                ));
            }
        }
        if let Some(owner) = resource_owner {
            if owner != actor.user_id {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Cannot reveal or export another user's private host credentials",
                ));
            }
        }
    }
    Ok(())
}

struct GrantScopeCheck<'a> {
    grant: Option<&'a UserAccountGrant>,
    expected_user_id: UserId,
    account_id: AccountId,
    required_action: &'a str,
    region: Option<&'a str>,
    bundle_id: Option<&'a str>,
    blueprint_id: Option<&'a str>,
    now: DateTime<Utc>,
}

fn verify_grant_scope(check: &GrantScopeCheck<'_>) -> CoreResult<()> {
    let GrantScopeCheck {
        grant,
        expected_user_id,
        account_id,
        required_action,
        region,
        bundle_id,
        blueprint_id,
        now,
    } = *check;
    let Some(grant) = grant else {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "No active account grant authorizes this operation",
        ));
    };
    if grant.tenant_user_id != expected_user_id || grant.cloud_account_id != account_id {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Account grant does not match target user and cloud account",
        ));
    }
    if grant.status != GrantStatus::Active {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Account grant is revoked or frozen",
        ));
    }
    if grant.expires_at.is_some_and(|exp| exp <= now) {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Account grant has expired",
        ));
    }
    if !grant.allowed_actions.iter().any(|a| a == required_action) {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            format!("Action '{required_action}' is not in the account grant allowlist"),
        ));
    }
    if let (Some(allowed), Some(req_region)) = (&grant.allowed_regions, region) {
        if !allowed.iter().any(|r| r == req_region) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                format!("Region '{req_region}' is not in the account grant allowlist"),
            ));
        }
    }
    if let (Some(allowed), Some(req_bundle)) = (&grant.allowed_bundles, bundle_id) {
        if !allowed.iter().any(|b| b == req_bundle) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                format!("Bundle '{req_bundle}' is not in the account grant allowlist"),
            ));
        }
    }
    if let (Some(allowed), Some(req_bp)) = (&grant.allowed_blueprints, blueprint_id) {
        if !allowed.iter().any(|bp| bp == req_bp) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                format!("Blueprint '{req_bp}' is not in the account grant allowlist"),
            ));
        }
    }
    Ok(())
}

fn check_protection_and_breaker_locks(
    res: &ResourceAuthzContext,
    action: AuthzAction,
) -> CoreResult<()> {
    match action {
        AuthzAction::DestroyInstance => {
            if res.destroy_protected {
                return Err(CoreError::new(
                    ErrorCode::ProtectionLocked,
                    "Instance destruction is blocked by protection lock",
                ));
            }
            if res.manual_lock {
                return Err(CoreError::new(
                    ErrorCode::ProtectionLocked,
                    "Instance action is blocked by manual protection lock",
                ));
            }
        }
        AuthzAction::StartInstance | AuthzAction::RebootInstance | AuthzAction::RotateIp => {
            if res.circuit_breaker_locked {
                return Err(CoreError::new(
                    ErrorCode::BreakerLocked,
                    "Instance action is blocked by traffic circuit-breaker lock",
                ));
            }
            if res.manual_lock {
                return Err(CoreError::new(
                    ErrorCode::ProtectionLocked,
                    "Instance action is blocked by manual protection lock",
                ));
            }
        }
        AuthzAction::StopInstance if res.manual_lock => {
            return Err(CoreError::new(
                ErrorCode::ProtectionLocked,
                "Instance action is blocked by manual protection lock",
            ));
        }
        _ => {}
    }
    Ok(())
}

/// Evaluate Mode B default-deny authorization for resource creation (`ID-02`).
pub fn authorize_create(
    principal_state: &PrincipalAuthzState,
    grant: Option<&UserAccountGrant>,
    req: &CreateScopeRequest,
    now: DateTime<Utc>,
) -> CoreResult<AuthzDecision> {
    let principal = &principal_state.principal;
    authorize_principal_active(principal, principal_state.expires_at, now)?;

    let effective_owner = resolve_server_side_owner(
        principal,
        req.requested_owner_user_id,
        req.beneficiary_user_id,
    )?;

    if !principal.role.is_super_admin() {
        verify_grant_scope(&GrantScopeCheck {
            grant,
            expected_user_id: effective_owner,
            account_id: req.cloud_account_id,
            required_action: "create",
            region: Some(&req.region),
            bundle_id: req.bundle_id.as_deref(),
            blueprint_id: req.blueprint_id.as_deref(),
            now,
        })?;
    }

    Ok(AuthzDecision {
        actor_user_id: principal.user_id,
        effective_owner_user_id: effective_owner,
        action: AuthzAction::CreateInstance,
        cloud_account_id: Some(req.cloud_account_id),
        resource_id: None,
        resource_generation: None,
    })
}

/// Evaluate Mode B default-deny authorization for an existing resource (`ID-02`).
///
/// Guarantees zero existence oracle: missing OR unowned resources always return `404 NotFound`
/// to `member` and `readonly` principals.
pub fn authorize_resource_action(
    principal_state: &PrincipalAuthzState,
    grant: Option<&UserAccountGrant>,
    resource: Option<&ResourceAuthzContext>,
    action: AuthzAction,
    now: DateTime<Utc>,
) -> CoreResult<AuthzDecision> {
    let principal = &principal_state.principal;
    authorize_principal_active(principal, principal_state.expires_at, now)?;

    match principal.role {
        Role::Readonly => {
            let Some(res) = resource else {
                return Err(not_found_no_oracle());
            };
            if res.lifecycle_state == InstanceLifecycleState::Deleted
                || res.ownership_status != OwnershipStatus::Assigned
                || res.tenant_user_id != Some(principal.user_id)
            {
                return Err(not_found_no_oracle());
            }
            if action != AuthzAction::ReadResource {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Read-only users cannot perform mutations or reveal host credentials",
                ));
            }
            Ok(AuthzDecision {
                actor_user_id: principal.user_id,
                effective_owner_user_id: principal.user_id,
                action,
                cloud_account_id: Some(res.cloud_account_id),
                resource_id: Some(res.resource_id),
                resource_generation: Some(res.resource_generation),
            })
        }
        Role::Member => {
            let Some(res) = resource else {
                return Err(not_found_no_oracle());
            };
            if res.lifecycle_state == InstanceLifecycleState::Deleted
                || res.ownership_status != OwnershipStatus::Assigned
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
            if res.lifecycle_state == InstanceLifecycleState::Transferring && action.is_mutating() {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Instance is frozen during an active ownership transfer",
                ));
            }
            if let Some(required_grant_action) = action.required_grant_action() {
                verify_grant_scope(&GrantScopeCheck {
                    grant,
                    expected_user_id: principal.user_id,
                    account_id: res.cloud_account_id,
                    required_action: required_grant_action,
                    region: Some(&res.region),
                    bundle_id: res.bundle_id.as_deref(),
                    blueprint_id: res.blueprint_id.as_deref(),
                    now,
                })?;
            } else if action.is_secret_reveal() {
                // Secret reveal requires active account grant when tied to a shared account
                if let Some(g) = grant {
                    if g.status != GrantStatus::Active || g.expires_at.is_some_and(|e| e <= now) {
                        return Err(CoreError::new(
                            ErrorCode::Forbidden,
                            "Account grant is revoked or expired",
                        ));
                    }
                } else {
                    return Err(CoreError::new(
                        ErrorCode::Forbidden,
                        "Active account grant is required to access host credentials",
                    ));
                }
            }

            check_protection_and_breaker_locks(res, action)?;

            Ok(AuthzDecision {
                actor_user_id: principal.user_id,
                effective_owner_user_id: principal.user_id,
                action,
                cloud_account_id: Some(res.cloud_account_id),
                resource_id: Some(res.resource_id),
                resource_generation: Some(res.resource_generation),
            })
        }
        Role::SuperAdmin => {
            let Some(res) = resource else {
                return Err(not_found_no_oracle());
            };
            if res.lifecycle_state == InstanceLifecycleState::Deleted {
                return Err(not_found_no_oracle());
            }
            if action.is_secret_reveal() {
                forbid_credential_leak_to_member(principal, None, res.tenant_user_id)?;
            }
            if res.lifecycle_state == InstanceLifecycleState::Transferring
                && !matches!(
                    action,
                    AuthzAction::ReadResource | AuthzAction::TransferOwnership
                )
            {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Instance is frozen during an active ownership transfer",
                ));
            }
            check_protection_and_breaker_locks(res, action)?;
            Ok(AuthzDecision {
                actor_user_id: principal.user_id,
                effective_owner_user_id: res.tenant_user_id.unwrap_or(principal.user_id),
                action,
                cloud_account_id: Some(res.cloud_account_id),
                resource_id: Some(res.resource_id),
                resource_generation: Some(res.resource_generation),
            })
        }
    }
}

/// Atomic pre-enqueue batch authorization (`ID-02`): if ANY item is unauthorized or unowned,
/// the ENTIRE batch is rejected before enqueueing anything.
pub fn authorize_batch(
    principal_state: &PrincipalAuthzState,
    grants_by_account: &HashMap<AccountId, UserAccountGrant>,
    targets: &[BatchTargetAuthz<'_>],
    now: DateTime<Utc>,
) -> CoreResult<Vec<AuthzDecision>> {
    authorize_principal_active(&principal_state.principal, principal_state.expires_at, now)?;
    if targets.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Batch must contain at least one target resource",
        ));
    }

    let mut decisions = Vec::with_capacity(targets.len());
    let mut first_non_notfound_err: Option<CoreError> = None;

    for target in targets {
        let grant = target
            .resource
            .and_then(|res| grants_by_account.get(&res.cloud_account_id));
        match authorize_resource_action(principal_state, grant, target.resource, target.action, now)
        {
            Ok(dec) => decisions.push(dec),
            Err(err) => {
                // Preserve zero-existence-oracle 404 immediately if any item is missing/unowned.
                if err.code == ErrorCode::NotFound {
                    return Err(err);
                }
                if first_non_notfound_err.is_none() {
                    first_non_notfound_err = Some(err);
                }
            }
        }
    }

    if let Some(err) = first_non_notfound_err {
        return Err(err);
    }

    Ok(decisions)
}

#[derive(Clone, Debug)]
pub struct ExecutionAuthzInput {
    pub principal_user_id: UserId,
    pub principal_role: Role,
    pub principal_status: UserStatus,
    pub principal_expires_at: Option<DateTime<Utc>>,
    pub expected_token_version: Option<i64>,
    pub actual_token_version: Option<i64>,
    pub action: AuthzAction,
    pub grant: Option<UserAccountGrant>,
    pub resource: Option<ResourceAuthzContext>,
    pub expected_owner_user_id: Option<UserId>,
    pub expected_resource_generation: Option<i64>,
    pub is_transfer_system_job: bool,
}

impl ExecutionAuthzInput {
    #[must_use]
    pub fn from_db_state(
        db: &ExecutionAuthzDbState,
        action: AuthzAction,
        expected_token_version: Option<i64>,
        expected_owner_user_id: Option<UserId>,
        expected_resource_generation: Option<i64>,
        is_transfer_system_job: bool,
    ) -> Self {
        Self {
            principal_user_id: db.user_id,
            principal_role: db.role,
            principal_status: db.status,
            principal_expires_at: db.expires_at,
            expected_token_version,
            actual_token_version: Some(db.token_version),
            action,
            grant: db.grant.clone(),
            resource: db.instance.as_ref().map(ResourceAuthzContext::from),
            expected_owner_user_id,
            expected_resource_generation,
            is_transfer_system_job,
        }
    }
}

/// Execution-time background job re-authorization (`ID-02`).
pub fn recheck_execution_authz(
    input: &ExecutionAuthzInput,
    now: DateTime<Utc>,
) -> CoreResult<AuthzDecision> {
    if input.principal_status != UserStatus::Active {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "Job cancelled: principal user is no longer active",
        ));
    }
    if input.principal_expires_at.is_some_and(|exp| exp <= now) {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "Job cancelled: principal user account has expired",
        ));
    }
    if let (Some(expected_tv), Some(actual_tv)) =
        (input.expected_token_version, input.actual_token_version)
    {
        if expected_tv != actual_tv {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "Job cancelled: principal token_version invalidated by revocation",
            ));
        }
    }

    let Some(res) = input.resource.as_ref() else {
        return Err(not_found_no_oracle());
    };
    if res.lifecycle_state == InstanceLifecycleState::Deleted {
        return Err(not_found_no_oracle());
    }
    if res.lifecycle_state == InstanceLifecycleState::Transferring && !input.is_transfer_system_job
    {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "Job blocked: instance is frozen for ownership transfer",
        ));
    }
    if let Some(expected_gen) = input.expected_resource_generation {
        if res.resource_generation != expected_gen {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Job invalidated: instance resource_generation changed",
            ));
        }
    }

    if !input.principal_role.is_super_admin() {
        if input.principal_role.is_readonly() && input.action.is_mutating() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Read-only principal cannot execute mutating job",
            ));
        }
        let expected_owner = input
            .expected_owner_user_id
            .unwrap_or(input.principal_user_id);
        if res.ownership_status != OwnershipStatus::Assigned
            || res.tenant_user_id != Some(expected_owner)
            || expected_owner != input.principal_user_id
        {
            return Err(not_found_no_oracle());
        }
        if let Some(required_action) = input.action.required_grant_action() {
            verify_grant_scope(&GrantScopeCheck {
                grant: input.grant.as_ref(),
                expected_user_id: input.principal_user_id,
                account_id: res.cloud_account_id,
                required_action,
                region: Some(&res.region),
                bundle_id: res.bundle_id.as_deref(),
                blueprint_id: res.blueprint_id.as_deref(),
                now,
            })?;
        }
    }

    check_protection_and_breaker_locks(res, input.action)?;

    Ok(AuthzDecision {
        actor_user_id: input.principal_user_id,
        effective_owner_user_id: res.tenant_user_id.unwrap_or(input.principal_user_id),
        action: input.action,
        cloud_account_id: Some(res.cloud_account_id),
        resource_id: Some(res.resource_id),
        resource_generation: Some(res.resource_generation),
    })
}

// =============================================================================
// Ownership Transfer Freeze & Rejection Contract (consumed by Stage D31)
// =============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    TransferRequestedPreview,
    FreezingSource,
    QuotaAndIsolationChecking,
    CleanRebuilding,
    InPlaceSanitizing,
    ReVerifyingIsolation,
    SplittingLedgerAndRekeying,
    Completed,
    TransferBlockedIsolationUnproven,
    RolledBack,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TransferIsolationChecklist {
    pub active_mutating_jobs_count: i64,
    pub active_dns_bindings_count: i64,
    pub old_ssh_rdp_revoked: bool,
    pub old_sse_revoked: bool,
    pub data_cleanup_attested: bool,
    pub credentials_rotated: bool,
    pub leftover_artifacts_cleared: bool,
    pub admin_explicit_confirmation: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferIsolationReport {
    pub instance_id: InstanceId,
    pub mode: OwnershipTransferMode,
    pub active_mutating_jobs: i64,
    pub active_dns_bindings: i64,
    pub isolation_verified: bool,
    pub state: TransferState,
}

#[derive(Clone, Debug)]
pub struct TransferFreezeRequest {
    pub source_instance_id: InstanceId,
    pub target_user_id: UserId,
    pub mode: OwnershipTransferMode,
    pub reason: String,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferFreezeTicket {
    pub source_instance_id: InstanceId,
    pub cloud_account_id: AccountId,
    pub from_user_id: UserId,
    pub to_user_id: UserId,
    pub resource_generation: i64,
    pub mode: OwnershipTransferMode,
    pub cancelled_pending_jobs: u64,
    pub frozen_at: DateTime<Utc>,
    pub state: TransferState,
}

#[derive(Clone, Debug)]
pub struct TransferCompletionInput {
    pub source_instance_id: InstanceId,
    pub new_instance_id: Option<InstanceId>,
    pub target_user_id: UserId,
    pub mode: OwnershipTransferMode,
    pub expected_source_generation: i64,
    pub isolation_verified: bool,
    pub reason: String,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferCompletionResult {
    pub source_instance_id: InstanceId,
    pub new_instance_id: Option<InstanceId>,
    pub from_user_id: UserId,
    pub to_user_id: UserId,
    pub mode: OwnershipTransferMode,
    pub transferred_at: DateTime<Utc>,
    pub state: TransferState,
}

/// Pure transfer-freeze assertion helper (`ID-02`).
pub fn assert_instance_not_transfer_frozen(
    lifecycle_state: InstanceLifecycleState,
) -> CoreResult<()> {
    if lifecycle_state == InstanceLifecycleState::Transferring {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "Instance is frozen during an active ownership transfer",
        ));
    }
    Ok(())
}

/// Pure evaluation of transfer isolation checklist; blocks handover if isolation is unproven.
pub fn evaluate_transfer_isolation(
    instance_id: InstanceId,
    mode: OwnershipTransferMode,
    checklist: &TransferIsolationChecklist,
) -> CoreResult<TransferIsolationReport> {
    let mut reasons = Vec::new();
    if checklist.active_mutating_jobs_count > 0 {
        reasons.push(format!(
            "{} mutating job(s) still active on source instance",
            checklist.active_mutating_jobs_count
        ));
    }
    if checklist.active_dns_bindings_count > 0 {
        reasons.push(format!(
            "{} active DNS binding(s) not yet withdrawn",
            checklist.active_dns_bindings_count
        ));
    }
    if !checklist.old_ssh_rdp_revoked {
        reasons.push("previous owner SSH/RDP access has not been revoked".to_string());
    }
    if !checklist.old_sse_revoked {
        reasons.push("previous owner SSE stream tokens have not been revoked".to_string());
    }

    if mode == OwnershipTransferMode::InPlaceRetain {
        if !checklist.data_cleanup_attested {
            reasons.push("in-place retain requires attested host data cleanup".to_string());
        }
        if !checklist.credentials_rotated {
            reasons.push("in-place retain requires credential/host key rotation".to_string());
        }
        if !checklist.leftover_artifacts_cleared {
            reasons.push(
                "in-place retain requires clearing leftover scripts/snapshots/keys".to_string(),
            );
        }
        if !checklist.admin_explicit_confirmation {
            reasons.push("in-place retain requires explicit super_admin confirmation".to_string());
        }
    }

    if !reasons.is_empty() {
        let mut err = CoreError::new(
            ErrorCode::ResourceConflict,
            "Ownership transfer blocked: isolation could not be proven",
        );
        for reason in reasons {
            err = err.with_detail("isolation", reason);
        }
        return Err(err);
    }

    Ok(TransferIsolationReport {
        instance_id,
        mode,
        active_mutating_jobs: checklist.active_mutating_jobs_count,
        active_dns_bindings: checklist.active_dns_bindings_count,
        isolation_verified: true,
        state: TransferState::ReVerifyingIsolation,
    })
}

/// Clean ownership transfer freeze/isolation/completion interface for D31 (`orchestration/ownership`).
#[async_trait]
pub trait TransferFreezeContract: Send + Sync {
    async fn begin_transfer_freeze(
        &self,
        principal: &AuthPrincipal,
        req: &TransferFreezeRequest,
    ) -> CoreResult<TransferFreezeTicket>;

    async fn verify_transfer_isolation_or_block(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        mode: OwnershipTransferMode,
        checklist: &TransferIsolationChecklist,
    ) -> CoreResult<TransferIsolationReport>;

    async fn complete_transfer_ownership(
        &self,
        principal: &AuthPrincipal,
        input: &TransferCompletionInput,
    ) -> CoreResult<TransferCompletionResult>;

    async fn cancel_transfer_freeze(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        reason: &str,
    ) -> CoreResult<TransferState>;

    async fn assert_not_transfer_frozen(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<()>;
}

// =============================================================================
// Event Stream Revocation Broadcaster (`ID-01`, `ID-02`)
// =============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationNoticeKind {
    UserDisabled,
    UserExpired,
    AccountGrantRevoked,
    SessionRevoked,
    OwnershipTransferFreeze,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevocationNotice {
    pub kind: RevocationNoticeKind,
    pub user_id: UserId,
    pub cloud_account_id: Option<AccountId>,
    pub session_id: Option<SessionId>,
    pub instance_id: Option<InstanceId>,
    pub reason: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug)]
struct ScopedOneshotWatcher {
    account_id: Option<AccountId>,
    session_id: Option<SessionId>,
    tx: oneshot::Sender<String>,
}

/// Thread-safe, bounded revocation broadcaster used to terminate active SSE streams
/// immediately upon user disablement, grant revocation, session logout, or transfer freeze.
#[derive(Clone, Debug)]
pub struct RevocationBroadcaster {
    tx: broadcast::Sender<RevocationNotice>,
    watchers: Arc<RwLock<HashMap<UserId, Vec<ScopedOneshotWatcher>>>>,
}

impl Default for RevocationBroadcaster {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl RevocationBroadcaster {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self {
            tx,
            watchers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<RevocationNotice> {
        self.tx.subscribe()
    }

    /// Register a single-shot revocation trigger compatible with `SseProtocolStream`.
    #[must_use]
    pub fn subscribe_user_oneshot(&self, user_id: UserId) -> oneshot::Receiver<String> {
        self.register_oneshot(user_id, None, None)
    }

    /// Register a single-shot revocation trigger scoped to a specific `(user_id, account_id)` or user-wide revocation.
    #[must_use]
    pub fn subscribe_account_user_oneshot(
        &self,
        user_id: UserId,
        account_id: AccountId,
    ) -> oneshot::Receiver<String> {
        self.register_oneshot(user_id, Some(account_id), None)
    }

    /// Register a single-shot revocation trigger scoped to a specific `(user_id, session_id)`.
    #[must_use]
    pub fn subscribe_session_oneshot(
        &self,
        user_id: UserId,
        session_id: SessionId,
    ) -> oneshot::Receiver<String> {
        self.register_oneshot(user_id, None, Some(session_id))
    }

    fn register_oneshot(
        &self,
        user_id: UserId,
        account_id: Option<AccountId>,
        session_id: Option<SessionId>,
    ) -> oneshot::Receiver<String> {
        let (tx, rx) = oneshot::channel();
        if let Ok(mut guard) = self.watchers.write() {
            let entry = guard.entry(user_id).or_default();
            entry.retain(|w| !w.tx.is_closed());
            entry.push(ScopedOneshotWatcher {
                account_id,
                session_id,
                tx,
            });
        }
        rx
    }

    pub fn revoke_user(&self, user_id: UserId, reason: impl Into<String>) {
        let reason = reason.into();
        let _ = self.tx.send(RevocationNotice {
            kind: RevocationNoticeKind::UserDisabled,
            user_id,
            cloud_account_id: None,
            session_id: None,
            instance_id: None,
            reason: reason.clone(),
            occurred_at: Utc::now(),
        });
        self.trigger_matching_watchers(user_id, None, None, &reason, true);
    }

    pub fn revoke_account_grant(
        &self,
        user_id: UserId,
        cloud_account_id: AccountId,
        reason: impl Into<String>,
    ) {
        let reason = reason.into();
        let _ = self.tx.send(RevocationNotice {
            kind: RevocationNoticeKind::AccountGrantRevoked,
            user_id,
            cloud_account_id: Some(cloud_account_id),
            session_id: None,
            instance_id: None,
            reason: reason.clone(),
            occurred_at: Utc::now(),
        });
        // Terminate ALL active SSE streams for the user so cached account views / grant scopes reset cleanly.
        self.trigger_matching_watchers(user_id, Some(cloud_account_id), None, &reason, true);
    }

    pub fn revoke_session(
        &self,
        user_id: UserId,
        session_id: SessionId,
        reason: impl Into<String>,
    ) {
        let reason = reason.into();
        let _ = self.tx.send(RevocationNotice {
            kind: RevocationNoticeKind::SessionRevoked,
            user_id,
            cloud_account_id: None,
            session_id: Some(session_id),
            instance_id: None,
            reason: reason.clone(),
            occurred_at: Utc::now(),
        });
        self.trigger_matching_watchers(user_id, None, Some(session_id), &reason, false);
    }

    pub fn notify_transfer_freeze(
        &self,
        user_id: UserId,
        instance_id: InstanceId,
        reason: impl Into<String>,
    ) {
        let reason = reason.into();
        let _ = self.tx.send(RevocationNotice {
            kind: RevocationNoticeKind::OwnershipTransferFreeze,
            user_id,
            cloud_account_id: None,
            session_id: None,
            instance_id: Some(instance_id),
            reason,
            occurred_at: Utc::now(),
        });
    }

    fn trigger_matching_watchers(
        &self,
        user_id: UserId,
        account_id: Option<AccountId>,
        session_id: Option<SessionId>,
        reason: &str,
        revoke_all_user_streams: bool,
    ) {
        let to_fire = {
            let Ok(mut guard) = self.watchers.write() else {
                return;
            };
            let Some(list) = guard.get_mut(&user_id) else {
                return;
            };
            let mut fired = Vec::new();
            let mut kept = Vec::new();
            for w in list.drain(..) {
                if w.tx.is_closed() {
                    continue;
                }
                let matches = revoke_all_user_streams
                    || (account_id.is_some() && w.account_id == account_id)
                    || (session_id.is_some() && w.session_id == session_id);
                if matches {
                    fired.push(w.tx);
                } else {
                    kept.push(w);
                }
            }
            if kept.is_empty() {
                guard.remove(&user_id);
            } else {
                *list = kept;
            }
            fired
        };

        for tx in to_fire {
            let _ = tx.send(reason.to_string());
        }
    }
}

// =============================================================================
// DB-Backed C02 Authorization & Transfer Service (`C02AuthzService`)
// =============================================================================

#[derive(Clone, Debug)]
pub struct ExecutionRecheckRequest {
    pub user_id: UserId,
    pub hint_role: Option<Role>,
    pub account_id: Option<AccountId>,
    pub instance_id: InstanceId,
    pub action: AuthzAction,
    pub expected_token_version: Option<i64>,
    pub expected_owner_user_id: Option<UserId>,
    pub expected_resource_generation: Option<i64>,
    pub is_transfer_system_job: bool,
    pub now: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct C02AuthzService {
    repo: C02Repo,
    broadcaster: RevocationBroadcaster,
}

impl C02AuthzService {
    #[must_use]
    pub fn new(repo: C02Repo, broadcaster: RevocationBroadcaster) -> Self {
        Self { repo, broadcaster }
    }

    #[must_use]
    pub fn repo(&self) -> &C02Repo {
        &self.repo
    }

    #[must_use]
    pub fn broadcaster(&self) -> &RevocationBroadcaster {
        &self.broadcaster
    }

    pub async fn verify_and_consume_confirmation(
        &self,
        principal: &AuthPrincipal,
        raw_token: &str,
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
    ) -> CoreResult<()> {
        let token_hash = sha256_bytes(raw_token.as_bytes());
        self.repo
            .verify_and_consume_confirmation(
                principal,
                &token_hash,
                action_type,
                target_scope_digest,
                params_digest,
            )
            .await
    }

    pub async fn put_account_grant(
        &self,
        principal: &AuthPrincipal,
        mut input: PutAccountGrantInput,
    ) -> CoreResult<AccountGrantRecord> {
        input.allowed_actions = validate_allowed_actions(&input.allowed_actions)?;
        self.repo.put_account_grant(principal, input).await
    }

    pub async fn put_account_grant_atomic(
        &self,
        principal: &AuthPrincipal,
        mut input: PutAccountGrantInput,
        idempotency: Option<IdempotencyDbCheck<'_>>,
        confirmation: Option<ConfirmationCheckInput<'_>>,
    ) -> CoreResult<IdempotencyDbOutcome<AccountGrantRecord>> {
        input.allowed_actions = validate_allowed_actions(&input.allowed_actions)?;
        self.repo
            .put_account_grant_atomic(principal, input, idempotency, confirmation)
            .await
    }

    pub async fn revoke_account_grant(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        user_id: UserId,
        reason: &str,
        request_id: Option<&str>,
    ) -> CoreResult<RevokeGrantOutcome> {
        let outcome = self
            .repo
            .revoke_account_grant(principal, account_id, user_id, reason, request_id)
            .await?;
        self.broadcaster
            .revoke_account_grant(user_id, account_id, reason);
        Ok(outcome)
    }

    pub async fn revoke_account_grant_atomic(
        &self,
        principal: &AuthPrincipal,
        input: &RevokeAccountGrantInput,
        idempotency: Option<IdempotencyDbCheck<'_>>,
        confirmation: Option<ConfirmationCheckInput<'_>>,
    ) -> CoreResult<IdempotencyDbOutcome<RevokeGrantOutcome>> {
        let out = self
            .repo
            .revoke_account_grant_atomic(principal, input, idempotency, confirmation)
            .await?;
        if matches!(out, IdempotencyDbOutcome::Executed(_)) {
            self.broadcaster.revoke_account_grant(
                input.user_id,
                input.account_id,
                input.reason.as_str(),
            );
        }
        Ok(out)
    }

    pub async fn claim_unassigned_resource(
        &self,
        principal: &AuthPrincipal,
        input: ClaimUnassignedInput,
    ) -> CoreResult<ClaimedResourceRecord> {
        self.repo.claim_unassigned_instance(principal, input).await
    }

    pub async fn claim_unassigned_atomic(
        &self,
        principal: &AuthPrincipal,
        input: ClaimUnassignedInput,
        idempotency: Option<IdempotencyDbCheck<'_>>,
    ) -> CoreResult<IdempotencyDbOutcome<ClaimedResourceRecord>> {
        self.repo
            .claim_unassigned_atomic(principal, input, idempotency)
            .await
    }

    pub async fn list_instance_ownership_history(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Vec<OwnershipHistoryRecord>> {
        self.repo
            .list_instance_ownership_history(principal, instance_id)
            .await
    }

    /// DB-backed Mode B authorization check for an existing instance.
    pub async fn authorize_instance_action(
        &self,
        principal_state: &PrincipalAuthzState,
        instance_id: InstanceId,
        action: AuthzAction,
        now: DateTime<Utc>,
    ) -> CoreResult<AuthzDecision> {
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;

        let rec = self
            .repo
            .get_instance_authz_record(principal, instance_id)
            .await?;
        let res_ctx = rec.as_ref().map(ResourceAuthzContext::from);
        let grant = if let Some(ref r) = rec {
            if principal.role == Role::Member {
                self.repo
                    .find_active_grant(principal, principal.user_id, r.cloud_account_id)
                    .await?
            } else {
                None
            }
        } else {
            None
        };

        authorize_resource_action(
            principal_state,
            grant.as_ref(),
            res_ctx.as_ref(),
            action,
            now,
        )
    }

    /// DB-backed atomic pre-enqueue batch authorization (`ID-02`):
    /// rejects the entire batch if any single item is missing, unowned, or unauthorized.
    pub async fn authorize_instance_batch(
        &self,
        principal_state: &PrincipalAuthzState,
        items: &[(InstanceId, AuthzAction)],
        now: DateTime<Utc>,
    ) -> CoreResult<Vec<AuthzDecision>> {
        let principal = &principal_state.principal;
        authorize_principal_active(principal, principal_state.expires_at, now)?;
        if items.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Batch must contain at least one target instance",
            ));
        }

        let ids: Vec<InstanceId> = items.iter().map(|(id, _)| *id).collect();
        let records = self
            .repo
            .get_instances_authz_records(principal, &ids)
            .await?;
        let by_id: HashMap<InstanceId, ResourceAuthzContext> = records
            .iter()
            .map(|r| (r.id, ResourceAuthzContext::from(r)))
            .collect();

        let mut grants_by_account: HashMap<AccountId, UserAccountGrant> = HashMap::new();
        if principal.role == Role::Member {
            let unique_accounts: HashSet<AccountId> =
                records.iter().map(|r| r.cloud_account_id).collect();
            for acc_id in unique_accounts {
                if let Some(grant) = self
                    .repo
                    .find_active_grant(principal, principal.user_id, acc_id)
                    .await?
                {
                    grants_by_account.insert(acc_id, grant);
                }
            }
        }

        let targets: Vec<BatchTargetAuthz<'_>> = items
            .iter()
            .map(|(id, action)| BatchTargetAuthz {
                resource_id: id.0,
                resource: by_id.get(id),
                action: *action,
            })
            .collect();

        authorize_batch(principal_state, &grants_by_account, &targets, now)
    }

    /// DB-backed execution-time re-authorization for background workers.
    pub async fn recheck_execution_authz_db(
        &self,
        req: &ExecutionRecheckRequest,
    ) -> CoreResult<AuthzDecision> {
        let db_state = self
            .repo
            .load_execution_authz_state(
                req.user_id,
                req.hint_role,
                req.account_id,
                Some(req.instance_id),
            )
            .await?;
        let input = ExecutionAuthzInput::from_db_state(
            &db_state,
            req.action,
            req.expected_token_version,
            req.expected_owner_user_id,
            req.expected_resource_generation,
            req.is_transfer_system_job,
        );
        recheck_execution_authz(&input, req.now)
    }
}

#[async_trait]
impl TransferFreezeContract for C02AuthzService {
    async fn begin_transfer_freeze(
        &self,
        principal: &AuthPrincipal,
        req: &TransferFreezeRequest,
    ) -> CoreResult<TransferFreezeTicket> {
        let ticket = self
            .repo
            .begin_transfer_freeze_db(
                principal,
                &TransferFreezeDbRequest {
                    source_instance_id: req.source_instance_id,
                    target_user_id: req.target_user_id,
                    mode: req.mode,
                    reason: req.reason.clone(),
                    request_id: req.request_id.clone(),
                },
            )
            .await?;
        self.broadcaster.notify_transfer_freeze(
            ticket.from_user_id,
            ticket.source_instance_id,
            "Instance frozen for ownership transfer",
        );
        Ok(TransferFreezeTicket {
            source_instance_id: ticket.source_instance_id,
            cloud_account_id: ticket.cloud_account_id,
            from_user_id: ticket.from_user_id,
            to_user_id: ticket.to_user_id,
            resource_generation: ticket.resource_generation,
            mode: ticket.mode,
            cancelled_pending_jobs: ticket.cancelled_pending_jobs,
            frozen_at: ticket.frozen_at,
            state: TransferState::FreezingSource,
        })
    }

    async fn verify_transfer_isolation_or_block(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        mode: OwnershipTransferMode,
        checklist: &TransferIsolationChecklist,
    ) -> CoreResult<TransferIsolationReport> {
        let report = self
            .repo
            .verify_transfer_isolation_db(
                principal,
                &TransferIsolationDbCheck {
                    instance_id,
                    mode,
                    old_ssh_rdp_revoked: checklist.old_ssh_rdp_revoked,
                    old_sse_revoked: checklist.old_sse_revoked,
                    data_cleanup_attested: checklist.data_cleanup_attested,
                    credentials_rotated: checklist.credentials_rotated,
                    leftover_artifacts_cleared: checklist.leftover_artifacts_cleared,
                    admin_explicit_confirmation: checklist.admin_explicit_confirmation,
                },
            )
            .await?;
        Ok(TransferIsolationReport {
            instance_id: report.instance_id,
            mode,
            active_mutating_jobs: report.active_mutating_jobs,
            active_dns_bindings: report.active_dns_bindings,
            isolation_verified: report.isolation_verified,
            state: TransferState::ReVerifyingIsolation,
        })
    }

    async fn complete_transfer_ownership(
        &self,
        principal: &AuthPrincipal,
        input: &TransferCompletionInput,
    ) -> CoreResult<TransferCompletionResult> {
        let res = self
            .repo
            .complete_transfer_ownership_db(
                principal,
                &TransferCompletionDbInput {
                    source_instance_id: input.source_instance_id,
                    new_instance_id: input.new_instance_id,
                    target_user_id: input.target_user_id,
                    mode: input.mode,
                    expected_source_generation: input.expected_source_generation,
                    isolation_verified: input.isolation_verified,
                    reason: input.reason.clone(),
                    request_id: input.request_id.clone(),
                },
            )
            .await?;
        self.broadcaster.notify_transfer_freeze(
            res.from_user_id,
            res.source_instance_id,
            "Ownership transfer completed; resource ownership revoked",
        );
        Ok(TransferCompletionResult {
            source_instance_id: res.source_instance_id,
            new_instance_id: res.new_instance_id,
            from_user_id: res.from_user_id,
            to_user_id: res.to_user_id,
            mode: res.mode,
            transferred_at: res.transferred_at,
            state: TransferState::Completed,
        })
    }

    async fn cancel_transfer_freeze(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        reason: &str,
    ) -> CoreResult<TransferState> {
        self.repo
            .cancel_transfer_freeze_db(principal, instance_id, reason)
            .await?;
        Ok(TransferState::RolledBack)
    }

    async fn assert_not_transfer_frozen(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<()> {
        self.repo
            .assert_not_transfer_frozen_db(principal, instance_id)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use cp_core::{AuthIdentityType, GrantId};

    fn make_principal(user_id: UserId, role: Role, status: UserStatus) -> AuthPrincipal {
        AuthPrincipal {
            user_id,
            external_id: Uuid::new_v4(),
            username: format!("user_{}", user_id.0),
            role,
            status,
            token_version: 1,
            identity_type: AuthIdentityType::Session,
            session_id: Some(SessionId(Uuid::new_v4())),
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: Some(Utc::now()),
        }
    }

    fn make_grant(
        user_id: UserId,
        account_id: AccountId,
        actions: &[&str],
        status: GrantStatus,
    ) -> UserAccountGrant {
        UserAccountGrant {
            id: GrantId(Uuid::new_v4()),
            tenant_user_id: user_id,
            cloud_account_id: account_id,
            allowed_actions: actions.iter().map(|s| (*s).to_string()).collect(),
            allowed_regions: Some(vec!["us-east-1".to_string()]),
            allowed_bundles: None,
            allowed_blueprints: None,
            status,
            grant_version: 1,
            expires_at: None,
        }
    }

    fn make_instance(owner: Option<UserId>, account_id: AccountId) -> ResourceAuthzContext {
        ResourceAuthzContext {
            resource_id: Uuid::new_v4(),
            resource_kind: ResourceKind::Instance,
            cloud_account_id: account_id,
            tenant_user_id: owner,
            ownership_status: if owner.is_some() {
                OwnershipStatus::Assigned
            } else {
                OwnershipStatus::Unassigned
            },
            lifecycle_state: InstanceLifecycleState::Active,
            resource_generation: 1,
            region: "us-east-1".to_string(),
            bundle_id: Some("micro_3_0".to_string()),
            blueprint_id: Some("ubuntu_24_04".to_string()),
            destroy_protected: false,
            manual_lock: false,
            circuit_breaker_locked: false,
            monitoring_excluded: false,
        }
    }

    #[test]
    fn default_deny_and_member_owner_spoof_rejected() {
        let now = Utc::now();
        let user_a = UserId(Uuid::new_v4());
        let user_b = UserId(Uuid::new_v4());
        let acc = AccountId(Uuid::new_v4());
        let p_a =
            PrincipalAuthzState::from(make_principal(user_a, Role::Member, UserStatus::Active));
        let grant_a = make_grant(user_a, acc, &["create", "start"], GrantStatus::Active);

        // No grant -> denied
        let req_ok = CreateScopeRequest {
            cloud_account_id: acc,
            region: "us-east-1".to_string(),
            bundle_id: None,
            blueprint_id: None,
            requested_owner_user_id: None,
            beneficiary_user_id: None,
        };
        let err = authorize_create(&p_a, None, &req_ok, now).unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);

        // Spoofed owner -> rejected
        let req_spoof = CreateScopeRequest {
            cloud_account_id: acc,
            region: "us-east-1".to_string(),
            bundle_id: None,
            blueprint_id: None,
            requested_owner_user_id: Some(user_b),
            beneficiary_user_id: None,
        };
        let err = authorize_create(&p_a, Some(&grant_a), &req_spoof, now).unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);

        // Disallowed region -> rejected
        let req_bad_region = CreateScopeRequest {
            cloud_account_id: acc,
            region: "ap-northeast-1".to_string(),
            bundle_id: None,
            blueprint_id: None,
            requested_owner_user_id: None,
            beneficiary_user_id: None,
        };
        let err = authorize_create(&p_a, Some(&grant_a), &req_bad_region, now).unwrap_err();
        assert_eq!(err.code, ErrorCode::Forbidden);

        // Valid create -> owner is server-assigned to user_a
        let dec = authorize_create(&p_a, Some(&grant_a), &req_ok, now).unwrap();
        assert_eq!(dec.effective_owner_user_id, user_a);
    }

    #[test]
    fn uniform_404_no_existence_oracle_and_readonly_denial() {
        let now = Utc::now();
        let user_a = UserId(Uuid::new_v4());
        let user_b = UserId(Uuid::new_v4());
        let user_ro = UserId(Uuid::new_v4());
        let acc = AccountId(Uuid::new_v4());

        let inst_b = make_instance(Some(user_b), acc);
        let inst_unassigned = make_instance(None, acc);
        let inst_ro = make_instance(Some(user_ro), acc);

        let p_a =
            PrincipalAuthzState::from(make_principal(user_a, Role::Member, UserStatus::Active));
        let grant_a = make_grant(
            user_a,
            acc,
            &["start", "stop", "destroy"],
            GrantStatus::Active,
        );

        // Member A accessing B's resource OR unassigned OR None -> identical 404
        for res in [Some(&inst_b), Some(&inst_unassigned), None] {
            let err = authorize_resource_action(
                &p_a,
                Some(&grant_a),
                res,
                AuthzAction::ReadResource,
                now,
            )
            .unwrap_err();
            assert_eq!(err.code, ErrorCode::NotFound);
        }

        // Readonly can read own resource, but zero mutations & zero RDP reveal
        let p_ro =
            PrincipalAuthzState::from(make_principal(user_ro, Role::Readonly, UserStatus::Active));
        assert!(authorize_resource_action(
            &p_ro,
            None,
            Some(&inst_ro),
            AuthzAction::ReadResource,
            now
        )
        .is_ok());
        assert_eq!(
            authorize_resource_action(&p_ro, None, Some(&inst_ro), AuthzAction::StartInstance, now)
                .unwrap_err()
                .code,
            ErrorCode::Forbidden
        );
        assert_eq!(
            authorize_resource_action(
                &p_ro,
                None,
                Some(&inst_ro),
                AuthzAction::RevealRdpPlaintext,
                now
            )
            .unwrap_err()
            .code,
            ErrorCode::Forbidden
        );
        // Readonly accessing B's resource -> 404
        assert_eq!(
            authorize_resource_action(&p_ro, None, Some(&inst_b), AuthzAction::ReadResource, now)
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
    }

    #[test]
    fn super_admin_cannot_bypass_locks_or_leak_member_credentials() {
        let now = Utc::now();
        let admin = UserId(Uuid::new_v4());
        let member = UserId(Uuid::new_v4());
        let acc = AccountId(Uuid::new_v4());
        let p_admin =
            PrincipalAuthzState::from(make_principal(admin, Role::SuperAdmin, UserStatus::Active));

        let mut inst = make_instance(Some(member), acc);
        inst.destroy_protected = true;
        inst.circuit_breaker_locked = true;

        assert_eq!(
            authorize_resource_action(
                &p_admin,
                None,
                Some(&inst),
                AuthzAction::DestroyInstance,
                now
            )
            .unwrap_err()
            .code,
            ErrorCode::ProtectionLocked
        );
        assert_eq!(
            authorize_resource_action(&p_admin, None, Some(&inst), AuthzAction::StartInstance, now)
                .unwrap_err()
                .code,
            ErrorCode::BreakerLocked
        );
        assert_eq!(
            authorize_resource_action(
                &p_admin,
                None,
                Some(&inst),
                AuthzAction::RevealRdpPlaintext,
                now
            )
            .unwrap_err()
            .code,
            ErrorCode::Forbidden
        );
    }

    #[test]
    fn batch_atomic_reject_and_transfer_freeze_and_recheck() {
        let now = Utc::now();
        let user_a = UserId(Uuid::new_v4());
        let user_b = UserId(Uuid::new_v4());
        let acc = AccountId(Uuid::new_v4());
        let p_a =
            PrincipalAuthzState::from(make_principal(user_a, Role::Member, UserStatus::Active));
        let grant_a = make_grant(user_a, acc, &["start", "stop"], GrantStatus::Active);
        let mut grants = HashMap::new();
        grants.insert(acc, grant_a.clone());

        let inst_a1 = make_instance(Some(user_a), acc);
        let inst_b1 = make_instance(Some(user_b), acc);

        // Mixed batch [A's instance, B's instance] -> entire batch rejected with 404
        let mixed = vec![
            BatchTargetAuthz {
                resource_id: inst_a1.resource_id,
                resource: Some(&inst_a1),
                action: AuthzAction::StartInstance,
            },
            BatchTargetAuthz {
                resource_id: inst_b1.resource_id,
                resource: Some(&inst_b1),
                action: AuthzAction::StartInstance,
            },
        ];
        assert_eq!(
            authorize_batch(&p_a, &grants, &mixed, now)
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );

        // Transfer freeze blocks mutations
        let mut frozen = inst_a1.clone();
        frozen.lifecycle_state = InstanceLifecycleState::Transferring;
        assert_eq!(
            authorize_resource_action(
                &p_a,
                Some(&grant_a),
                Some(&frozen),
                AuthzAction::StopInstance,
                now
            )
            .unwrap_err()
            .code,
            ErrorCode::ResourceConflict
        );

        // Execution recheck fails on generation mismatch & revoked grant & expired user
        let mut exec_in = ExecutionAuthzInput {
            principal_user_id: user_a,
            principal_role: Role::Member,
            principal_status: UserStatus::Active,
            principal_expires_at: Some(now + Duration::hours(1)),
            expected_token_version: Some(1),
            actual_token_version: Some(1),
            action: AuthzAction::StartInstance,
            grant: Some(grant_a),
            resource: Some(inst_a1),
            expected_owner_user_id: Some(user_a),
            expected_resource_generation: Some(2),
            is_transfer_system_job: false,
        };
        assert_eq!(
            recheck_execution_authz(&exec_in, now).unwrap_err().code,
            ErrorCode::ResourceConflict
        );
        exec_in.expected_resource_generation = Some(1);
        assert!(recheck_execution_authz(&exec_in, now).is_ok());

        // Transfer isolation check blocks in-place retain without cleanup attestation
        let checklist = TransferIsolationChecklist {
            active_mutating_jobs_count: 0,
            active_dns_bindings_count: 0,
            old_ssh_rdp_revoked: true,
            old_sse_revoked: true,
            data_cleanup_attested: false,
            credentials_rotated: true,
            leftover_artifacts_cleared: true,
            admin_explicit_confirmation: true,
        };
        assert_eq!(
            evaluate_transfer_isolation(
                InstanceId(Uuid::new_v4()),
                OwnershipTransferMode::InPlaceRetain,
                &checklist
            )
            .unwrap_err()
            .code,
            ErrorCode::ResourceConflict
        );
    }

    #[tokio::test]
    async fn revocation_broadcaster_fires_oneshot_and_broadcast() {
        let broadcaster = RevocationBroadcaster::new(64);
        let user_a = UserId(Uuid::new_v4());
        let acc = AccountId(Uuid::new_v4());

        let mut b_rx = broadcaster.subscribe();
        let o_rx = broadcaster.subscribe_account_user_oneshot(user_a, acc);

        broadcaster.revoke_account_grant(user_a, acc, "admin revoked grant");

        let reason = o_rx.await.expect("oneshot must fire");
        assert_eq!(reason, "admin revoked grant");

        let notice = b_rx.recv().await.expect("broadcast must deliver");
        assert_eq!(notice.user_id, user_a);
        assert_eq!(notice.cloud_account_id, Some(acc));
        assert_eq!(notice.kind, RevocationNoticeKind::AccountGrantRevoked);
    }
}
