//! Task D31: Ownership transfer orchestration service (`ID-02`, `ID-03`, `COST-02`, `API-01`):
//! enforces `super_admin`, 5-minute re-authentication, single-use `X-Confirmation-Token`,
//! cross-account/grant/quota/lock gates, atomic freeze/rollback, cascade re-attribution,
//! SSE revocation notice, and zero-leakage post-transfer access verification.

use crate::access::{compute_target_scope_digest_str, decode_sha256_digest_bytes};
use crate::authz::RevocationBroadcaster;
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AuthPrincipal, Clock, CoreError, CoreResult, ErrorCode, InstanceId, OwnershipTransferMode,
    OwnershipTransitionType, ResourceGenerationRef, ResourceKind, SshKeyId, UserId, UserStatus,
};
use cp_db::db::DbContext;
use cp_db::repos::d31::{
    D31Repo, D31SearchResult, OwnershipHistoryEntry, PostTransferAccessCheck, RollbackCheckReport,
    TransferConfirmationCheck, TransferConflictPolicy, TransferExecuteInput,
    TransferExecuteOutcome, TransferPreviewInput, TransferPreviewReport,
};
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use uuid::Uuid;

pub const ACTION_OWNERSHIP_TRANSFER: &str = "ownership.transfer";
pub const ACTION_OWNERSHIP_TRANSFER_PREVIEW: &str = "ownership.transfer.preview";
pub const REAUTH_WINDOW_SECONDS: i64 = 300;
const MIN_CONFIRMATION_TOKEN_LEN: usize = 16;
const MAX_CONFIRMATION_TOKEN_LEN: usize = 256;

#[must_use]
pub fn canonical_ownership_transfer_scope(
    instances: &[(InstanceId, i64)],
) -> Vec<ResourceGenerationRef> {
    instances
        .iter()
        .map(|(id, gen)| ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: id.0.to_string(),
            generation: *gen,
        })
        .collect()
}

#[must_use]
pub fn canonical_ownership_transfer_params(
    target_user_id: UserId,
    mode: OwnershipTransferMode,
    rebind_ssh_key_id: Option<SshKeyId>,
    reason: Option<&str>,
) -> Value {
    json!({
        "target_user_id": target_user_id.0.to_string(),
        "mode": mode,
        "rebind_ssh_key_id": rebind_ssh_key_id.map(|k| k.0.to_string()),
        "reason": reason.map(str::trim).filter(|s| !s.is_empty()),
    })
}

#[derive(Clone)]
pub struct OwnershipOrchestrationService {
    repo: D31Repo,
    clock: Arc<dyn Clock>,
    broadcaster: Option<RevocationBroadcaster>,
}

impl OwnershipOrchestrationService {
    #[must_use]
    pub fn new(repo: D31Repo, clock: Arc<dyn Clock>) -> Self {
        Self {
            repo,
            clock,
            broadcaster: None,
        }
    }

    #[must_use]
    pub fn with_broadcaster(mut self, broadcaster: RevocationBroadcaster) -> Self {
        self.broadcaster = Some(broadcaster);
        self
    }

    #[must_use]
    pub fn repo(&self) -> &D31Repo {
        &self.repo
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Preview an ownership transfer across 1..N instances without mutating state.
    pub async fn preview_transfer(
        &self,
        principal: &AuthPrincipal,
        req: &TransferPreviewInput,
    ) -> CoreResult<TransferPreviewReport> {
        require_super_admin_active(principal)?;
        let now = self.clock.now_utc();
        self.repo.preview_transfer(principal, req, now).await
    }

    /// Execute an ownership transfer enforcing `super_admin` + 5-min re-auth +
    /// single-use `X-Confirmation-Token` + cross-account/grant/quota/lock gates +
    /// atomic DB cascade + SSE revocation broadcast.
    pub async fn execute_transfer(
        &self,
        principal: &AuthPrincipal,
        input: &TransferExecuteInput,
        confirmation_token: Option<&str>,
    ) -> CoreResult<TransferExecuteOutcome> {
        require_super_admin_active(principal)?;
        let now = self.clock.now_utc();
        require_recent_reauth_at(principal, now, REAUTH_WINDOW_SECONDS)?;

        let raw_token = validate_raw_confirmation_token(confirmation_token)?;
        let token_hash = sha256_token_bytes(raw_token.as_bytes());

        let inst_gens = self
            .repo
            .load_instance_generations(principal, &input.instance_ids)
            .await?;
        let scope_refs = canonical_ownership_transfer_scope(&inst_gens);
        let scope_digest_str = compute_target_scope_digest_str(&scope_refs)?;
        let scope_digest_bytes = decode_sha256_digest_bytes(&scope_digest_str)?;

        let params_val = canonical_ownership_transfer_params(
            input.target_user_id,
            input.mode,
            input.rebind_ssh_key_id,
            input.reason.as_deref(),
        );
        let params_digest_str = canonical_params_digest(&params_val)?;
        let params_digest_bytes = decode_sha256_digest_bytes(&params_digest_str)?;

        let preview = self
            .repo
            .preview_transfer(
                principal,
                &TransferPreviewInput {
                    instance_ids: input.instance_ids.clone(),
                    target_user_id: input.target_user_id,
                    mode: input.mode,
                    rebind_ssh_key_id: input.rebind_ssh_key_id,
                    conflict_policy: input.conflict_policy.clone(),
                },
                now,
            )
            .await?;

        let conf = TransferConfirmationCheck {
            token_hash: &token_hash,
            action_type: ACTION_OWNERSHIP_TRANSFER,
            target_scope_digest: &scope_digest_bytes,
            params_digest: &params_digest_bytes,
        };

        let outcome = self
            .repo
            .execute_transfer(principal, input, Some(&conf), now)
            .await?;

        if let Some(ref broadcaster) = self.broadcaster {
            let source_users: BTreeSet<UserId> = preview.source_user_ids.into_iter().collect();
            for src_uid in source_users {
                for inst_id in &outcome.transferred_instance_ids {
                    broadcaster.notify_transfer_freeze(
                        src_uid,
                        *inst_id,
                        "Ownership transfer completed; previous owner access revoked",
                    );
                }
            }
        }

        Ok(outcome)
    }

    /// Two-phase freeze -> execute -> atomic unfreeze/rollback helper:
    /// acquires `lifecycle_state = 'transferring'` + `destruction_countdowns.evidence_payload.ownership_transfer_id`
    /// freeze lock, runs `execute_transfer`, and automatically rolls back the freeze if execution
    /// fails (or when `simulate_post_freeze_failure` is asserted).
    pub async fn execute_transfer_with_freeze_rollback(
        &self,
        principal: &AuthPrincipal,
        mut input: TransferExecuteInput,
        confirmation_token: Option<&str>,
        simulate_post_freeze_failure: bool,
    ) -> CoreResult<TransferExecuteOutcome> {
        require_super_admin_active(principal)?;
        let now = self.clock.now_utc();
        require_recent_reauth_at(principal, now, REAUTH_WINDOW_SECONDS)?;

        let transfer_id = if input.transfer_id.is_nil() {
            Uuid::new_v4()
        } else {
            input.transfer_id
        };
        input.transfer_id = transfer_id;

        let freeze = self
            .repo
            .freeze_for_transfer(
                principal,
                &input.instance_ids,
                transfer_id,
                now,
                input.request_id.as_deref(),
            )
            .await?;

        if let Some(ref broadcaster) = self.broadcaster {
            let preview = self
                .repo
                .preview_transfer(
                    principal,
                    &TransferPreviewInput {
                        instance_ids: input.instance_ids.clone(),
                        target_user_id: input.target_user_id,
                        mode: input.mode,
                        rebind_ssh_key_id: input.rebind_ssh_key_id,
                        conflict_policy: TransferConflictPolicy {
                            expected_transfer_id: Some(transfer_id),
                            ..input.conflict_policy.clone()
                        },
                    },
                    now,
                )
                .await
                .ok();
            if let Some(p) = preview {
                for src_uid in p.source_user_ids {
                    for inst_id in &freeze.frozen_instance_ids {
                        broadcaster.notify_transfer_freeze(
                            src_uid,
                            *inst_id,
                            "Instance frozen for ownership transfer",
                        );
                    }
                }
            }
        }

        if simulate_post_freeze_failure {
            let _ = self
                .repo
                .unfreeze_for_transfer(
                    principal,
                    &input.instance_ids,
                    transfer_id,
                    self.clock.now_utc(),
                    "simulated_failure_rollback",
                    input.request_id.as_deref(),
                )
                .await;
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Ownership transfer rolled back after freeze failure",
            ));
        }

        input.conflict_policy.expected_transfer_id = Some(transfer_id);
        match self
            .execute_transfer(principal, &input, confirmation_token)
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                let _ = self
                    .repo
                    .unfreeze_for_transfer(
                        principal,
                        &input.instance_ids,
                        transfer_id,
                        self.clock.now_utc(),
                        "execute_failed_rollback",
                        input.request_id.as_deref(),
                    )
                    .await;
                Err(err)
            }
        }
    }

    /// Zero-leakage post-transfer access verification:
    /// confirms previous owner immediately gets zero visibility (404 / empty) across instances,
    /// companion resources, and global search while new owner sees all transferred instances.
    pub async fn verify_post_transfer_isolation(
        &self,
        old_owner: &AuthPrincipal,
        new_owner: &AuthPrincipal,
        transferred_instance_ids: &[InstanceId],
        search_probe: Option<&str>,
    ) -> CoreResult<PostTransferAccessCheck> {
        let res = self
            .repo
            .verify_post_transfer_access(
                old_owner,
                new_owner,
                transferred_instance_ids,
                search_probe,
            )
            .await?;
        if !res.zero_leakage_verified {
            return Err(CoreError::new(
                ErrorCode::InternalError,
                "Post-transfer zero-leakage isolation verification failed",
            ));
        }
        Ok(res)
    }

    pub async fn check_rollback_state(
        &self,
        principal: &AuthPrincipal,
        transfer_id: Uuid,
    ) -> CoreResult<RollbackCheckReport> {
        require_super_admin_active(principal)?;
        self.repo
            .check_transfer_rollback_state(principal, transfer_id)
            .await
    }

    pub async fn list_ownership_history(
        &self,
        principal: &AuthPrincipal,
        instance_id: Option<InstanceId>,
        limit: i64,
    ) -> CoreResult<Vec<OwnershipHistoryEntry>> {
        if principal.status != UserStatus::Active {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "Principal account is disabled or expired",
            ));
        }
        self.repo
            .list_ownership_history(principal, instance_id, limit)
            .await
    }

    pub async fn search_global(
        &self,
        principal: &AuthPrincipal,
        query: &str,
        limit: i64,
    ) -> CoreResult<D31SearchResult> {
        if principal.status != UserStatus::Active {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "Principal account is disabled or expired",
            ));
        }
        let ctx = DbContext::for_principal(principal);
        self.repo.search_global(&ctx, query, limit).await
    }
}

fn require_super_admin_active(principal: &AuthPrincipal) -> CoreResult<()> {
    if principal.status != UserStatus::Active {
        return Err(CoreError::new(
            ErrorCode::Unauthorized,
            "Principal account is disabled or expired",
        ));
    }
    if !principal.role.is_super_admin() {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Super administrator role is required for ownership transfer",
        ));
    }
    Ok(())
}

fn require_recent_reauth_at(
    principal: &AuthPrincipal,
    now: chrono::DateTime<chrono::Utc>,
    max_age_secs: i64,
) -> CoreResult<()> {
    let Some(last_reauth_at) = principal.last_reauth_at else {
        return Err(CoreError::new(
            ErrorCode::ReauthRequired,
            "Recent re-authentication within 5 minutes is required",
        ));
    };
    let age_secs = (now - last_reauth_at).num_seconds();
    if age_secs < -5 || age_secs > max_age_secs {
        return Err(CoreError::new(
            ErrorCode::ReauthRequired,
            "Re-authentication expired; please re-authenticate and retry",
        ));
    }
    Ok(())
}

fn validate_raw_confirmation_token(raw: Option<&str>) -> CoreResult<String> {
    let tok = raw.ok_or_else(|| {
        CoreError::new(
            ErrorCode::ConfirmationRequired,
            "X-Confirmation-Token header is required for ownership.transfer",
        )
    })?;
    let trimmed = tok.trim();
    if trimmed.len() < MIN_CONFIRMATION_TOKEN_LEN
        || trimmed.len() > MAX_CONFIRMATION_TOKEN_LEN
        || !trimmed.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "Invalid X-Confirmation-Token header format",
        ));
    }
    Ok(trimmed.to_string())
}

pub fn _check_orchestration_contract(_t: OwnershipTransitionType) {}
