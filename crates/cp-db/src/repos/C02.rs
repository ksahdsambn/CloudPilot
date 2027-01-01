//! Task C02: Mode B authorization grants, unassigned resource claims, ownership history,
//! transfer freeze isolation, execution-time re-authz, and revocation persistence.

use crate::db::{begin_rls_tx, begin_worker_tx, DbContext};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, AwsAccountId, CoreError, CoreResult, ErrorCode,
    GrantId, GrantRepo, GrantStatus, InstanceId, InstanceLifecycleState, InstancePlatform,
    InstancePowerState, IpAddressType, OwnershipStatus, OwnershipTransferMode,
    OwnershipTransitionType, Role, SortDir, UserAccountGrant, UserId, UserStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct C02Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl C02Repo {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            system_pool: None,
        }
    }

    #[must_use]
    pub fn with_system_pool(mut self, system_pool: PgPool) -> Self {
        self.system_pool = Some(system_pool);
        self
    }

    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    #[must_use]
    pub fn system_pool(&self) -> Option<&PgPool> {
        self.system_pool.as_ref()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountGrantRecord {
    pub id: GrantId,
    pub account_id: AccountId,
    pub user_id: UserId,
    pub allowed_actions: Vec<String>,
    pub allowed_regions: Option<Vec<String>>,
    pub allowed_bundles: Option<Vec<String>>,
    pub allowed_blueprints: Option<Vec<String>>,
    pub status: GrantStatus,
    pub grant_version: i64,
    pub expires_at: Option<DateTime<Utc>>,
    pub granted_by_user_id: UserId,
    pub revoked_by_user_id: Option<UserId>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct PutAccountGrantInput {
    pub account_id: AccountId,
    pub user_id: UserId,
    pub allowed_actions: Vec<String>,
    pub allowed_regions: Option<Vec<String>>,
    pub allowed_bundles: Option<Vec<String>>,
    pub allowed_blueprints: Option<Vec<String>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct RevokeAccountGrantInput {
    pub account_id: AccountId,
    pub user_id: UserId,
    pub reason: String,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RevokeGrantOutcome {
    pub grant_id: GrantId,
    pub account_id: AccountId,
    pub user_id: UserId,
    pub grant_version: i64,
    pub cancelled_jobs: u64,
    pub revoked_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct ConfirmationCheckInput<'a> {
    pub token_hash: &'a [u8],
    pub action_type: &'a str,
    pub target_scope_digest: &'a [u8],
    pub params_digest: &'a [u8],
}

#[derive(Clone, Debug)]
pub struct IdempotencyDbCheck<'a> {
    pub action_type: &'a str,
    pub key: &'a str,
    pub request_digest: &'a [u8],
}

#[derive(Clone, Debug)]
pub enum IdempotencyDbOutcome<T> {
    Executed(T),
    Replayed {
        http_status: u16,
        body: serde_json::Value,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnassignedResourceKind {
    Instance,
    StaticIp,
    Disk,
    Snapshot,
}

impl UnassignedResourceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Instance => "instance",
            Self::StaticIp => "static_ip",
            Self::Disk => "disk",
            Self::Snapshot => "snapshot",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnassignedSortField {
    DiscoveredAt,
    Region,
    CloudName,
}

#[derive(Clone, Debug, Default)]
pub struct UnassignedFilter {
    pub account_id: Option<AccountId>,
    pub region: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnassignedResourceRecord {
    pub id: Uuid,
    pub account_id: AccountId,
    pub account_alias: String,
    pub region: String,
    pub resource_type: UnassignedResourceKind,
    pub cloud_name: String,
    pub cloud_arn: String,
    pub bundle_id: Option<String>,
    pub state: String,
    pub ipv4: Option<String>,
    pub discovered_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct UnassignedResourcePage {
    pub items: Vec<UnassignedResourceRecord>,
    pub has_more: bool,
    pub total_count: i64,
}

#[derive(Clone, Debug)]
pub struct ClaimUnassignedInput {
    pub resource_id: Uuid,
    pub owner_user_id: UserId,
    pub alias: Option<String>,
    pub protection_locked: bool,
    pub traffic_rule_id: Option<Uuid>,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimedResourceRecord {
    pub resource_id: Uuid,
    pub resource_type: UnassignedResourceKind,
    pub account_id: AccountId,
    pub account_alias: String,
    pub owner_user_id: UserId,
    pub owner_username: Option<String>,
    pub region: String,
    pub availability_zone: String,
    pub cloud_name: String,
    pub cloud_arn: String,
    pub alias: String,
    pub generation: i64,
    pub platform: Option<InstancePlatform>,
    pub blueprint_id: Option<String>,
    pub bundle_id: Option<String>,
    pub state: String,
    pub public_ipv4: Option<String>,
    pub private_ipv4: Option<String>,
    pub ipv6_addresses: Vec<String>,
    pub ip_address_type: Option<IpAddressType>,
    pub is_static_ip: bool,
    pub protection_locked: bool,
    pub auto_destroy_authorized: bool,
    pub monitored: bool,
    pub last_synced_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug)]
pub struct InstanceAuthzRecord {
    pub id: InstanceId,
    pub cloud_account_id: AccountId,
    pub tenant_user_id: Option<UserId>,
    pub aws_account_id: AwsAccountId,
    pub region: String,
    pub resource_generation: i64,
    pub bundle_id: String,
    pub blueprint_id: String,
    pub power_state: InstancePowerState,
    pub lifecycle_state: InstanceLifecycleState,
    pub ownership_status: OwnershipStatus,
    pub destroy_protected: bool,
    pub manual_lock: bool,
    pub circuit_breaker_locked: bool,
    pub monitoring_excluded: bool,
    pub version: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnershipHistoryRecord {
    pub id: Uuid,
    pub instance_id: InstanceId,
    pub cloud_account_id: AccountId,
    pub resource_generation: i64,
    pub from_user_id: Option<UserId>,
    pub to_user_id: Option<UserId>,
    pub transition_type: OwnershipTransitionType,
    pub isolation_verified: bool,
    pub actor_user_id: Option<UserId>,
    pub reason: String,
    pub valid_from: DateTime<Utc>,
    pub valid_to: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct ExecutionAuthzDbState {
    pub user_id: UserId,
    pub role: Role,
    pub status: UserStatus,
    pub expires_at: Option<DateTime<Utc>>,
    pub token_version: i64,
    pub grant: Option<UserAccountGrant>,
    pub instance: Option<InstanceAuthzRecord>,
}

#[derive(Clone, Debug)]
pub struct TransferFreezeDbRequest {
    pub source_instance_id: InstanceId,
    pub target_user_id: UserId,
    pub mode: OwnershipTransferMode,
    pub reason: String,
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferFreezeDbTicket {
    pub source_instance_id: InstanceId,
    pub cloud_account_id: AccountId,
    pub from_user_id: UserId,
    pub to_user_id: UserId,
    pub resource_generation: i64,
    pub mode: OwnershipTransferMode,
    pub cancelled_pending_jobs: u64,
    pub frozen_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct TransferIsolationDbCheck {
    pub instance_id: InstanceId,
    pub mode: OwnershipTransferMode,
    pub old_ssh_rdp_revoked: bool,
    pub old_sse_revoked: bool,
    pub data_cleanup_attested: bool,
    pub credentials_rotated: bool,
    pub leftover_artifacts_cleared: bool,
    pub admin_explicit_confirmation: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferIsolationDbReport {
    pub instance_id: InstanceId,
    pub active_mutating_jobs: i64,
    pub active_dns_bindings: i64,
    pub isolation_verified: bool,
    pub blocking_reasons: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct TransferCompletionDbInput {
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
pub struct TransferCompletionDbResult {
    pub source_instance_id: InstanceId,
    pub new_instance_id: Option<InstanceId>,
    pub from_user_id: UserId,
    pub to_user_id: UserId,
    pub mode: OwnershipTransferMode,
    pub transferred_at: DateTime<Utc>,
}

#[async_trait]
impl GrantRepo for C02Repo {
    async fn find_active_grant(
        &self,
        principal: &AuthPrincipal,
        user_id: UserId,
        account_id: AccountId,
    ) -> CoreResult<Option<UserAccountGrant>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            r#"
            SELECT id, tenant_user_id, cloud_account_id, allowed_actions,
                   allowed_regions, allowed_bundles, allowed_blueprints,
                   status, grant_version, expires_at
            FROM user_account_grants
            WHERE tenant_user_id = $1
              AND cloud_account_id = $2
              AND status = 'active'
              AND (expires_at IS NULL OR expires_at > now())
            "#,
        )
        .bind(user_id.0)
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let grant = row.map(|r| row_to_user_account_grant(&r)).transpose()?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(grant)
    }
}

impl C02Repo {
    /// Fetch any grant row (active/revoked/frozen) visible to `principal` for `(user_id, account_id)`.
    pub async fn find_grant_for_user(
        &self,
        principal: &AuthPrincipal,
        user_id: UserId,
        account_id: AccountId,
    ) -> CoreResult<Option<UserAccountGrant>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            r#"
            SELECT id, tenant_user_id, cloud_account_id, allowed_actions,
                   allowed_regions, allowed_bundles, allowed_blueprints,
                   status, grant_version, expires_at
            FROM user_account_grants
            WHERE tenant_user_id = $1
              AND cloud_account_id = $2
            "#,
        )
        .bind(user_id.0)
        .bind(account_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let grant = row.map(|r| row_to_user_account_grant(&r)).transpose()?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(grant)
    }

    pub async fn list_account_grants(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
    ) -> CoreResult<Vec<AccountGrantRecord>> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let account_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if !account_exists {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Cloud account not found",
            ));
        }

        let rows = sqlx::query(
            r#"
            SELECT id, cloud_account_id, tenant_user_id, allowed_actions,
                   allowed_regions, allowed_bundles, allowed_blueprints,
                   status, grant_version, expires_at,
                   granted_by_user_id, revoked_by_user_id, revoked_at,
                   created_at, updated_at
            FROM user_account_grants
            WHERE cloud_account_id = $1
            ORDER BY updated_at DESC, id DESC
            "#,
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let mut grants = Vec::with_capacity(rows.len());
        for row in rows {
            grants.push(row_to_account_grant_record(&row)?);
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(grants)
    }

    pub async fn put_account_grant(
        &self,
        principal: &AuthPrincipal,
        input: PutAccountGrantInput,
    ) -> CoreResult<AccountGrantRecord> {
        match self
            .put_account_grant_atomic(principal, input, None, None)
            .await?
        {
            IdempotencyDbOutcome::Executed(rec) => Ok(rec),
            IdempotencyDbOutcome::Replayed { .. } => unreachable!("no idempotency key provided"),
        }
    }

    pub async fn put_account_grant_atomic(
        &self,
        principal: &AuthPrincipal,
        input: PutAccountGrantInput,
        idempotency: Option<IdempotencyDbCheck<'_>>,
        confirmation: Option<ConfirmationCheckInput<'_>>,
    ) -> CoreResult<IdempotencyDbOutcome<AccountGrantRecord>> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        if let Some(ref idem) = idempotency {
            if let Some((http_status, body)) =
                check_idempotency_tx(&mut tx, principal.user_id, idem).await?
            {
                tx.commit().await.map_err(map_db_err)?;
                return Ok(IdempotencyDbOutcome::Replayed { http_status, body });
            }
        }
        if let Some(ref conf) = confirmation {
            verify_and_consume_confirmation_tx(&mut tx, principal.user_id, conf).await?;
        }

        let account_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(input.account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        if !account_exists {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Cloud account not found",
            ));
        }

        let target_user_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(input.user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        if !target_user_exists {
            return Err(CoreError::new(ErrorCode::NotFound, "Target user not found"));
        }

        let row = sqlx::query(
            r#"
            INSERT INTO user_account_grants (
                tenant_user_id,
                cloud_account_id,
                allowed_actions,
                allowed_regions,
                allowed_bundles,
                allowed_blueprints,
                status,
                grant_version,
                expires_at,
                granted_by_user_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, 'active', 1, $7, $8)
            ON CONFLICT (tenant_user_id, cloud_account_id)
            DO UPDATE SET
                allowed_actions    = EXCLUDED.allowed_actions,
                allowed_regions    = EXCLUDED.allowed_regions,
                allowed_bundles    = EXCLUDED.allowed_bundles,
                allowed_blueprints = EXCLUDED.allowed_blueprints,
                status             = 'active',
                grant_version      = user_account_grants.grant_version + 1,
                expires_at         = EXCLUDED.expires_at,
                granted_by_user_id = EXCLUDED.granted_by_user_id,
                revoked_by_user_id = NULL,
                revoked_at         = NULL,
                updated_at         = now()
            RETURNING id, cloud_account_id, tenant_user_id, allowed_actions,
                      allowed_regions, allowed_bundles, allowed_blueprints,
                      status, grant_version, expires_at,
                      granted_by_user_id, revoked_by_user_id, revoked_at,
                      created_at, updated_at
            "#,
        )
        .bind(input.user_id.0)
        .bind(input.account_id.0)
        .bind(&input.allowed_actions)
        .bind(&input.allowed_regions)
        .bind(&input.allowed_bundles)
        .bind(&input.allowed_blueprints)
        .bind(input.expires_at)
        .bind(principal.user_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let record = row_to_account_grant_record(&row)?;

        append_audit_tx(
            &mut tx,
            AuditTxParams {
                actor_user_id: Some(principal.user_id),
                beneficiary_user_id: Some(input.user_id),
                auth_identity_type: principal.identity_type,
                cloud_account_id: Some(input.account_id),
                region: None,
                instance_id: None,
                resource_generation: None,
                action: "account_grant.put",
                before_state: None,
                after_state: Some(json!({
                    "grant_id": record.id.0,
                    "grant_version": record.grant_version,
                    "allowed_actions": record.allowed_actions,
                    "allowed_regions": record.allowed_regions,
                    "status": "active",
                })),
                request_id: input.request_id.as_deref(),
                outcome: "succeeded",
                error_code: None,
            },
        )
        .await?;

        if let Some(ref idem) = idempotency {
            let body_json = serde_json::json!({
                "account_id": record.account_id.0,
                "user_id": record.user_id.0,
                "allowed_regions": record.allowed_regions.clone().unwrap_or_default(),
                "can_create": record.allowed_actions.iter().any(|a| a == "create"),
                "allowed_actions": record.allowed_actions,
                "allowed_bundles": record.allowed_bundles,
                "allowed_blueprints": record.allowed_blueprints,
                "status": match record.status {
                    GrantStatus::Active => "active",
                    GrantStatus::Revoked => "revoked",
                    GrantStatus::Frozen => "frozen",
                },
                "grant_version": record.grant_version,
                "expires_at": record.expires_at,
                "updated_at": record.updated_at,
            });
            store_idempotency_terminal_tx(&mut tx, principal.user_id, idem, 200, &body_json)
                .await?;
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(IdempotencyDbOutcome::Executed(record))
    }

    pub async fn revoke_account_grant(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        user_id: UserId,
        reason: &str,
        request_id: Option<&str>,
    ) -> CoreResult<RevokeGrantOutcome> {
        match self
            .revoke_account_grant_atomic(
                principal,
                &RevokeAccountGrantInput {
                    account_id,
                    user_id,
                    reason: reason.to_string(),
                    request_id: request_id.map(ToString::to_string),
                },
                None,
                None,
            )
            .await?
        {
            IdempotencyDbOutcome::Executed(out) => Ok(out),
            IdempotencyDbOutcome::Replayed { .. } => unreachable!("no idempotency key provided"),
        }
    }

    pub async fn revoke_account_grant_atomic(
        &self,
        principal: &AuthPrincipal,
        input: &RevokeAccountGrantInput,
        idempotency: Option<IdempotencyDbCheck<'_>>,
        confirmation: Option<ConfirmationCheckInput<'_>>,
    ) -> CoreResult<IdempotencyDbOutcome<RevokeGrantOutcome>> {
        let account_id = input.account_id;
        let user_id = input.user_id;
        let reason = input.reason.as_str();
        let request_id = input.request_id.as_deref();
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        if let Some(ref idem) = idempotency {
            if let Some((http_status, body)) =
                check_idempotency_tx(&mut tx, principal.user_id, idem).await?
            {
                tx.commit().await.map_err(map_db_err)?;
                return Ok(IdempotencyDbOutcome::Replayed { http_status, body });
            }
        }
        if let Some(ref conf) = confirmation {
            verify_and_consume_confirmation_tx(&mut tx, principal.user_id, conf).await?;
        }

        let row = sqlx::query(
            r#"
            UPDATE user_account_grants
            SET status             = 'revoked',
                revoked_by_user_id = $1,
                revoked_at         = now(),
                grant_version      = grant_version + 1,
                updated_at         = now()
            WHERE cloud_account_id = $2
              AND tenant_user_id = $3
            RETURNING id, grant_version, revoked_at
            "#,
        )
        .bind(principal.user_id.0)
        .bind(account_id.0)
        .bind(user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(row) = row else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Account grant not found",
            ));
        };

        let grant_id = GrantId(row.try_get::<Uuid, _>("id").map_err(map_db_err)?);
        let grant_version: i64 = row.try_get("grant_version").map_err(map_db_err)?;
        let revoked_at: DateTime<Utc> = row.try_get("revoked_at").map_err(map_db_err)?;

        let cancel_res = sqlx::query(
            r#"
            UPDATE jobs
            SET status             = 'cancelled',
                finished_at        = now(),
                last_error_code    = 'GRANT_REVOKED',
                last_error_message = $1,
                updated_at         = now()
            WHERE tenant_user_id = $2
              AND cloud_account_id = $3
              AND status IN ('queued', 'retrying')
              AND action_intent_written = false
            "#,
        )
        .bind(if reason.is_empty() {
            "Account grant revoked"
        } else {
            reason
        })
        .bind(user_id.0)
        .bind(account_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let cancelled_jobs = cancel_res.rows_affected();

        append_audit_tx(
            &mut tx,
            AuditTxParams {
                actor_user_id: Some(principal.user_id),
                beneficiary_user_id: Some(user_id),
                auth_identity_type: principal.identity_type,
                cloud_account_id: Some(account_id),
                region: None,
                instance_id: None,
                resource_generation: None,
                action: "account_grant.revoked",
                before_state: None,
                after_state: Some(json!({
                    "grant_id": grant_id.0,
                    "grant_version": grant_version,
                    "cancelled_jobs": cancelled_jobs,
                    "reason": reason,
                })),
                request_id,
                outcome: "succeeded",
                error_code: None,
            },
        )
        .await?;

        let outcome = RevokeGrantOutcome {
            grant_id,
            account_id,
            user_id,
            grant_version,
            cancelled_jobs,
            revoked_at,
        };
        if let Some(ref idem) = idempotency {
            let body_json = serde_json::json!({
                "revoked": true,
                "grant_version": outcome.grant_version,
                "cancelled_jobs": outcome.cancelled_jobs,
            });
            store_idempotency_terminal_tx(&mut tx, principal.user_id, idem, 200, &body_json)
                .await?;
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(IdempotencyDbOutcome::Executed(outcome))
    }

    pub async fn list_unassigned_resources(
        &self,
        principal: &AuthPrincipal,
        filter: &UnassignedFilter,
        limit: u32,
        offset: u64,
        sort_by: UnassignedSortField,
        sort_dir: SortDir,
    ) -> CoreResult<UnassignedResourcePage> {
        require_super_admin(principal)?;
        let limit_clamped = limit.clamp(1, 200);
        let limit_plus_one = i64::from(limit_clamped) + 1;
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let sort_key = match (sort_by, sort_dir) {
            (UnassignedSortField::DiscoveredAt, SortDir::Asc) => "discovered_at_asc",
            (UnassignedSortField::DiscoveredAt, SortDir::Desc) => "discovered_at_desc",
            (UnassignedSortField::Region, SortDir::Asc) => "region_asc",
            (UnassignedSortField::Region, SortDir::Desc) => "region_desc",
            (UnassignedSortField::CloudName, SortDir::Asc) => "cloud_name_asc",
            (UnassignedSortField::CloudName, SortDir::Desc) => "cloud_name_desc",
        };

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let total_count: i64 = sqlx::query_scalar(
            r#"
            WITH unassigned AS (
                SELECT i.id AS id, i.cloud_account_id AS account_id, i.region AS region
                FROM instances i
                JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
                WHERE i.ownership_status = 'unassigned' AND i.deleted_at IS NULL AND ca.deleted_at IS NULL
                UNION ALL
                SELECT s.id AS id, s.cloud_account_id AS account_id, s.region AS region
                FROM static_ips s
                JOIN cloud_accounts ca ON ca.id = s.cloud_account_id
                WHERE s.tenant_user_id IS NULL AND s.deleted_at IS NULL AND ca.deleted_at IS NULL
                UNION ALL
                SELECT d.id AS id, d.cloud_account_id AS account_id, d.region AS region
                FROM attached_disks d
                JOIN cloud_accounts ca ON ca.id = d.cloud_account_id
                WHERE d.tenant_user_id IS NULL AND d.deleted_at IS NULL AND ca.deleted_at IS NULL
                UNION ALL
                SELECT sn.id AS id, sn.cloud_account_id AS account_id, sn.region AS region
                FROM snapshots sn
                JOIN cloud_accounts ca ON ca.id = sn.cloud_account_id
                WHERE sn.tenant_user_id IS NULL AND sn.deleted_at IS NULL AND ca.deleted_at IS NULL
            )
            SELECT count(*) FROM unassigned
            WHERE ($1::uuid IS NULL OR account_id = $1) AND ($2::text IS NULL OR region = $2)
            "#,
        )
        .bind(filter.account_id.map(|a| a.0))
        .bind(filter.region.as_deref())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let rows = sqlx::query(
            r#"
            WITH unassigned AS (
                SELECT i.id AS id, i.cloud_account_id AS account_id, ca.alias AS account_alias,
                       i.region AS region, 'instance'::text AS resource_type, i.cloud_name AS cloud_name,
                       COALESCE(i.arn, '') AS cloud_arn, i.bundle_id::text AS bundle_id,
                       i.power_state AS state, host(i.public_ipv4)::text AS ipv4, i.created_at AS discovered_at
                FROM instances i
                JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
                WHERE i.ownership_status = 'unassigned' AND i.deleted_at IS NULL AND ca.deleted_at IS NULL
                UNION ALL
                SELECT s.id AS id, s.cloud_account_id AS account_id, ca.alias AS account_alias,
                       s.region AS region, 'static_ip'::text AS resource_type, s.cloud_name AS cloud_name,
                       COALESCE(s.arn, '') AS cloud_arn, NULL::text AS bundle_id,
                       s.lifecycle_state AS state, host(s.ip_address)::text AS ipv4, s.created_at AS discovered_at
                FROM static_ips s
                JOIN cloud_accounts ca ON ca.id = s.cloud_account_id
                WHERE s.tenant_user_id IS NULL AND s.deleted_at IS NULL AND ca.deleted_at IS NULL
                UNION ALL
                SELECT d.id AS id, d.cloud_account_id AS account_id, ca.alias AS account_alias,
                       d.region AS region, 'disk'::text AS resource_type, d.cloud_name AS cloud_name,
                       COALESCE(d.arn, '') AS cloud_arn, NULL::text AS bundle_id,
                       d.state AS state, NULL::text AS ipv4, d.created_at AS discovered_at
                FROM attached_disks d
                JOIN cloud_accounts ca ON ca.id = d.cloud_account_id
                WHERE d.tenant_user_id IS NULL AND d.deleted_at IS NULL AND ca.deleted_at IS NULL
                UNION ALL
                SELECT sn.id AS id, sn.cloud_account_id AS account_id, ca.alias AS account_alias,
                       sn.region AS region, 'snapshot'::text AS resource_type, sn.cloud_name AS cloud_name,
                       COALESCE(sn.arn, '') AS cloud_arn, NULL::text AS bundle_id,
                       sn.state AS state, NULL::text AS ipv4, sn.created_at AS discovered_at
                FROM snapshots sn
                JOIN cloud_accounts ca ON ca.id = sn.cloud_account_id
                WHERE sn.tenant_user_id IS NULL AND sn.deleted_at IS NULL AND ca.deleted_at IS NULL
            )
            SELECT id, account_id, account_alias, region, resource_type, cloud_name, cloud_arn, bundle_id, state, ipv4, discovered_at
            FROM unassigned
            WHERE ($1::uuid IS NULL OR account_id = $1) AND ($2::text IS NULL OR region = $2)
            ORDER BY
                CASE WHEN $3 = 'discovered_at_asc'  THEN discovered_at END ASC,
                CASE WHEN $3 = 'discovered_at_desc' THEN discovered_at END DESC,
                CASE WHEN $3 = 'region_asc'         THEN region END ASC,
                CASE WHEN $3 = 'region_desc'        THEN region END DESC,
                CASE WHEN $3 = 'cloud_name_asc'     THEN cloud_name END ASC,
                CASE WHEN $3 = 'cloud_name_desc'    THEN cloud_name END DESC,
                CASE WHEN $3 LIKE '%_asc'           THEN id END ASC,
                CASE WHEN $3 LIKE '%_desc'          THEN id END DESC
            LIMIT $4 OFFSET $5
            "#,
        )
        .bind(filter.account_id.map(|a| a.0))
        .bind(filter.region.as_deref())
        .bind(sort_key)
        .bind(limit_plus_one)
        .bind(offset_i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let has_more = rows.len() > limit_clamped as usize;
        let take_len = rows.len().min(limit_clamped as usize);
        let mut items = Vec::with_capacity(take_len);
        for row in rows.into_iter().take(take_len) {
            let kind_str: String = row.try_get("resource_type").map_err(map_db_err)?;
            let resource_type = match kind_str.as_str() {
                "instance" => UnassignedResourceKind::Instance,
                "static_ip" => UnassignedResourceKind::StaticIp,
                "disk" => UnassignedResourceKind::Disk,
                "snapshot" => UnassignedResourceKind::Snapshot,
                other => {
                    return Err(CoreError::new(
                        ErrorCode::DatabaseError,
                        format!("unexpected unassigned resource_type: {other}"),
                    ))
                }
            };
            items.push(UnassignedResourceRecord {
                id: row.try_get("id").map_err(map_db_err)?,
                account_id: AccountId(row.try_get("account_id").map_err(map_db_err)?),
                account_alias: row.try_get("account_alias").map_err(map_db_err)?,
                region: row.try_get("region").map_err(map_db_err)?,
                resource_type,
                cloud_name: row.try_get("cloud_name").map_err(map_db_err)?,
                cloud_arn: row.try_get("cloud_arn").map_err(map_db_err)?,
                bundle_id: row.try_get("bundle_id").map_err(map_db_err)?,
                state: row.try_get("state").map_err(map_db_err)?,
                ipv4: row.try_get("ipv4").map_err(map_db_err)?,
                discovered_at: row.try_get("discovered_at").map_err(map_db_err)?,
            });
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(UnassignedResourcePage {
            items,
            has_more,
            total_count,
        })
    }

    /// Claim an unassigned instance (or companion resource) and record initial `instance_ownership_history`.
    pub async fn claim_unassigned_instance(
        &self,
        principal: &AuthPrincipal,
        input: ClaimUnassignedInput,
    ) -> CoreResult<ClaimedResourceRecord> {
        match self.claim_unassigned_atomic(principal, input, None).await? {
            IdempotencyDbOutcome::Executed(rec) => Ok(rec),
            IdempotencyDbOutcome::Replayed { .. } => unreachable!("no idempotency key provided"),
        }
    }

    pub async fn claim_unassigned_atomic(
        &self,
        principal: &AuthPrincipal,
        input: ClaimUnassignedInput,
        idempotency: Option<IdempotencyDbCheck<'_>>,
    ) -> CoreResult<IdempotencyDbOutcome<ClaimedResourceRecord>> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        if let Some(ref idem) = idempotency {
            if let Some((http_status, body)) =
                check_idempotency_tx(&mut tx, principal.user_id, idem).await?
            {
                tx.commit().await.map_err(map_db_err)?;
                return Ok(IdempotencyDbOutcome::Replayed { http_status, body });
            }
        }

        let user_row = sqlx::query(
            r#"
            SELECT username, role, status, expires_at
            FROM users
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(input.owner_user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(user_row) = user_row else {
            return Err(CoreError::new(ErrorCode::NotFound, "Owner user not found"));
        };
        let owner_username: String = user_row.try_get("username").map_err(map_db_err)?;
        let owner_role = parse_role(&user_row.try_get::<String, _>("role").map_err(map_db_err)?)?;
        let owner_status = parse_user_status(
            &user_row
                .try_get::<String, _>("status")
                .map_err(map_db_err)?,
        )?;
        let owner_expires: Option<DateTime<Utc>> =
            user_row.try_get("expires_at").map_err(map_db_err)?;

        if owner_status != UserStatus::Active || owner_expires.is_some_and(|e| e <= Utc::now()) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Cannot assign resource to a disabled or expired user",
            ));
        }
        if owner_role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Cannot assign ownership of mutable cloud resources to a readonly user",
            ));
        }

        let inst_row = sqlx::query(
            r#"
            SELECT i.id, i.cloud_account_id, ca.alias AS account_alias,
                   i.region, i.availability_zone, i.cloud_name, COALESCE(i.arn, '') AS cloud_arn,
                   i.display_alias, i.resource_generation, i.platform, i.blueprint_id, i.bundle_id,
                   i.equivalence_group_key,
                   i.power_state, i.lifecycle_state, i.ownership_status, i.ip_address_type,
                   host(i.public_ipv4)::text AS public_ipv4,
                   host(i.private_ipv4)::text AS private_ipv4,
                   ARRAY(SELECT host(x)::text FROM unnest(i.ipv6_addresses) AS x) AS ipv6_addresses,
                   i.is_static_ip, i.auto_destroy_authorized, i.monitoring_excluded, i.last_synced_at
            FROM instances i
            JOIN cloud_accounts ca ON ca.id = i.cloud_account_id
            WHERE i.id = $1 AND i.deleted_at IS NULL AND ca.deleted_at IS NULL
            FOR UPDATE OF i
            "#,
        )
        .bind(input.resource_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if let Some(row) = inst_row {
            let ownership_status = parse_ownership_status(
                &row.try_get::<String, _>("ownership_status")
                    .map_err(map_db_err)?,
            )?;
            if ownership_status != OwnershipStatus::Unassigned {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Resource is already assigned to a user",
                ));
            }
            let account_id = AccountId(row.try_get("cloud_account_id").map_err(map_db_err)?);
            let region: String = row.try_get("region").map_err(map_db_err)?;
            let bundle_id: String = row.try_get("bundle_id").map_err(map_db_err)?;
            let blueprint_id: String = row.try_get("blueprint_id").map_err(map_db_err)?;

            ensure_active_grant_for_claim_tx(
                &mut tx,
                input.owner_user_id,
                account_id,
                &region,
                Some(&bundle_id),
                Some(&blueprint_id),
            )
            .await?;

            let existing_alias: String = row.try_get("display_alias").map_err(map_db_err)?;
            let final_alias = input
                .alias
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&existing_alias)
                .to_string();

            let updated = sqlx::query(
                r#"
                UPDATE instances
                SET tenant_user_id    = $2,
                    ownership_status  = 'assigned',
                    lifecycle_state   = CASE WHEN lifecycle_state = 'creating' THEN 'active' ELSE lifecycle_state END,
                    destroy_protected = $3,
                    display_alias     = $4,
                    version           = version + 1,
                    updated_at        = now()
                WHERE id = $1
                RETURNING resource_generation, power_state, destroy_protected, auto_destroy_authorized, monitoring_excluded
                "#,
            )
            .bind(input.resource_id)
            .bind(input.owner_user_id.0)
            .bind(input.protection_locked)
            .bind(&final_alias)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;

            let generation: i64 = updated.try_get("resource_generation").map_err(map_db_err)?;
            let protection_locked: bool =
                updated.try_get("destroy_protected").map_err(map_db_err)?;
            let auto_destroy_authorized: bool = updated
                .try_get("auto_destroy_authorized")
                .map_err(map_db_err)?;
            let monitoring_excluded: bool =
                updated.try_get("monitoring_excluded").map_err(map_db_err)?;

            if let Some(rule_id) = input.traffic_rule_id {
                let eq_group: Option<String> =
                    row.try_get("equivalence_group_key").map_err(map_db_err)?;
                bind_traffic_rule_on_claim_tx(
                    &mut tx,
                    &BindTrafficRuleArgs {
                        rule_id,
                        instance_id: InstanceId(input.resource_id),
                        owner_user_id: input.owner_user_id,
                        account_id,
                        inst_region: &region,
                        inst_eq_group: eq_group.as_deref(),
                        actor_user_id: principal.user_id,
                    },
                )
                .await?;
            }

            sqlx::query(
                r#"
                INSERT INTO instance_ownership_history (
                    instance_id, cloud_account_id, resource_generation,
                    from_user_id, to_user_id, transition_type,
                    isolation_verified, actor_user_id, reason, valid_from, valid_to
                )
                VALUES ($1, $2, $3, NULL, $4, 'claimed', true, $5, $6, now(), NULL)
                "#,
            )
            .bind(input.resource_id)
            .bind(account_id.0)
            .bind(generation)
            .bind(input.owner_user_id.0)
            .bind(principal.user_id.0)
            .bind("Claimed unassigned cloud instance")
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

            append_audit_tx(
                &mut tx,
                AuditTxParams {
                    actor_user_id: Some(principal.user_id),
                    beneficiary_user_id: Some(input.owner_user_id),
                    auth_identity_type: principal.identity_type,
                    cloud_account_id: Some(account_id),
                    region: Some(region.clone()),
                    instance_id: Some(InstanceId(input.resource_id)),
                    resource_generation: Some(generation),
                    action: "unassigned_resource.claim",
                    before_state: Some(json!({ "ownership_status": "unassigned" })),
                    after_state: Some(json!({
                        "ownership_status": "assigned",
                        "owner_user_id": input.owner_user_id.0,
                        "protection_locked": protection_locked,
                        "traffic_rule_id": input.traffic_rule_id,
                    })),
                    request_id: input.request_id.as_deref(),
                    outcome: "succeeded",
                    error_code: None,
                },
            )
            .await?;

            let platform =
                parse_platform(&row.try_get::<String, _>("platform").map_err(map_db_err)?)?;
            let ip_address_type = parse_ip_address_type(
                &row.try_get::<String, _>("ip_address_type")
                    .map_err(map_db_err)?,
            )?;
            let claimed = ClaimedResourceRecord {
                resource_id: input.resource_id,
                resource_type: UnassignedResourceKind::Instance,
                account_id,
                account_alias: row.try_get("account_alias").map_err(map_db_err)?,
                owner_user_id: input.owner_user_id,
                owner_username: Some(owner_username),
                region,
                availability_zone: row.try_get("availability_zone").map_err(map_db_err)?,
                cloud_name: row.try_get("cloud_name").map_err(map_db_err)?,
                cloud_arn: row.try_get("cloud_arn").map_err(map_db_err)?,
                alias: final_alias,
                generation,
                platform: Some(platform),
                blueprint_id: Some(blueprint_id),
                bundle_id: Some(bundle_id),
                state: updated.try_get("power_state").map_err(map_db_err)?,
                public_ipv4: row.try_get("public_ipv4").map_err(map_db_err)?,
                private_ipv4: row.try_get("private_ipv4").map_err(map_db_err)?,
                ipv6_addresses: row.try_get("ipv6_addresses").map_err(map_db_err)?,
                ip_address_type: Some(ip_address_type),
                is_static_ip: row.try_get("is_static_ip").map_err(map_db_err)?,
                protection_locked,
                auto_destroy_authorized,
                monitored: !monitoring_excluded,
                last_synced_at: row.try_get("last_synced_at").map_err(map_db_err)?,
            };

            if let Some(ref idem) = idempotency {
                let body_json = claimed_record_to_summary_json(&claimed);
                store_idempotency_terminal_tx(&mut tx, principal.user_id, idem, 200, &body_json)
                    .await?;
            }
            tx.commit().await.map_err(map_db_err)?;
            return Ok(IdempotencyDbOutcome::Executed(claimed));
        }

        let companion_specs: [(UnassignedResourceKind, &'static str, &'static str); 3] = [
            (
                UnassignedResourceKind::StaticIp,
                "SELECT r.id, r.cloud_account_id, ca.alias AS account_alias, r.region, r.cloud_name, COALESCE(r.arn, '') AS cloud_arn, r.tenant_user_id, r.attached_instance_id AS linked_instance_id, r.lifecycle_state AS state, host(r.ip_address)::text AS ipv4, r.last_synced_at FROM static_ips r JOIN cloud_accounts ca ON ca.id = r.cloud_account_id WHERE r.id = $1 AND r.deleted_at IS NULL AND ca.deleted_at IS NULL FOR UPDATE OF r",
                "UPDATE static_ips SET tenant_user_id = $2 WHERE id = $1",
            ),
            (
                UnassignedResourceKind::Disk,
                "SELECT r.id, r.cloud_account_id, ca.alias AS account_alias, r.region, r.cloud_name, COALESCE(r.arn, '') AS cloud_arn, r.tenant_user_id, r.attached_instance_id AS linked_instance_id, r.state AS state, NULL::text AS ipv4, r.last_synced_at FROM attached_disks r JOIN cloud_accounts ca ON ca.id = r.cloud_account_id WHERE r.id = $1 AND r.deleted_at IS NULL AND ca.deleted_at IS NULL FOR UPDATE OF r",
                "UPDATE attached_disks SET tenant_user_id = $2 WHERE id = $1",
            ),
            (
                UnassignedResourceKind::Snapshot,
                "SELECT r.id, r.cloud_account_id, ca.alias AS account_alias, r.region, r.cloud_name, COALESCE(r.arn, '') AS cloud_arn, r.tenant_user_id, r.source_instance_id AS linked_instance_id, r.state AS state, NULL::text AS ipv4, r.last_synced_at FROM snapshots r JOIN cloud_accounts ca ON ca.id = r.cloud_account_id WHERE r.id = $1 AND r.deleted_at IS NULL AND ca.deleted_at IS NULL FOR UPDATE OF r",
                "UPDATE snapshots SET tenant_user_id = $2 WHERE id = $1",
            ),
        ];

        for (kind, select_sql, update_sql) in companion_specs {
            let comp_row = sqlx::query(select_sql)
                .bind(input.resource_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_db_err)?;
            if let Some(row) = comp_row {
                if input.traffic_rule_id.is_some() {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "traffic_rule_id can only be specified when claiming an instance",
                    )
                    .with_detail("traffic_rule_id", "not applicable to companion resources"));
                }
                let existing_owner: Option<Uuid> =
                    row.try_get("tenant_user_id").map_err(map_db_err)?;
                if existing_owner.is_some() {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        "Resource is already assigned to a user",
                    ));
                }
                let account_id = AccountId(row.try_get("cloud_account_id").map_err(map_db_err)?);
                let region: String = row.try_get("region").map_err(map_db_err)?;
                let linked_instance_id: Option<Uuid> =
                    row.try_get("linked_instance_id").map_err(map_db_err)?;
                if let Some(parent_inst_id) = linked_instance_id {
                    let parent_row = sqlx::query(
                        "SELECT tenant_user_id, ownership_status FROM instances WHERE id = $1 AND deleted_at IS NULL",
                    )
                    .bind(parent_inst_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                    let Some(parent_row) = parent_row else {
                        return Err(CoreError::new(
                            ErrorCode::ResourceConflict,
                            "Companion resource references a missing or deleted instance",
                        ));
                    };
                    let parent_status: String =
                        parent_row.try_get("ownership_status").map_err(map_db_err)?;
                    let parent_owner: Option<Uuid> =
                        parent_row.try_get("tenant_user_id").map_err(map_db_err)?;
                    if parent_status == "unassigned" || parent_owner.is_none() {
                        return Err(CoreError::new(
                            ErrorCode::ResourceConflict,
                            "Cannot claim companion resource linked to an unassigned instance; claim the parent instance first",
                        ));
                    }
                    if parent_owner != Some(input.owner_user_id.0) {
                        return Err(CoreError::new(
                            ErrorCode::ResourceConflict,
                            "Cannot claim companion resource linked to an instance owned by another user",
                        ));
                    }
                }
                ensure_active_grant_for_claim_tx(
                    &mut tx,
                    input.owner_user_id,
                    account_id,
                    &region,
                    None,
                    None,
                )
                .await?;

                sqlx::query(update_sql)
                    .bind(input.resource_id)
                    .bind(input.owner_user_id.0)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                append_audit_tx(
                    &mut tx,
                    AuditTxParams {
                        actor_user_id: Some(principal.user_id),
                        beneficiary_user_id: Some(input.owner_user_id),
                        auth_identity_type: principal.identity_type,
                        cloud_account_id: Some(account_id),
                        region: Some(region.clone()),
                        instance_id: None,
                        resource_generation: None,
                        action: "unassigned_resource.claim",
                        before_state: Some(json!({ "resource_type": kind.as_str(), "owner_user_id": null })),
                        after_state: Some(json!({ "resource_type": kind.as_str(), "owner_user_id": input.owner_user_id.0 })),
                        request_id: input.request_id.as_deref(),
                        outcome: "succeeded",
                        error_code: None,
                    },
                )
                .await?;

                let cloud_name: String = row.try_get("cloud_name").map_err(map_db_err)?;
                let alias = input
                    .alias
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&cloud_name)
                    .to_string();

                let claimed = ClaimedResourceRecord {
                    resource_id: input.resource_id,
                    resource_type: kind,
                    account_id,
                    account_alias: row.try_get("account_alias").map_err(map_db_err)?,
                    owner_user_id: input.owner_user_id,
                    owner_username: Some(owner_username),
                    region,
                    availability_zone: String::new(),
                    cloud_name,
                    cloud_arn: row.try_get("cloud_arn").map_err(map_db_err)?,
                    alias,
                    generation: 1,
                    platform: None,
                    blueprint_id: None,
                    bundle_id: None,
                    state: row.try_get("state").map_err(map_db_err)?,
                    public_ipv4: row.try_get("ipv4").map_err(map_db_err)?,
                    private_ipv4: None,
                    ipv6_addresses: Vec::new(),
                    ip_address_type: None,
                    is_static_ip: kind == UnassignedResourceKind::StaticIp,
                    protection_locked: input.protection_locked,
                    auto_destroy_authorized: false,
                    monitored: true,
                    last_synced_at: row.try_get("last_synced_at").map_err(map_db_err)?,
                };
                if let Some(ref idem) = idempotency {
                    let body_json = claimed_record_to_summary_json(&claimed);
                    store_idempotency_terminal_tx(
                        &mut tx,
                        principal.user_id,
                        idem,
                        200,
                        &body_json,
                    )
                    .await?;
                }
                tx.commit().await.map_err(map_db_err)?;
                return Ok(IdempotencyDbOutcome::Executed(claimed));
            }
        }

        Err(CoreError::new(
            ErrorCode::NotFound,
            "Unassigned resource not found",
        ))
    }

    pub async fn get_instance_authz_record(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Option<InstanceAuthzRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            r#"
            SELECT id, cloud_account_id, tenant_user_id, aws_account_id, region,
                   resource_generation, bundle_id, blueprint_id,
                   power_state, lifecycle_state, ownership_status,
                   destroy_protected, manual_lock, circuit_breaker_locked,
                   monitoring_excluded, version
            FROM instances
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let rec = row.map(|r| row_to_instance_authz_record(&r)).transpose()?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rec)
    }

    pub async fn get_instances_authz_records(
        &self,
        principal: &AuthPrincipal,
        instance_ids: &[InstanceId],
    ) -> CoreResult<Vec<InstanceAuthzRecord>> {
        if instance_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<Uuid> = instance_ids.iter().map(|id| id.0).collect();
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, cloud_account_id, tenant_user_id, aws_account_id, region,
                   resource_generation, bundle_id, blueprint_id,
                   power_state, lifecycle_state, ownership_status,
                   destroy_protected, manual_lock, circuit_breaker_locked,
                   monitoring_excluded, version
            FROM instances
            WHERE id = ANY($1) AND deleted_at IS NULL
            "#,
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let mut recs = Vec::with_capacity(rows.len());
        for row in rows {
            recs.push(row_to_instance_authz_record(&row)?);
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(recs)
    }

    pub async fn list_instance_ownership_history(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<Vec<OwnershipHistoryRecord>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, instance_id, cloud_account_id, resource_generation,
                   from_user_id, to_user_id, transition_type, isolation_verified,
                   actor_user_id, reason, valid_from, valid_to, created_at
            FROM instance_ownership_history
            WHERE instance_id = $1
            ORDER BY valid_from DESC, created_at DESC, id DESC
            "#,
        )
        .bind(instance_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if rows.is_empty() && !principal.role.is_super_admin() {
            let visible_instance: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM instances WHERE id = $1 AND deleted_at IS NULL)",
            )
            .bind(instance_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;
            if !visible_instance {
                return Err(CoreError::new(
                    ErrorCode::NotFound,
                    "The requested resource was not found",
                ));
            }
        }

        let mut history = Vec::with_capacity(rows.len());
        for row in rows {
            history.push(OwnershipHistoryRecord {
                id: row.try_get("id").map_err(map_db_err)?,
                instance_id: InstanceId(row.try_get("instance_id").map_err(map_db_err)?),
                cloud_account_id: AccountId(row.try_get("cloud_account_id").map_err(map_db_err)?),
                resource_generation: row.try_get("resource_generation").map_err(map_db_err)?,
                from_user_id: row
                    .try_get::<Option<Uuid>, _>("from_user_id")
                    .map_err(map_db_err)?
                    .map(UserId),
                to_user_id: row
                    .try_get::<Option<Uuid>, _>("to_user_id")
                    .map_err(map_db_err)?
                    .map(UserId),
                transition_type: parse_transition_type(
                    &row.try_get::<String, _>("transition_type")
                        .map_err(map_db_err)?,
                )?,
                isolation_verified: row.try_get("isolation_verified").map_err(map_db_err)?,
                actor_user_id: row
                    .try_get::<Option<Uuid>, _>("actor_user_id")
                    .map_err(map_db_err)?
                    .map(UserId),
                reason: row.try_get("reason").map_err(map_db_err)?,
                valid_from: row.try_get("valid_from").map_err(map_db_err)?,
                valid_to: row.try_get("valid_to").map_err(map_db_err)?,
                created_at: row.try_get("created_at").map_err(map_db_err)?,
            });
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(history)
    }

    /// Load authoritative DB state for execution-time background job re-authorization.
    pub async fn load_execution_authz_state(
        &self,
        user_id: UserId,
        hint_role: Option<Role>,
        account_id: Option<AccountId>,
        instance_id: Option<InstanceId>,
    ) -> CoreResult<ExecutionAuthzDbState> {
        let mut tx = if let Some(sys_pool) = &self.system_pool {
            begin_worker_tx(sys_pool).await?
        } else {
            begin_rls_tx(
                &self.pool,
                DbContext::for_user(user_id, hint_role.unwrap_or(Role::Member)),
            )
            .await?
        };

        let user_row = sqlx::query(
            r#"
            SELECT role, status, expires_at, token_version
            FROM users
            WHERE id = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(user_row) = user_row else {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "Execution principal does not exist",
            ));
        };

        let role = parse_role(&user_row.try_get::<String, _>("role").map_err(map_db_err)?)?;
        let status = parse_user_status(
            &user_row
                .try_get::<String, _>("status")
                .map_err(map_db_err)?,
        )?;
        let expires_at: Option<DateTime<Utc>> =
            user_row.try_get("expires_at").map_err(map_db_err)?;
        let token_version: i64 = user_row.try_get("token_version").map_err(map_db_err)?;

        let instance = if let Some(inst_id) = instance_id {
            sqlx::query(
                r#"
                SELECT id, cloud_account_id, tenant_user_id, aws_account_id, region,
                       resource_generation, bundle_id, blueprint_id,
                       power_state, lifecycle_state, ownership_status,
                       destroy_protected, manual_lock, circuit_breaker_locked,
                       monitoring_excluded, version
                FROM instances
                WHERE id = $1 AND deleted_at IS NULL
                "#,
            )
            .bind(inst_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?
            .map(|r| row_to_instance_authz_record(&r))
            .transpose()?
        } else {
            None
        };

        let effective_account_id =
            account_id.or_else(|| instance.as_ref().map(|i| i.cloud_account_id));
        let grant = if let Some(acc_id) = effective_account_id {
            sqlx::query(
                r#"
                SELECT id, tenant_user_id, cloud_account_id, allowed_actions,
                       allowed_regions, allowed_bundles, allowed_blueprints,
                       status, grant_version, expires_at
                FROM user_account_grants
                WHERE tenant_user_id = $1 AND cloud_account_id = $2
                "#,
            )
            .bind(user_id.0)
            .bind(acc_id.0)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?
            .map(|r| row_to_user_account_grant(&r))
            .transpose()?
        } else {
            None
        };

        tx.commit().await.map_err(map_db_err)?;
        Ok(ExecutionAuthzDbState {
            user_id,
            role,
            status,
            expires_at,
            token_version,
            grant,
            instance,
        })
    }

    /// Cancel all unexecuted pre-intent queued/retrying jobs for a revoked/disabled user.
    pub async fn cancel_user_pending_jobs_on_revocation(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        account_id: Option<AccountId>,
        reason: &str,
    ) -> CoreResult<u64> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let res = sqlx::query(
            r#"
            UPDATE jobs
            SET status             = 'cancelled',
                finished_at        = now(),
                last_error_code    = 'USER_OR_GRANT_REVOKED',
                last_error_message = $1,
                updated_at         = now()
            WHERE tenant_user_id = $2
              AND ($3::uuid IS NULL OR cloud_account_id = $3)
              AND status IN ('queued', 'retrying')
              AND action_intent_written = false
            "#,
        )
        .bind(reason)
        .bind(target_user_id.0)
        .bind(account_id.map(|a| a.0))
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(res.rows_affected())
    }

    /// Atomically verify and consume a single-use `reauth_confirmations` token.
    pub async fn verify_and_consume_confirmation(
        &self,
        principal: &AuthPrincipal,
        token_hash: &[u8],
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        verify_and_consume_confirmation_tx(
            &mut tx,
            principal.user_id,
            &ConfirmationCheckInput {
                token_hash,
                action_type,
                target_scope_digest,
                params_digest,
            },
        )
        .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn begin_transfer_freeze_db(
        &self,
        principal: &AuthPrincipal,
        req: &TransferFreezeDbRequest,
    ) -> CoreResult<TransferFreezeDbTicket> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let inst_row = sqlx::query(
            r#"
            SELECT id, cloud_account_id, tenant_user_id, region, bundle_id, blueprint_id,
                   resource_generation, lifecycle_state, ownership_status
            FROM instances
            WHERE id = $1 AND deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .bind(req.source_instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(inst_row) = inst_row else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Source instance not found",
            ));
        };

        let cloud_account_id = AccountId(inst_row.try_get("cloud_account_id").map_err(map_db_err)?);
        let from_user_id = inst_row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Cannot transfer an unassigned instance; use claim instead",
                )
            })?;
        if from_user_id == req.target_user_id {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "Source and target owner must be different users",
            ));
        }

        let lifecycle = parse_lifecycle_state(
            &inst_row
                .try_get::<String, _>("lifecycle_state")
                .map_err(map_db_err)?,
        )?;
        let ownership = parse_ownership_status(
            &inst_row
                .try_get::<String, _>("ownership_status")
                .map_err(map_db_err)?,
        )?;
        if ownership != OwnershipStatus::Assigned {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Instance is not in assigned ownership state",
            ));
        }
        if lifecycle == InstanceLifecycleState::Transferring {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Instance is already frozen for an active ownership transfer",
            ));
        }
        if matches!(
            lifecycle,
            InstanceLifecycleState::Deleting | InstanceLifecycleState::Deleted
        ) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Cannot transfer a deleting or deleted instance",
            ));
        }

        let user_row = sqlx::query(
            "SELECT role, status, expires_at FROM users WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(req.target_user_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let Some(user_row) = user_row else {
            return Err(CoreError::new(ErrorCode::NotFound, "Target user not found"));
        };
        let target_role = parse_role(&user_row.try_get::<String, _>("role").map_err(map_db_err)?)?;
        let target_status = parse_user_status(
            &user_row
                .try_get::<String, _>("status")
                .map_err(map_db_err)?,
        )?;
        let target_expires: Option<DateTime<Utc>> =
            user_row.try_get("expires_at").map_err(map_db_err)?;
        if target_status != UserStatus::Active || target_expires.is_some_and(|e| e <= Utc::now()) {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Target user is disabled or expired",
            ));
        }
        if target_role.is_readonly() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Cannot transfer ownership to a readonly user",
            ));
        }

        let region: String = inst_row.try_get("region").map_err(map_db_err)?;
        let bundle_id: String = inst_row.try_get("bundle_id").map_err(map_db_err)?;
        let blueprint_id: String = inst_row.try_get("blueprint_id").map_err(map_db_err)?;
        ensure_active_grant_for_claim_tx(
            &mut tx,
            req.target_user_id,
            cloud_account_id,
            &region,
            Some(&bundle_id),
            Some(&blueprint_id),
        )
        .await?;

        let resource_generation: i64 = inst_row
            .try_get("resource_generation")
            .map_err(map_db_err)?;

        let frozen_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            UPDATE instances
            SET lifecycle_state = 'transferring',
                version         = version + 1,
                updated_at      = now()
            WHERE id = $1
            RETURNING updated_at
            "#,
        )
        .bind(req.source_instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let cancel_res = sqlx::query(
            r#"
            UPDATE jobs
            SET status             = 'cancelled',
                finished_at        = now(),
                last_error_code    = 'TRANSFER_FROZEN',
                last_error_message = 'Cancelled due to ownership transfer freeze',
                updated_at         = now()
            WHERE instance_id = $1
              AND status IN ('queued', 'retrying')
              AND action_intent_written = false
            "#,
        )
        .bind(req.source_instance_id.0)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let cancelled_pending_jobs = cancel_res.rows_affected();

        append_audit_tx(
            &mut tx,
            AuditTxParams {
                actor_user_id: Some(principal.user_id),
                beneficiary_user_id: Some(req.target_user_id),
                auth_identity_type: principal.identity_type,
                cloud_account_id: Some(cloud_account_id),
                region: Some(region),
                instance_id: Some(req.source_instance_id),
                resource_generation: Some(resource_generation),
                action: "transfer.source_frozen",
                before_state: Some(json!({ "from_user_id": from_user_id.0 })),
                after_state: Some(json!({
                    "to_user_id": req.target_user_id.0,
                    "lifecycle_state": "transferring",
                    "cancelled_pending_jobs": cancelled_pending_jobs,
                    "reason": req.reason,
                })),
                request_id: req.request_id.as_deref(),
                outcome: "succeeded",
                error_code: None,
            },
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(TransferFreezeDbTicket {
            source_instance_id: req.source_instance_id,
            cloud_account_id,
            from_user_id,
            to_user_id: req.target_user_id,
            resource_generation,
            mode: req.mode,
            cancelled_pending_jobs,
            frozen_at,
        })
    }

    pub async fn verify_transfer_isolation_db(
        &self,
        principal: &AuthPrincipal,
        req: &TransferIsolationDbCheck,
    ) -> CoreResult<TransferIsolationDbReport> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let inst_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM instances WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(req.instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        if !inst_exists {
            return Err(CoreError::new(ErrorCode::NotFound, "Instance not found"));
        }

        let active_mutating_jobs: i64 = sqlx::query_scalar(
            r#"
            SELECT count(*)
            FROM jobs
            WHERE instance_id = $1
              AND status IN ('running', 'waiting_cloud', 'waiting_verification')
            "#,
        )
        .bind(req.instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let active_dns_bindings: i64 = sqlx::query_scalar(
            r#"
            SELECT count(*)
            FROM dns_bindings
            WHERE instance_id = $1
              AND deleted_at IS NULL
              AND status <> 'withdrawn'
            "#,
        )
        .bind(req.instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let active_countdowns: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM destruction_countdowns WHERE instance_id = $1 AND status NOT IN ('completed', 'cancelled')",
        )
        .bind(req.instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let active_creation_plans: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM instance_creation_plans WHERE instance_id = $1 AND step_state NOT IN ('completed', 'failed')",
        )
        .bind(req.instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let mut reasons = Vec::new();
        if active_mutating_jobs > 0 {
            reasons.push(format!(
                "{active_mutating_jobs} in-flight mutating job(s) still active on source instance"
            ));
        }
        if active_dns_bindings > 0 {
            reasons.push(format!(
                "{active_dns_bindings} active DNS binding(s) must be withdrawn before handover"
            ));
        }
        if active_countdowns > 0 {
            reasons.push(format!(
                "{active_countdowns} active destruction countdown(s) must be cancelled before handover"
            ));
        }
        if active_creation_plans > 0 {
            reasons.push(format!(
                "{active_creation_plans} incomplete creation plan(s) remain on source instance"
            ));
        }
        if !req.old_ssh_rdp_revoked {
            reasons.push("previous owner SSH/RDP access has not been revoked".to_string());
        }
        if !req.old_sse_revoked {
            reasons.push("previous owner SSE stream tokens have not been revoked".to_string());
        }
        if req.mode == OwnershipTransferMode::InPlaceRetain {
            let attached_static_ips: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM static_ips WHERE attached_instance_id = $1 AND deleted_at IS NULL",
            )
            .bind(req.instance_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;
            let attached_disks: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM attached_disks WHERE attached_instance_id = $1 AND deleted_at IS NULL",
            )
            .bind(req.instance_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;
            let active_schedules: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM automation_schedules WHERE instance_id = $1 AND deleted_at IS NULL AND is_paused = false",
            )
            .bind(req.instance_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;
            let active_snapshot_policies: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM snapshot_policies WHERE instance_id = $1 AND enabled = true",
            )
            .bind(req.instance_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;
            let active_ip_rot_policies: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM ip_rotation_policies WHERE instance_id = $1 AND is_enabled = true",
            )
            .bind(req.instance_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;
            let active_rdp_creds: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM windows_rdp_credentials WHERE instance_id = $1",
            )
            .bind(req.instance_id.0)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_db_err)?;

            if attached_static_ips > 0 {
                reasons.push(format!(
                    "{attached_static_ips} static IP(s) still attached; detach before in-place transfer"
                ));
            }
            if attached_disks > 0 {
                reasons.push(format!(
                    "{attached_disks} disk(s) still attached; detach before in-place transfer"
                ));
            }
            if active_schedules > 0 {
                reasons.push(format!(
                    "{active_schedules} active automation schedule(s) must be paused/deleted before handover"
                ));
            }
            if active_snapshot_policies > 0 {
                reasons.push(format!(
                    "{active_snapshot_policies} active snapshot policy(ies) must be disabled before handover"
                ));
            }
            if active_ip_rot_policies > 0 {
                reasons.push(format!(
                    "{active_ip_rot_policies} active IP rotation policy(ies) must be disabled before handover"
                ));
            }
            if active_rdp_creds > 0 && !req.credentials_rotated {
                reasons.push(
                    "stored Windows RDP credential must be cleared/rotated before in-place transfer"
                        .to_string(),
                );
            }
            if !req.data_cleanup_attested {
                reasons.push("in-place retain requires attested host data cleanup".to_string());
            }
            if !req.credentials_rotated {
                reasons.push("in-place retain requires credential/host key rotation".to_string());
            }
            if !req.leftover_artifacts_cleared {
                reasons.push(
                    "in-place retain requires clearing leftover scripts/snapshots/keys".to_string(),
                );
            }
            if !req.admin_explicit_confirmation {
                reasons
                    .push("in-place retain requires explicit super_admin confirmation".to_string());
            }
        }

        let isolation_verified = reasons.is_empty();

        if !isolation_verified {
            append_audit_tx(
                &mut tx,
                AuditTxParams {
                    actor_user_id: Some(principal.user_id),
                    beneficiary_user_id: None,
                    auth_identity_type: principal.identity_type,
                    cloud_account_id: None,
                    region: None,
                    instance_id: Some(req.instance_id),
                    resource_generation: None,
                    action: "transfer.blocked_isolation_unproven",
                    before_state: None,
                    after_state: Some(json!({ "blocking_reasons": reasons })),
                    request_id: None,
                    outcome: "denied",
                    error_code: Some("RESOURCE_CONFLICT"),
                },
            )
            .await?;
            tx.commit().await.map_err(map_db_err)?;

            let mut err = CoreError::new(
                ErrorCode::ResourceConflict,
                "Ownership transfer blocked: isolation could not be proven",
            );
            for r in &reasons {
                err = err.with_detail("isolation", r.clone());
            }
            return Err(err);
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(TransferIsolationDbReport {
            instance_id: req.instance_id,
            active_mutating_jobs,
            active_dns_bindings,
            isolation_verified: true,
            blocking_reasons: Vec::new(),
        })
    }

    pub async fn complete_transfer_ownership_db(
        &self,
        principal: &AuthPrincipal,
        input: &TransferCompletionDbInput,
    ) -> CoreResult<TransferCompletionDbResult> {
        require_super_admin(principal)?;
        if !input.isolation_verified {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Cannot complete ownership transfer without proven isolation",
            ));
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let inst_row = sqlx::query(
            r#"
            SELECT cloud_account_id, tenant_user_id, region, bundle_id, blueprint_id,
                   resource_generation, lifecycle_state, ownership_status
            FROM instances
            WHERE id = $1 AND deleted_at IS NULL
            FOR UPDATE
            "#,
        )
        .bind(input.source_instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(inst_row) = inst_row else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "Source instance not found",
            ));
        };

        let cloud_account_id = AccountId(inst_row.try_get("cloud_account_id").map_err(map_db_err)?);
        let from_user_id = inst_row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Source instance has no current owner",
                )
            })?;

        let lifecycle = parse_lifecycle_state(
            &inst_row
                .try_get::<String, _>("lifecycle_state")
                .map_err(map_db_err)?,
        )?;
        if lifecycle != InstanceLifecycleState::Transferring {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Source instance must be in transferring freeze state before completion",
            ));
        }

        let resource_generation: i64 = inst_row
            .try_get("resource_generation")
            .map_err(map_db_err)?;
        if resource_generation != input.expected_source_generation {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Source instance generation changed during transfer",
            ));
        }

        let region: String = inst_row.try_get("region").map_err(map_db_err)?;
        let bundle_id: String = inst_row.try_get("bundle_id").map_err(map_db_err)?;
        let blueprint_id: String = inst_row.try_get("blueprint_id").map_err(map_db_err)?;
        ensure_active_grant_for_claim_tx(
            &mut tx,
            input.target_user_id,
            cloud_account_id,
            &region,
            Some(&bundle_id),
            Some(&blueprint_id),
        )
        .await?;

        let active_jobs: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs WHERE instance_id = $1 AND status IN ('running', 'waiting_cloud', 'waiting_verification')",
        )
        .bind(input.source_instance_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        if active_jobs > 0 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Cannot complete ownership transfer while mutating jobs are in flight",
            ));
        }

        let transferred_at = Utc::now();

        sqlx::query(
            r#"
            UPDATE instance_ownership_history
            SET valid_to = $2
            WHERE instance_id = $1 AND valid_to IS NULL
            "#,
        )
        .bind(input.source_instance_id.0)
        .bind(transferred_at)
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let transition_str = match input.mode {
            OwnershipTransferMode::CleanRebuild => "clean_rebuild",
            OwnershipTransferMode::InPlaceRetain => "in_place_retain",
        };

        match input.mode {
            OwnershipTransferMode::InPlaceRetain => {
                in_place_retain_transfer_tx(
                    &mut tx,
                    InPlaceRetainTxArgs {
                        instance_id: input.source_instance_id,
                        cloud_account_id,
                        resource_generation,
                        from_user_id,
                        to_user_id: input.target_user_id,
                        actor_user_id: principal.user_id,
                        reason: &input.reason,
                        transferred_at,
                    },
                )
                .await?;
            }
            OwnershipTransferMode::CleanRebuild => {
                sqlx::query(
                    r#"
                    UPDATE instances
                    SET ownership_status = 'transferred_out',
                        lifecycle_state  = 'active',
                        version          = version + 1,
                        updated_at       = $2
                    WHERE id = $1
                    "#,
                )
                .bind(input.source_instance_id.0)
                .bind(transferred_at)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                sqlx::query(
                    r#"
                    INSERT INTO instance_ownership_history (
                        instance_id, cloud_account_id, resource_generation,
                        from_user_id, to_user_id, transition_type,
                        isolation_verified, actor_user_id, reason, valid_from, valid_to
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, true, $7, $8, $9, $9)
                    "#,
                )
                .bind(input.source_instance_id.0)
                .bind(cloud_account_id.0)
                .bind(resource_generation)
                .bind(from_user_id.0)
                .bind(input.target_user_id.0)
                .bind(transition_str)
                .bind(principal.user_id.0)
                .bind(&input.reason)
                .bind(transferred_at)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;

                if let Some(new_inst_id) = input.new_instance_id {
                    let new_gen: i64 = sqlx::query_scalar(
                        "SELECT resource_generation FROM instances WHERE id = $1 AND deleted_at IS NULL",
                    )
                    .bind(new_inst_id.0)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_db_err)?
                    .ok_or_else(|| {
                        CoreError::new(ErrorCode::NotFound, "Rebuilt target instance not found")
                    })?;

                    sqlx::query(
                        r#"
                        INSERT INTO instance_ownership_history (
                            instance_id, cloud_account_id, resource_generation,
                            from_user_id, to_user_id, transition_type,
                            isolation_verified, actor_user_id, reason, valid_from, valid_to
                        )
                        VALUES ($1, $2, $3, $4, $5, 'clean_rebuild', true, $6, $7, $8, NULL)
                        "#,
                    )
                    .bind(new_inst_id.0)
                    .bind(cloud_account_id.0)
                    .bind(new_gen)
                    .bind(from_user_id.0)
                    .bind(input.target_user_id.0)
                    .bind(principal.user_id.0)
                    .bind(&input.reason)
                    .bind(transferred_at)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                }
            }
        }

        append_audit_tx(
            &mut tx,
            AuditTxParams {
                actor_user_id: Some(principal.user_id),
                beneficiary_user_id: Some(input.target_user_id),
                auth_identity_type: principal.identity_type,
                cloud_account_id: Some(cloud_account_id),
                region: Some(region),
                instance_id: Some(input.source_instance_id),
                resource_generation: Some(resource_generation),
                action: "transfer.ledger_split_committed",
                before_state: Some(json!({ "owner_user_id": from_user_id.0 })),
                after_state: Some(json!({
                    "owner_user_id": input.target_user_id.0,
                    "mode": transition_str,
                    "new_instance_id": input.new_instance_id.map(|id| id.0),
                    "transferred_at": transferred_at,
                })),
                request_id: input.request_id.as_deref(),
                outcome: "succeeded",
                error_code: None,
            },
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(TransferCompletionDbResult {
            source_instance_id: input.source_instance_id,
            new_instance_id: input.new_instance_id,
            from_user_id,
            to_user_id: input.target_user_id,
            mode: input.mode,
            transferred_at,
        })
    }

    pub async fn cancel_transfer_freeze_db(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
        reason: &str,
    ) -> CoreResult<()> {
        require_super_admin(principal)?;
        let mut tx = begin_rls_tx(&self.pool, principal).await?;

        let row = sqlx::query(
            r#"
            UPDATE instances
            SET lifecycle_state = 'active',
                version         = version + 1,
                updated_at      = now()
            WHERE id = $1
              AND deleted_at IS NULL
              AND lifecycle_state = 'transferring'
            RETURNING cloud_account_id, tenant_user_id, region, resource_generation
            "#,
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(row) = row else {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Instance is not currently frozen for ownership transfer",
            ));
        };

        let cloud_account_id = AccountId(row.try_get("cloud_account_id").map_err(map_db_err)?);
        let beneficiary_user_id = row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId);
        let region: String = row.try_get("region").map_err(map_db_err)?;
        let resource_generation: i64 = row.try_get("resource_generation").map_err(map_db_err)?;

        append_audit_tx(
            &mut tx,
            AuditTxParams {
                actor_user_id: Some(principal.user_id),
                beneficiary_user_id,
                auth_identity_type: principal.identity_type,
                cloud_account_id: Some(cloud_account_id),
                region: Some(region),
                instance_id: Some(instance_id),
                resource_generation: Some(resource_generation),
                action: "transfer.cancelled",
                before_state: Some(json!({ "lifecycle_state": "transferring" })),
                after_state: Some(json!({ "lifecycle_state": "active", "reason": reason })),
                request_id: None,
                outcome: "cancelled",
                error_code: None,
            },
        )
        .await?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    pub async fn assert_not_transfer_frozen_db(
        &self,
        principal: &AuthPrincipal,
        instance_id: InstanceId,
    ) -> CoreResult<()> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let state: Option<String> = sqlx::query_scalar(
            "SELECT lifecycle_state FROM instances WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(instance_id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let Some(state_str) = state else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "The requested resource was not found",
            ));
        };
        if state_str == "transferring" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "Instance is frozen during an active ownership transfer",
            ));
        }
        Ok(())
    }
}

fn require_super_admin(principal: &AuthPrincipal) -> CoreResult<()> {
    if principal.role.is_super_admin() {
        Ok(())
    } else {
        Err(CoreError::new(
            ErrorCode::Forbidden,
            "Super administrator role is required",
        ))
    }
}

async fn ensure_active_grant_for_claim_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: UserId,
    account_id: AccountId,
    region: &str,
    bundle_id: Option<&str>,
    blueprint_id: Option<&str>,
) -> CoreResult<()> {
    let row = sqlx::query(
        r#"
        SELECT id, tenant_user_id, cloud_account_id, allowed_actions,
               allowed_regions, allowed_bundles, allowed_blueprints,
               status, grant_version, expires_at
        FROM user_account_grants
        WHERE tenant_user_id = $1
          AND cloud_account_id = $2
        "#,
    )
    .bind(user_id.0)
    .bind(account_id.0)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Target user does not hold an account grant for this cloud account",
        ));
    };

    let grant = row_to_user_account_grant(&row)?;
    if grant.status != GrantStatus::Active || grant.expires_at.is_some_and(|e| e <= Utc::now()) {
        return Err(CoreError::new(
            ErrorCode::Forbidden,
            "Target user's account grant is revoked, frozen, or expired",
        ));
    }
    if let Some(regions) = &grant.allowed_regions {
        if !regions.iter().any(|r| r == region) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                format!("Target user's account grant does not allow region {region}"),
            ));
        }
    }
    if let (Some(bundles), Some(b)) = (&grant.allowed_bundles, bundle_id) {
        if !bundles.iter().any(|x| x == b) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                format!("Target user's account grant does not allow bundle {b}"),
            ));
        }
    }
    if let (Some(blueprints), Some(bp)) = (&grant.allowed_blueprints, blueprint_id) {
        if !blueprints.iter().any(|x| x == bp) {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                format!("Target user's account grant does not allow blueprint {bp}"),
            ));
        }
    }
    Ok(())
}

struct AuditTxParams<'a> {
    actor_user_id: Option<UserId>,
    beneficiary_user_id: Option<UserId>,
    auth_identity_type: AuthIdentityType,
    cloud_account_id: Option<AccountId>,
    region: Option<String>,
    instance_id: Option<InstanceId>,
    resource_generation: Option<i64>,
    action: &'a str,
    before_state: Option<serde_json::Value>,
    after_state: Option<serde_json::Value>,
    request_id: Option<&'a str>,
    outcome: &'a str,
    error_code: Option<&'a str>,
}

async fn append_audit_tx(
    tx: &mut Transaction<'_, Postgres>,
    params: AuditTxParams<'_>,
) -> CoreResult<()> {
    let identity_str = match params.auth_identity_type {
        AuthIdentityType::Session => "session",
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "system",
    };
    let entry_point_str = match params.auth_identity_type {
        AuthIdentityType::Session => "ui",
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "worker",
    };

    sqlx::query(
        r#"
        INSERT INTO audit_logs (
            actor_user_id, beneficiary_user_id, auth_identity_type, entry_point,
            cloud_account_id, region, instance_id, resource_generation,
            action, before_state, after_state, request_id, outcome, error_code
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
        "#,
    )
    .bind(params.actor_user_id.map(|u| u.0))
    .bind(params.beneficiary_user_id.map(|u| u.0))
    .bind(identity_str)
    .bind(entry_point_str)
    .bind(params.cloud_account_id.map(|a| a.0))
    .bind(params.region)
    .bind(params.instance_id.map(|i| i.0))
    .bind(params.resource_generation)
    .bind(params.action)
    .bind(params.before_state)
    .bind(params.after_state)
    .bind(params.request_id)
    .bind(params.outcome)
    .bind(params.error_code)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

fn row_to_user_account_grant(row: &sqlx::postgres::PgRow) -> CoreResult<UserAccountGrant> {
    Ok(UserAccountGrant {
        id: GrantId(row.try_get("id").map_err(map_db_err)?),
        tenant_user_id: UserId(row.try_get("tenant_user_id").map_err(map_db_err)?),
        cloud_account_id: AccountId(row.try_get("cloud_account_id").map_err(map_db_err)?),
        allowed_actions: row.try_get("allowed_actions").map_err(map_db_err)?,
        allowed_regions: row.try_get("allowed_regions").map_err(map_db_err)?,
        allowed_bundles: row.try_get("allowed_bundles").map_err(map_db_err)?,
        allowed_blueprints: row.try_get("allowed_blueprints").map_err(map_db_err)?,
        status: parse_grant_status(&row.try_get::<String, _>("status").map_err(map_db_err)?)?,
        grant_version: row.try_get("grant_version").map_err(map_db_err)?,
        expires_at: row.try_get("expires_at").map_err(map_db_err)?,
    })
}

fn row_to_account_grant_record(row: &sqlx::postgres::PgRow) -> CoreResult<AccountGrantRecord> {
    Ok(AccountGrantRecord {
        id: GrantId(row.try_get("id").map_err(map_db_err)?),
        account_id: AccountId(row.try_get("cloud_account_id").map_err(map_db_err)?),
        user_id: UserId(row.try_get("tenant_user_id").map_err(map_db_err)?),
        allowed_actions: row.try_get("allowed_actions").map_err(map_db_err)?,
        allowed_regions: row.try_get("allowed_regions").map_err(map_db_err)?,
        allowed_bundles: row.try_get("allowed_bundles").map_err(map_db_err)?,
        allowed_blueprints: row.try_get("allowed_blueprints").map_err(map_db_err)?,
        status: parse_grant_status(&row.try_get::<String, _>("status").map_err(map_db_err)?)?,
        grant_version: row.try_get("grant_version").map_err(map_db_err)?,
        expires_at: row.try_get("expires_at").map_err(map_db_err)?,
        granted_by_user_id: UserId(row.try_get("granted_by_user_id").map_err(map_db_err)?),
        revoked_by_user_id: row
            .try_get::<Option<Uuid>, _>("revoked_by_user_id")
            .map_err(map_db_err)?
            .map(UserId),
        revoked_at: row.try_get("revoked_at").map_err(map_db_err)?,
        created_at: row.try_get("created_at").map_err(map_db_err)?,
        updated_at: row.try_get("updated_at").map_err(map_db_err)?,
    })
}

fn row_to_instance_authz_record(row: &sqlx::postgres::PgRow) -> CoreResult<InstanceAuthzRecord> {
    let aws_raw: String = row.try_get("aws_account_id").map_err(map_db_err)?;
    let aws_account_id = AwsAccountId::parse(&aws_raw)
        .map_err(|msg| CoreError::new(ErrorCode::DatabaseError, msg))?;
    Ok(InstanceAuthzRecord {
        id: InstanceId(row.try_get("id").map_err(map_db_err)?),
        cloud_account_id: AccountId(row.try_get("cloud_account_id").map_err(map_db_err)?),
        tenant_user_id: row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId),
        aws_account_id,
        region: row.try_get("region").map_err(map_db_err)?,
        resource_generation: row.try_get("resource_generation").map_err(map_db_err)?,
        bundle_id: row.try_get("bundle_id").map_err(map_db_err)?,
        blueprint_id: row.try_get("blueprint_id").map_err(map_db_err)?,
        power_state: parse_power_state(
            &row.try_get::<String, _>("power_state")
                .map_err(map_db_err)?,
        )?,
        lifecycle_state: parse_lifecycle_state(
            &row.try_get::<String, _>("lifecycle_state")
                .map_err(map_db_err)?,
        )?,
        ownership_status: parse_ownership_status(
            &row.try_get::<String, _>("ownership_status")
                .map_err(map_db_err)?,
        )?,
        destroy_protected: row.try_get("destroy_protected").map_err(map_db_err)?,
        manual_lock: row.try_get("manual_lock").map_err(map_db_err)?,
        circuit_breaker_locked: row.try_get("circuit_breaker_locked").map_err(map_db_err)?,
        monitoring_excluded: row.try_get("monitoring_excluded").map_err(map_db_err)?,
        version: row.try_get("version").map_err(map_db_err)?,
    })
}

fn parse_role(raw: &str) -> CoreResult<Role> {
    match raw {
        "super_admin" => Ok(Role::SuperAdmin),
        "member" | "user" => Ok(Role::Member),
        "readonly" => Ok(Role::Readonly),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected role in database: {other}"),
        )),
    }
}

fn parse_user_status(raw: &str) -> CoreResult<UserStatus> {
    match raw {
        "active" => Ok(UserStatus::Active),
        "disabled" => Ok(UserStatus::Disabled),
        "expired" => Ok(UserStatus::Expired),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected user status in database: {other}"),
        )),
    }
}

fn parse_grant_status(raw: &str) -> CoreResult<GrantStatus> {
    match raw {
        "active" => Ok(GrantStatus::Active),
        "revoked" => Ok(GrantStatus::Revoked),
        "frozen" => Ok(GrantStatus::Frozen),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected grant status in database: {other}"),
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
            format!("unexpected lifecycle_state in database: {other}"),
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
            format!("unexpected ownership_status in database: {other}"),
        )),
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
            format!("unexpected power_state in database: {other}"),
        )),
    }
}

fn parse_platform(raw: &str) -> CoreResult<InstancePlatform> {
    match raw {
        "linux" => Ok(InstancePlatform::Linux),
        "windows" => Ok(InstancePlatform::Windows),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected platform in database: {other}"),
        )),
    }
}

fn parse_ip_address_type(raw: &str) -> CoreResult<IpAddressType> {
    match raw {
        "dualstack" => Ok(IpAddressType::Dualstack),
        "ipv4" => Ok(IpAddressType::Ipv4),
        "ipv6" => Ok(IpAddressType::Ipv6),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected ip_address_type in database: {other}"),
        )),
    }
}

fn parse_transition_type(raw: &str) -> CoreResult<OwnershipTransitionType> {
    match raw {
        "created" => Ok(OwnershipTransitionType::Created),
        "claimed" => Ok(OwnershipTransitionType::Claimed),
        "clean_rebuild" => Ok(OwnershipTransitionType::CleanRebuild),
        "in_place_retain" => Ok(OwnershipTransitionType::InPlaceRetain),
        "revoked_frozen" => Ok(OwnershipTransitionType::RevokedFrozen),
        "deleted_tombstone" => Ok(OwnershipTransitionType::DeletedTombstone),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected transition_type in database: {other}"),
        )),
    }
}

fn map_db_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(
                ErrorCode::Forbidden,
                "Row-level security policy denied access",
            );
        }
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(ErrorCode::ResourceConflict, "Database uniqueness conflict");
        }
    }
    CoreError::new(
        ErrorCode::DatabaseError,
        format!("database operation failed: {err}"),
    )
}

async fn check_idempotency_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_user_id: UserId,
    idem: &IdempotencyDbCheck<'_>,
) -> CoreResult<Option<(u16, serde_json::Value)>> {
    let row = sqlx::query(
        r#"
        SELECT request_digest, status, http_status, response_body, expires_at
        FROM idempotency_keys
        WHERE actor_user_id = $1
          AND action_type = $2
          AND idempotency_key = $3
        FOR UPDATE
        "#,
    )
    .bind(actor_user_id.0)
    .bind(idem.action_type)
    .bind(idem.key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Ok(None);
    };

    let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(map_db_err)?;
    if expires_at <= Utc::now() {
        return Ok(None);
    }

    let stored_digest: Vec<u8> = row.try_get("request_digest").map_err(map_db_err)?;
    if stored_digest.as_slice() != idem.request_digest {
        return Err(CoreError::new(
            ErrorCode::IdempotencyKeyConflict,
            "Idempotency-Key was already used with a different action or request parameters",
        ));
    }

    let status: String = row.try_get("status").map_err(map_db_err)?;
    let http_status: Option<i32> = row.try_get("http_status").map_err(map_db_err)?;
    let response_body: Option<serde_json::Value> =
        row.try_get("response_body").map_err(map_db_err)?;

    if status == "terminal" {
        if let (Some(code), Some(body)) = (http_status, response_body) {
            let code_u16 = u16::try_from(code).unwrap_or(200);
            return Ok(Some((code_u16, body)));
        }
    }

    Err(CoreError::new(
        ErrorCode::ResourceConflict,
        "A request with this Idempotency-Key is currently in progress",
    ))
}

async fn store_idempotency_terminal_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_user_id: UserId,
    idem: &IdempotencyDbCheck<'_>,
    http_status: u16,
    response_body: &serde_json::Value,
) -> CoreResult<()> {
    sqlx::query(
        r#"
        INSERT INTO idempotency_keys (
            actor_user_id, action_type, idempotency_key, request_digest,
            status, http_status, response_body, terminal_at, expires_at
        )
        VALUES ($1, $2, $3, $4, 'terminal', $5, $6, now(), now() + interval '24 hours')
        ON CONFLICT (actor_user_id, action_type, idempotency_key)
        DO UPDATE SET
            request_digest = EXCLUDED.request_digest,
            status         = 'terminal',
            http_status    = EXCLUDED.http_status,
            response_body  = EXCLUDED.response_body,
            terminal_at    = now(),
            expires_at     = now() + interval '24 hours'
        "#,
    )
    .bind(actor_user_id.0)
    .bind(idem.action_type)
    .bind(idem.key)
    .bind(idem.request_digest)
    .bind(i32::from(http_status))
    .bind(response_body)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;
    Ok(())
}

async fn verify_and_consume_confirmation_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor_user_id: UserId,
    conf: &ConfirmationCheckInput<'_>,
) -> CoreResult<()> {
    let existing = sqlx::query(
        r#"
        SELECT id, user_id, action_type, target_scope_digest, params_digest, expires_at, consumed_at
        FROM reauth_confirmations
        WHERE token_hash = $1
        FOR UPDATE
        "#,
    )
    .bind(conf.token_hash)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let Some(row) = existing else {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "Confirmation token is invalid or not found",
        ));
    };

    let row_user_id = UserId(row.try_get("user_id").map_err(map_db_err)?);
    let row_action: String = row.try_get("action_type").map_err(map_db_err)?;
    let row_scope: Vec<u8> = row.try_get("target_scope_digest").map_err(map_db_err)?;
    let row_params: Vec<u8> = row.try_get("params_digest").map_err(map_db_err)?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(map_db_err)?;
    let consumed_at: Option<DateTime<Utc>> = row.try_get("consumed_at").map_err(map_db_err)?;

    if row_user_id != actor_user_id {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "Confirmation token does not belong to current principal",
        ));
    }
    if consumed_at.is_some() {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "Confirmation token has already been consumed",
        ));
    }
    if expires_at <= Utc::now() {
        return Err(CoreError::new(
            ErrorCode::ConfirmationExpired,
            "Confirmation token has expired",
        ));
    }
    if row_action != conf.action_type
        || row_scope.as_slice() != conf.target_scope_digest
        || row_params.as_slice() != conf.params_digest
    {
        return Err(CoreError::new(
            ErrorCode::ConfirmationMismatch,
            "Confirmation token does not match action, target, or request parameters",
        ));
    }

    let conf_id: Uuid = row.try_get("id").map_err(map_db_err)?;
    let updated = sqlx::query(
        r#"
        UPDATE reauth_confirmations
        SET consumed_at = now()
        WHERE id = $1
          AND consumed_at IS NULL
          AND expires_at > now()
        "#,
    )
    .bind(conf_id)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;

    if updated.rows_affected() != 1 {
        return Err(CoreError::new(
            ErrorCode::ConfirmationExpired,
            "Confirmation token could not be consumed",
        ));
    }
    Ok(())
}

struct BindTrafficRuleArgs<'a> {
    rule_id: Uuid,
    instance_id: InstanceId,
    owner_user_id: UserId,
    account_id: AccountId,
    inst_region: &'a str,
    inst_eq_group: Option<&'a str>,
    actor_user_id: UserId,
}

async fn bind_traffic_rule_on_claim_tx(
    tx: &mut Transaction<'_, Postgres>,
    args: &BindTrafficRuleArgs<'_>,
) -> CoreResult<()> {
    let BindTrafficRuleArgs {
        rule_id,
        instance_id,
        owner_user_id,
        account_id,
        inst_region,
        inst_eq_group,
        actor_user_id,
    } = *args;
    let row = sqlx::query(
        r#"
        SELECT id, scope_type, tenant_user_id, cloud_account_id, instance_id, region,
               equivalence_group_key, control_limit_bytes, admin_ceiling_bytes, reserve_bytes,
               accelerate_collection, block_create_on_exceed, max_affected_instances,
               selection_order, countdown_minutes, snapshot_before_destroy,
               post_stop_destroy_delay_sec, consecutive_required, stale_after_seconds, enabled
        FROM traffic_rules
        WHERE id = $1
        "#,
    )
    .bind(rule_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let Some(row) = row else {
        return Err(CoreError::new(
            ErrorCode::NotFound,
            "Referenced traffic_rule_id was not found",
        ));
    };

    let enabled: bool = row.try_get("enabled").map_err(map_db_err)?;
    if !enabled {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Referenced traffic_rule_id is disabled",
        )
        .with_detail("traffic_rule_id", "traffic rule is disabled"));
    }

    let scope_type: String = row.try_get("scope_type").map_err(map_db_err)?;
    let rule_user_id: Option<Uuid> = row.try_get("tenant_user_id").map_err(map_db_err)?;
    let rule_acc_id: Option<Uuid> = row.try_get("cloud_account_id").map_err(map_db_err)?;
    let rule_inst_id: Option<Uuid> = row.try_get("instance_id").map_err(map_db_err)?;
    let rule_region: Option<String> = row.try_get("region").map_err(map_db_err)?;
    let rule_eq_group: Option<String> = row.try_get("equivalence_group_key").map_err(map_db_err)?;

    if let Some(acc) = rule_acc_id {
        if acc != account_id.0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "traffic_rule_id belongs to a different cloud account",
            )
            .with_detail("traffic_rule_id", "cloud_account_id mismatch"));
        }
    }
    if let Some(uid) = rule_user_id {
        if uid != owner_user_id.0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "traffic_rule_id belongs to a different user",
            )
            .with_detail("traffic_rule_id", "tenant_user_id mismatch"));
        }
    }

    match scope_type.as_str() {
        "instance" => {
            if rule_inst_id != Some(instance_id.0) {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    "Instance-scoped traffic_rule_id is already bound to a different instance",
                ));
            }
        }
        "shared_pool" => {
            if rule_region.as_deref() != Some(inst_region) {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "Shared-pool traffic_rule_id region does not match resource region",
                )
                .with_detail("traffic_rule_id", "region mismatch"));
            }
            if let (Some(req_eq), Some(inst_eq)) = (rule_eq_group.as_deref(), inst_eq_group) {
                if req_eq != inst_eq {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "Shared-pool traffic_rule_id equivalence group does not match instance",
                    )
                    .with_detail("traffic_rule_id", "equivalence_group_key mismatch"));
                }
            }
            sqlx::query(
                "UPDATE traffic_rules SET excluded_instance_ids = array_remove(excluded_instance_ids, $2), updated_at = now() WHERE id = $1",
            )
            .bind(rule_id)
            .bind(instance_id.0)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;
        }
        "user" => {
            let control_limit_bytes: Option<i64> =
                row.try_get("control_limit_bytes").map_err(map_db_err)?;
            let admin_ceiling_bytes: Option<i64> =
                row.try_get("admin_ceiling_bytes").map_err(map_db_err)?;
            let reserve_bytes: i64 = row.try_get("reserve_bytes").map_err(map_db_err)?;
            let accelerate_collection: bool =
                row.try_get("accelerate_collection").map_err(map_db_err)?;
            let block_create_on_exceed: bool =
                row.try_get("block_create_on_exceed").map_err(map_db_err)?;
            let countdown_minutes: i32 = row.try_get("countdown_minutes").map_err(map_db_err)?;
            let snapshot_before_destroy: bool =
                row.try_get("snapshot_before_destroy").map_err(map_db_err)?;
            let post_stop_destroy_delay_sec: Option<i32> = row
                .try_get("post_stop_destroy_delay_sec")
                .map_err(map_db_err)?;
            let consecutive_required: i16 =
                row.try_get("consecutive_required").map_err(map_db_err)?;
            let stale_after_seconds: i32 =
                row.try_get("stale_after_seconds").map_err(map_db_err)?;

            let new_rule_id = Uuid::new_v4();
            sqlx::query(
                r#"
                INSERT INTO traffic_rules (
                    id, scope_type, tenant_user_id, cloud_account_id, instance_id, region,
                    equivalence_group_key, control_limit_bytes, admin_ceiling_bytes, reserve_bytes,
                    accelerate_collection, block_create_on_exceed, countdown_minutes,
                    snapshot_before_destroy, post_stop_destroy_delay_sec, consecutive_required,
                    stale_after_seconds, enabled, updated_by_user_id
                )
                VALUES ($1, 'instance', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, true, $17)
                "#,
            )
            .bind(new_rule_id)
            .bind(owner_user_id.0)
            .bind(account_id.0)
            .bind(instance_id.0)
            .bind(inst_region)
            .bind(inst_eq_group)
            .bind(control_limit_bytes)
            .bind(admin_ceiling_bytes)
            .bind(reserve_bytes)
            .bind(accelerate_collection)
            .bind(block_create_on_exceed)
            .bind(countdown_minutes)
            .bind(snapshot_before_destroy)
            .bind(post_stop_destroy_delay_sec)
            .bind(consecutive_required)
            .bind(stale_after_seconds)
            .bind(actor_user_id.0)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

            sqlx::query(
                r#"
                INSERT INTO traffic_rule_tiers (
                    traffic_rule_id, tier_order, threshold_kind, threshold_value, action_mode, enabled
                )
                SELECT $2, tier_order, threshold_kind, threshold_value, action_mode, enabled
                FROM traffic_rule_tiers
                WHERE traffic_rule_id = $1
                "#,
            )
            .bind(rule_id)
            .bind(new_rule_id)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;
        }
        other => {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("Unsupported traffic rule scope_type: {other}"),
            ));
        }
    }

    Ok(())
}

fn claimed_record_to_summary_json(r: &ClaimedResourceRecord) -> serde_json::Value {
    let mut active_lock_types = Vec::new();
    if r.protection_locked {
        active_lock_types.push("protection");
    }
    let platform = match r.platform {
        Some(InstancePlatform::Windows) => "windows",
        _ => "linux",
    };
    let ip_address_type = match r.ip_address_type {
        Some(IpAddressType::Ipv4) => "ipv4",
        Some(IpAddressType::Ipv6) => "ipv6",
        _ => "dualstack",
    };
    serde_json::json!({
        "id": r.resource_id.to_string(),
        "generation": r.generation,
        "account_id": r.account_id.0.to_string(),
        "account_alias": r.account_alias,
        "owner_user_id": r.owner_user_id.0.to_string(),
        "owner_username": r.owner_username,
        "region": r.region,
        "availability_zone": r.availability_zone,
        "cloud_name": r.cloud_name,
        "cloud_arn": r.cloud_arn,
        "alias": r.alias,
        "platform": platform,
        "blueprint_id": r.blueprint_id.clone().unwrap_or_default(),
        "bundle_id": r.bundle_id.clone().unwrap_or_default(),
        "state": r.state,
        "public_ipv4": r.public_ipv4,
        "private_ipv4": r.private_ipv4,
        "ipv6_addresses": r.ipv6_addresses,
        "ip_address_type": ip_address_type,
        "is_static_ip": r.is_static_ip,
        "protection_locked": r.protection_locked,
        "auto_destroy_authorized": r.auto_destroy_authorized,
        "active_lock_types": active_lock_types,
        "monitored": r.monitored,
        "last_synced_at": r.last_synced_at,
    })
}

struct InPlaceRetainTxArgs<'a> {
    instance_id: InstanceId,
    cloud_account_id: AccountId,
    resource_generation: i64,
    from_user_id: UserId,
    to_user_id: UserId,
    actor_user_id: UserId,
    reason: &'a str,
    transferred_at: DateTime<Utc>,
}

async fn in_place_retain_transfer_tx(
    tx: &mut Transaction<'_, Postgres>,
    args: InPlaceRetainTxArgs<'_>,
) -> CoreResult<()> {
    let active_dns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM dns_bindings WHERE instance_id = $1 AND deleted_at IS NULL AND status <> 'withdrawn'",
    )
    .bind(args.instance_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_db_err)?;
    if active_dns > 0 {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "Cannot complete in-place transfer while active DNS bindings exist",
        ));
    }

    let attached_ips: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM static_ips WHERE attached_instance_id = $1 AND deleted_at IS NULL",
    )
    .bind(args.instance_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_db_err)?;
    if attached_ips > 0 {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "Cannot complete in-place transfer while static IPs are attached",
        ));
    }

    let attached_disks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM attached_disks WHERE attached_instance_id = $1 AND deleted_at IS NULL",
    )
    .bind(args.instance_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_db_err)?;
    if attached_disks > 0 {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "Cannot complete in-place transfer while disks are attached",
        ));
    }

    let active_countdowns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM destruction_countdowns WHERE instance_id = $1 AND status NOT IN ('completed', 'cancelled')",
    )
    .bind(args.instance_id.0)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_db_err)?;
    if active_countdowns > 0 {
        return Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "Cannot complete in-place transfer while a destruction countdown is active",
        ));
    }

    let breaker_rows = sqlx::query(
        r#"
        SELECT id, scope_type, billing_period_month, lock_status, consecutive_confirmations,
               last_confirmed_bucket_end, evidence_sealed, tripped_at, released_at,
               released_by_user_id, release_reason, version
        FROM circuit_breaker_locks
        WHERE instance_id = $1
          AND tenant_user_id = $2
          AND lock_status IN ('active', 're_stopping', 'controlled_start_pending', 'controlled_start_monitoring')
        "#,
    )
    .bind(args.instance_id.0)
    .bind(args.from_user_id.0)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let maint_rows = sqlx::query(
        r#"
        SELECT id, lock_type, reason, expires_at, released_at, created_by
        FROM maintenance_locks
        WHERE instance_id = $1
          AND tenant_user_id = $2
          AND lock_type = 'maintenance'
          AND released_at IS NULL
        "#,
    )
    .bind(args.instance_id.0)
    .bind(args.from_user_id.0)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let fw_rows = sqlx::query(
        r#"
        SELECT id, protocol, from_port, to_port, cidrs, cidr_list_aliases, rule_source, sync_state
        FROM firewall_rules
        WHERE instance_id = $1
          AND tenant_user_id = $2
        "#,
    )
    .bind(args.instance_id.0)
    .bind(args.from_user_id.0)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let traffic_rows = sqlx::query(
        r#"
        SELECT id, region, equivalence_group_key, control_limit_bytes, admin_ceiling_bytes,
               reserve_bytes, accelerate_collection, block_create_on_exceed,
               max_affected_instances, selection_order, excluded_instance_ids,
               countdown_minutes, snapshot_before_destroy, post_stop_destroy_delay_sec,
               consecutive_required, stale_after_seconds, enabled, policy_version,
               updated_by_user_id
        FROM traffic_rules
        WHERE instance_id = $1
          AND tenant_user_id = $2
          AND scope_type = 'instance'
          AND admin_ceiling_bytes IS NOT NULL
        "#,
    )
    .bind(args.instance_id.0)
    .bind(args.from_user_id.0)
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let mut traffic_tiers_by_rule: Vec<(Uuid, Vec<sqlx::postgres::PgRow>)> = Vec::new();
    for tr in &traffic_rows {
        let tr_id: Uuid = tr.try_get("id").map_err(map_db_err)?;
        let tiers = sqlx::query(
            r#"
            SELECT id, tier_order, threshold_kind, threshold_value, action_mode, enabled
            FROM traffic_rule_tiers
            WHERE traffic_rule_id = $1
            ORDER BY tier_order ASC
            "#,
        )
        .bind(tr_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(map_db_err)?;
        traffic_tiers_by_rule.push((tr_id, tiers));
    }

    sqlx::query(
        "UPDATE static_ips SET attached_instance_id = NULL WHERE attached_instance_id = $1 AND tenant_user_id = $2",
    )
    .bind(args.instance_id.0)
    .bind(args.from_user_id.0)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;

    sqlx::query(
        "UPDATE attached_disks SET attached_instance_id = NULL WHERE attached_instance_id = $1 AND tenant_user_id = $2",
    )
    .bind(args.instance_id.0)
    .bind(args.from_user_id.0)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;

    sqlx::query(
        "UPDATE snapshots SET source_instance_id = NULL, source_resource_generation = NULL WHERE source_instance_id = $1 AND tenant_user_id = $2",
    )
    .bind(args.instance_id.0)
    .bind(args.from_user_id.0)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;

    for delete_sql in [
        "DELETE FROM dns_bindings WHERE instance_id = $1 AND tenant_user_id = $2 AND (status = 'withdrawn' OR deleted_at IS NOT NULL)",
        "DELETE FROM windows_rdp_credentials WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM firewall_rules WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM snapshot_policies WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM traffic_pool_auto_destroy_grants WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM traffic_rules WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM circuit_breaker_locks WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM maintenance_locks WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM destruction_countdowns WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM automation_schedules WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM ip_rotation_policies WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM ip_rotation_batch_items WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM ip_rotation_runs WHERE instance_id = $1 AND tenant_user_id = $2",
        "DELETE FROM instance_ip_history WHERE instance_id = $1 AND tenant_user_id = $2",
    ] {
        sqlx::query(delete_sql)
            .bind(args.instance_id.0)
            .bind(args.from_user_id.0)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;
    }

    let has_maint_lock = !maint_rows.is_empty();
    sqlx::query(
        r#"
        UPDATE instances
        SET tenant_user_id          = $2,
            ownership_status        = 'assigned',
            lifecycle_state         = 'active',
            destroy_protected       = true,
            auto_destroy_authorized = false,
            manual_lock             = CASE WHEN $4 THEN manual_lock ELSE false END,
            manual_lock_reason      = CASE WHEN $4 THEN manual_lock_reason ELSE NULL END,
            manual_lock_expires_at  = CASE WHEN $4 THEN manual_lock_expires_at ELSE NULL END,
            version                 = version + 1,
            updated_at              = $3
        WHERE id = $1
        "#,
    )
    .bind(args.instance_id.0)
    .bind(args.to_user_id.0)
    .bind(args.transferred_at)
    .bind(has_maint_lock)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;

    for row in breaker_rows {
        let id: Uuid = row.try_get("id").map_err(map_db_err)?;
        let scope_type: String = row.try_get("scope_type").map_err(map_db_err)?;
        let billing_period_month: chrono::NaiveDate =
            row.try_get("billing_period_month").map_err(map_db_err)?;
        let lock_status: String = row.try_get("lock_status").map_err(map_db_err)?;
        let consecutive_confirmations: i16 = row
            .try_get("consecutive_confirmations")
            .map_err(map_db_err)?;
        let last_confirmed_bucket_end: Option<DateTime<Utc>> = row
            .try_get("last_confirmed_bucket_end")
            .map_err(map_db_err)?;
        let evidence_sealed: serde_json::Value =
            row.try_get("evidence_sealed").map_err(map_db_err)?;
        let tripped_at: Option<DateTime<Utc>> = row.try_get("tripped_at").map_err(map_db_err)?;
        let released_at: Option<DateTime<Utc>> = row.try_get("released_at").map_err(map_db_err)?;
        let released_by_user_id: Option<Uuid> =
            row.try_get("released_by_user_id").map_err(map_db_err)?;
        let release_reason: Option<String> = row.try_get("release_reason").map_err(map_db_err)?;
        let version: i64 = row.try_get("version").map_err(map_db_err)?;

        sqlx::query(
            r#"
            INSERT INTO circuit_breaker_locks (
                id, scope_type, instance_id, tenant_user_id, cloud_account_id,
                resource_generation, billing_period_month, lock_status,
                consecutive_confirmations, last_confirmed_bucket_end, evidence_sealed,
                tripped_at, released_at, released_by_user_id, release_reason, version
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
            "#,
        )
        .bind(id)
        .bind(scope_type)
        .bind(args.instance_id.0)
        .bind(args.to_user_id.0)
        .bind(args.cloud_account_id.0)
        .bind(args.resource_generation)
        .bind(billing_period_month)
        .bind(lock_status)
        .bind(consecutive_confirmations)
        .bind(last_confirmed_bucket_end)
        .bind(evidence_sealed)
        .bind(tripped_at)
        .bind(released_at)
        .bind(released_by_user_id)
        .bind(release_reason)
        .bind(version)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;
    }

    for row in maint_rows {
        let id: Uuid = row.try_get("id").map_err(map_db_err)?;
        let lock_type: String = row.try_get("lock_type").map_err(map_db_err)?;
        let reason: String = row.try_get("reason").map_err(map_db_err)?;
        let expires_at: Option<DateTime<Utc>> = row.try_get("expires_at").map_err(map_db_err)?;
        let released_at: Option<DateTime<Utc>> = row.try_get("released_at").map_err(map_db_err)?;
        let created_by: Uuid = row.try_get("created_by").map_err(map_db_err)?;

        sqlx::query(
            r#"
            INSERT INTO maintenance_locks (
                id, tenant_user_id, cloud_account_id, instance_id, lock_type,
                reason, expires_at, released_at, created_by
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind(id)
        .bind(args.to_user_id.0)
        .bind(args.cloud_account_id.0)
        .bind(args.instance_id.0)
        .bind(lock_type)
        .bind(reason)
        .bind(expires_at)
        .bind(released_at)
        .bind(created_by)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;
    }

    for row in fw_rows {
        let id: Uuid = row.try_get("id").map_err(map_db_err)?;
        let protocol: String = row.try_get("protocol").map_err(map_db_err)?;
        let from_port: i32 = row.try_get("from_port").map_err(map_db_err)?;
        let to_port: i32 = row.try_get("to_port").map_err(map_db_err)?;
        let cidrs: Vec<String> = row.try_get("cidrs").map_err(map_db_err)?;
        let cidr_list_aliases: Vec<String> =
            row.try_get("cidr_list_aliases").map_err(map_db_err)?;
        let rule_source: String = row.try_get("rule_source").map_err(map_db_err)?;
        let sync_state: String = row.try_get("sync_state").map_err(map_db_err)?;

        sqlx::query(
            r#"
            INSERT INTO firewall_rules (
                id, instance_id, tenant_user_id, cloud_account_id, protocol,
                from_port, to_port, cidrs, cidr_list_aliases, rule_source, sync_state
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            "#,
        )
        .bind(id)
        .bind(args.instance_id.0)
        .bind(args.to_user_id.0)
        .bind(args.cloud_account_id.0)
        .bind(protocol)
        .bind(from_port)
        .bind(to_port)
        .bind(cidrs)
        .bind(cidr_list_aliases)
        .bind(rule_source)
        .bind(sync_state)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;
    }

    for row in traffic_rows {
        let id: Uuid = row.try_get("id").map_err(map_db_err)?;
        let region: Option<String> = row.try_get("region").map_err(map_db_err)?;
        let equivalence_group_key: Option<String> =
            row.try_get("equivalence_group_key").map_err(map_db_err)?;
        let control_limit_bytes: Option<i64> =
            row.try_get("control_limit_bytes").map_err(map_db_err)?;
        let admin_ceiling_bytes: Option<i64> =
            row.try_get("admin_ceiling_bytes").map_err(map_db_err)?;
        let reserve_bytes: i64 = row.try_get("reserve_bytes").map_err(map_db_err)?;
        let accelerate_collection: bool =
            row.try_get("accelerate_collection").map_err(map_db_err)?;
        let block_create_on_exceed: bool =
            row.try_get("block_create_on_exceed").map_err(map_db_err)?;
        let max_affected_instances: Option<i32> =
            row.try_get("max_affected_instances").map_err(map_db_err)?;
        let selection_order: Option<String> = row.try_get("selection_order").map_err(map_db_err)?;
        let excluded_instance_ids: Vec<Uuid> =
            row.try_get("excluded_instance_ids").map_err(map_db_err)?;
        let countdown_minutes: i32 = row.try_get("countdown_minutes").map_err(map_db_err)?;
        let snapshot_before_destroy: bool =
            row.try_get("snapshot_before_destroy").map_err(map_db_err)?;
        let post_stop_destroy_delay_sec: Option<i32> = row
            .try_get("post_stop_destroy_delay_sec")
            .map_err(map_db_err)?;
        let consecutive_required: i16 = row.try_get("consecutive_required").map_err(map_db_err)?;
        let stale_after_seconds: i32 = row.try_get("stale_after_seconds").map_err(map_db_err)?;
        let enabled: bool = row.try_get("enabled").map_err(map_db_err)?;
        let policy_version: i64 = row.try_get("policy_version").map_err(map_db_err)?;
        let updated_by_user_id: Option<Uuid> =
            row.try_get("updated_by_user_id").map_err(map_db_err)?;

        sqlx::query(
            r#"
            INSERT INTO traffic_rules (
                id, scope_type, tenant_user_id, cloud_account_id, instance_id, region,
                equivalence_group_key, control_limit_bytes, admin_ceiling_bytes, reserve_bytes,
                accelerate_collection, block_create_on_exceed, max_affected_instances,
                selection_order, excluded_instance_ids, countdown_minutes,
                snapshot_before_destroy, post_stop_destroy_delay_sec, consecutive_required,
                stale_after_seconds, enabled, policy_version, updated_by_user_id
            )
            VALUES ($1, 'instance', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
            "#,
        )
        .bind(id)
        .bind(args.to_user_id.0)
        .bind(args.cloud_account_id.0)
        .bind(args.instance_id.0)
        .bind(region)
        .bind(equivalence_group_key)
        .bind(control_limit_bytes)
        .bind(admin_ceiling_bytes)
        .bind(reserve_bytes)
        .bind(accelerate_collection)
        .bind(block_create_on_exceed)
        .bind(max_affected_instances)
        .bind(selection_order)
        .bind(excluded_instance_ids)
        .bind(countdown_minutes)
        .bind(snapshot_before_destroy)
        .bind(post_stop_destroy_delay_sec)
        .bind(consecutive_required)
        .bind(stale_after_seconds)
        .bind(enabled)
        .bind(policy_version)
        .bind(updated_by_user_id)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;
    }

    for (rule_id, tiers) in traffic_tiers_by_rule {
        for tier in tiers {
            let tid: Uuid = tier.try_get("id").map_err(map_db_err)?;
            let tier_order: i16 = tier.try_get("tier_order").map_err(map_db_err)?;
            let threshold_kind: String = tier.try_get("threshold_kind").map_err(map_db_err)?;
            let threshold_value: i64 = tier.try_get("threshold_value").map_err(map_db_err)?;
            let action_mode: String = tier.try_get("action_mode").map_err(map_db_err)?;
            let enabled: bool = tier.try_get("enabled").map_err(map_db_err)?;

            sqlx::query(
                r#"
                INSERT INTO traffic_rule_tiers (
                    id, traffic_rule_id, tier_order, threshold_kind, threshold_value, action_mode, enabled
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                "#,
            )
            .bind(tid)
            .bind(rule_id)
            .bind(tier_order)
            .bind(threshold_kind)
            .bind(threshold_value)
            .bind(action_mode)
            .bind(enabled)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;
        }
    }

    sqlx::query(
        r#"
        INSERT INTO instance_ownership_history (
            instance_id, cloud_account_id, resource_generation,
            from_user_id, to_user_id, transition_type,
            isolation_verified, actor_user_id, reason, valid_from, valid_to
        )
        VALUES ($1, $2, $3, $4, $5, 'in_place_retain', true, $6, $7, $8, NULL)
        "#,
    )
    .bind(args.instance_id.0)
    .bind(args.cloud_account_id.0)
    .bind(args.resource_generation)
    .bind(args.from_user_id.0)
    .bind(args.to_user_id.0)
    .bind(args.actor_user_id.0)
    .bind(args.reason)
    .bind(args.transferred_at)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;

    Ok(())
}
