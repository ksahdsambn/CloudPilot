//! Task C08: Egress CIDR allowlist & transactional notification outbox repository.

use crate::db::{begin_rls_tx, begin_worker_tx};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AuditEntryPoint, AuthIdentityType, AuthPrincipal, CoreError, CoreResult, ErrorCode,
    NotificationChannelId, NotificationOutboxId, NotificationOutboxStatus, NotificationSeverity,
    UserId,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

pub const ALLOWED_ALLOWLIST_PURPOSES: &[&str] = &[
    "notification_webhook",
    "notification_bark",
    "notification_smtp",
    "dns_webhook",
    "all",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAllowlistRow {
    pub id: Uuid,
    pub cidr: IpNet,
    pub purpose: String,
    pub description: String,
    pub created_by_user_id: UserId,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewEgressAllowlistEntry {
    pub cidr: IpNet,
    pub purpose: String,
    pub description: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnqueueOutboxInput {
    pub tenant_user_id: Option<UserId>,
    pub channel_id: NotificationChannelId,
    pub event_id: Uuid,
    pub event_type: String,
    pub severity: NotificationSeverity,
    pub dedupe_key: Option<String>,
    pub payload_redacted: Value,
    pub max_attempts: i32,
    pub next_attempt_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NotificationOutboxRow {
    pub id: NotificationOutboxId,
    pub tenant_user_id: Option<UserId>,
    pub channel_id: NotificationChannelId,
    pub event_id: Uuid,
    pub event_type: String,
    pub severity: NotificationSeverity,
    pub dedupe_key: String,
    pub payload_redacted: Value,
    pub status: NotificationOutboxStatus,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub provider_receipt_id: Option<String>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub sent_at: Option<DateTime<Utc>>,
}

impl NotificationOutboxRow {
    /// Timestamp when the provider accepted/delivered the notification.
    #[must_use]
    pub const fn accepted_at(&self) -> Option<DateTime<Utc>> {
        match self.status {
            NotificationOutboxStatus::Accepted | NotificationOutboxStatus::Delivered => {
                self.sent_at
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct OutboxEnqueueOutcome {
    pub row: NotificationOutboxRow,
    pub deduplicated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum IdempotencyLookup {
    Proceed,
    Replay {
        http_status: u16,
        response_body: Value,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct TerminalIdempotencyRecord<'a> {
    pub actor_user_id: UserId,
    pub action_type: &'a str,
    pub idempotency_key: &'a str,
    pub request_digest: &'a [u8],
    pub http_status: u16,
    pub response_body: &'a Value,
    pub now: DateTime<Utc>,
}

/// Deterministic `(event_id, channel_id)` dedupe key for `notification_outbox`.
#[must_use]
pub fn canonical_event_channel_dedupe_key(
    event_id: Uuid,
    channel_id: NotificationChannelId,
) -> String {
    format!("evt:{event_id}:ch:{}", channel_id.0)
}

/// Parse and validate a raw CIDR string + purpose + description for `egress_allowlist_cidrs`.
pub fn parse_and_validate_allowlist_entry(
    raw_cidr: &str,
    purpose: &str,
    description: &str,
) -> CoreResult<NewEgressAllowlistEntry> {
    let trimmed = raw_cidr.trim();
    let cidr: IpNet = trimmed.parse().map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid CIDR notation: '{trimmed}'"),
        )
        .with_detail("allowed_cidrs", format!("invalid CIDR '{trimmed}'"))
    })?;
    let entry = NewEgressAllowlistEntry {
        cidr,
        purpose: purpose.trim().to_string(),
        description: description.trim().to_string(),
    };
    validate_allowlist_cidr_entry(&entry)?;
    Ok(entry)
}

/// Validate a CIDR entry for storage in `egress_allowlist_cidrs`.
/// Rejects `/0`, host bits set, and any overlap with cloud metadata, link-local,
/// loopback, unspecified, multicast, broadcast, or IPv4-mapped ranges.
pub fn validate_allowlist_cidr_entry(entry: &NewEgressAllowlistEntry) -> CoreResult<()> {
    if !ALLOWED_ALLOWLIST_PURPOSES.contains(&entry.purpose.as_str()) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid egress allowlist purpose: '{}'", entry.purpose),
        ));
    }
    if entry.description.len() > 500 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "allowlist description must be <= 500 characters",
        ));
    }
    let cidr = entry.cidr;
    if cidr.prefix_len() == 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "allowlist CIDR must not be /0",
        ));
    }
    if cidr != cidr.trunc() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("CIDR '{cidr}' has host bits set to the right of prefix mask"),
        ));
    }
    match cidr {
        IpNet::V4(net) => {
            let blocked: &[(&str, Ipv4Net)] = &[
                (
                    "cloud metadata 169.254.169.254",
                    Ipv4Net::new(Ipv4Addr::new(169, 254, 169, 254), 32).expect("valid"),
                ),
                (
                    "AWS ECS metadata 169.254.170.2",
                    Ipv4Net::new(Ipv4Addr::new(169, 254, 170, 2), 32).expect("valid"),
                ),
                (
                    "link-local 169.254.0.0/16",
                    Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16).expect("valid"),
                ),
                (
                    "loopback 127.0.0.0/8",
                    Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 0), 8).expect("valid"),
                ),
                (
                    "unspecified 0.0.0.0/8",
                    Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 8).expect("valid"),
                ),
                (
                    "multicast 224.0.0.0/4",
                    Ipv4Net::new(Ipv4Addr::new(224, 0, 0, 0), 4).expect("valid"),
                ),
                (
                    "broadcast 255.255.255.255/32",
                    Ipv4Net::new(Ipv4Addr::new(255, 255, 255, 255), 32).expect("valid"),
                ),
            ];
            for (label, b) in blocked {
                if net.contains(b) || b.contains(&net) {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!("allowlist CIDR '{net}' overlaps unconditionally blocked {label}"),
                    ));
                }
            }
        }
        IpNet::V6(net) => {
            let blocked: &[(&str, Ipv6Net)] = &[
                (
                    "cloud metadata fd00:ec2::254",
                    Ipv6Net::new("fd00:ec2::254".parse().expect("valid"), 128).expect("valid"),
                ),
                (
                    "link-local fe80::/10",
                    Ipv6Net::new("fe80::".parse().expect("valid"), 10).expect("valid"),
                ),
                (
                    "loopback ::1/128",
                    Ipv6Net::new(Ipv6Addr::LOCALHOST, 128).expect("valid"),
                ),
                (
                    "unspecified ::/128",
                    Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 128).expect("valid"),
                ),
                (
                    "multicast ff00::/8",
                    Ipv6Net::new("ff00::".parse().expect("valid"), 8).expect("valid"),
                ),
                (
                    "IPv4-mapped ::ffff:0:0/96",
                    Ipv6Net::new("::ffff:0:0".parse().expect("valid"), 96).expect("valid"),
                ),
            ];
            for (label, b) in blocked {
                if net.contains(b) || b.contains(&net) {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!("allowlist CIDR '{net}' overlaps unconditionally blocked {label}"),
                    ));
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct C08Repo {
    pool: sqlx::PgPool,
}

impl C08Repo {
    #[must_use]
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    #[must_use]
    pub fn pool(&self) -> &sqlx::PgPool {
        &self.pool
    }

    /// List all configured egress allowlist CIDRs (`super_admin` via forced RLS).
    pub async fn list_allowlist(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<Vec<EgressAllowlistRow>> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may inspect the egress allowlist",
            ));
        }
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rows = query_allowlist_in_tx(&mut tx).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rows)
    }

    /// List configured egress allowlist CIDRs from a system worker context (`cp_system`).
    pub async fn list_allowlist_for_worker(&self) -> CoreResult<Vec<EgressAllowlistRow>> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        let rows = query_allowlist_in_tx(&mut tx).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(rows)
    }

    /// Atomically replace the entire egress allowlist (`PUT /api/v1/system/egress-allowlist`),
    /// optionally checking & recording a DB idempotency key in the same transaction.
    pub async fn replace_allowlist(
        &self,
        principal: &AuthPrincipal,
        entries: &[NewEgressAllowlistEntry],
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<Vec<EgressAllowlistRow>> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may update the egress allowlist",
            ));
        }
        for entry in entries {
            validate_allowlist_cidr_entry(entry)?;
        }

        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let updated =
            Self::replace_allowlist_in_tx(&mut tx, principal, entries, request_id, source_ip)
                .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(updated)
    }

    /// Transactional helper for `replace_allowlist` (usable with DB idempotency check in the same TX).
    pub async fn replace_allowlist_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        entries: &[NewEgressAllowlistEntry],
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<Vec<EgressAllowlistRow>> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may update the egress allowlist",
            ));
        }
        for entry in entries {
            validate_allowlist_cidr_entry(entry)?;
        }

        let before = query_allowlist_in_tx(tx).await?;
        sqlx::query("DELETE FROM egress_allowlist_cidrs")
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;

        for entry in entries {
            sqlx::query(
                "INSERT INTO egress_allowlist_cidrs (cidr, purpose, description, created_by_user_id)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (cidr) DO UPDATE
                 SET purpose = EXCLUDED.purpose,
                     description = EXCLUDED.description",
            )
            .bind(entry.cidr)
            .bind(&entry.purpose)
            .bind(&entry.description)
            .bind(principal.user_id.0)
            .execute(&mut **tx)
            .await
            .map_err(map_db_err)?;
        }

        let ordered = query_allowlist_in_tx(tx).await?;
        let before_cidrs: Vec<String> = before.iter().map(|r| r.cidr.to_string()).collect();
        let after_cidrs: Vec<String> = ordered.iter().map(|r| r.cidr.to_string()).collect();
        append_c08_audit_in_tx(
            tx,
            principal,
            source_ip,
            request_id,
            "egress_allowlist.updated",
            Some(json!({ "allowed_cidrs": before_cidrs })),
            Some(json!({ "allowed_cidrs": after_cidrs })),
        )
        .await?;

        Ok(ordered)
    }

    /// Add a single egress allowlist CIDR entry (`POST /api/v1/system/egress-allowlist`).
    pub async fn add_allowlist_entry(
        &self,
        principal: &AuthPrincipal,
        entry: &NewEgressAllowlistEntry,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<EgressAllowlistRow> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = Self::add_allowlist_entry_in_tx(&mut tx, principal, entry, request_id, source_ip)
            .await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(row)
    }

    /// Transactional helper for `add_allowlist_entry` (composable with DB idempotency checks).
    pub async fn add_allowlist_entry_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        entry: &NewEgressAllowlistEntry,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<EgressAllowlistRow> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may add an egress allowlist CIDR",
            ));
        }
        validate_allowlist_cidr_entry(entry)?;

        let res = sqlx::query(
            "INSERT INTO egress_allowlist_cidrs (cidr, purpose, description, created_by_user_id)
             VALUES ($1, $2, $3, $4)
             RETURNING id, cidr, purpose, description, created_by_user_id, created_at",
        )
        .bind(entry.cidr)
        .bind(&entry.purpose)
        .bind(&entry.description)
        .bind(principal.user_id.0)
        .fetch_one(&mut **tx)
        .await;

        let row = match res {
            Ok(r) => row_to_allowlist(&r)?,
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
                return Err(CoreError::new(
                    ErrorCode::ResourceConflict,
                    format!("CIDR '{}' already exists in egress allowlist", entry.cidr),
                ));
            }
            Err(e) => return Err(map_db_err(e)),
        };

        append_c08_audit_in_tx(
            tx,
            principal,
            source_ip,
            request_id,
            "egress_allowlist.added",
            None,
            Some(json!({ "id": row.id, "cidr": row.cidr.to_string(), "purpose": row.purpose })),
        )
        .await?;

        Ok(row)
    }

    /// Delete an egress allowlist CIDR entry by ID (`DELETE /api/v1/system/egress-allowlist/{id}`).
    pub async fn delete_allowlist_entry(
        &self,
        principal: &AuthPrincipal,
        id: Uuid,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<bool> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let deleted =
            Self::delete_allowlist_entry_in_tx(&mut tx, principal, id, request_id, source_ip)
                .await?;
        if deleted {
            tx.commit().await.map_err(map_db_err)?;
        } else {
            tx.rollback().await.map_err(map_db_err)?;
        }
        Ok(deleted)
    }

    /// Transactional helper for `delete_allowlist_entry` (composable with DB idempotency checks).
    pub async fn delete_allowlist_entry_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &AuthPrincipal,
        id: Uuid,
        request_id: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> CoreResult<bool> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "only super_admin may delete an egress allowlist CIDR",
            ));
        }
        let deleted = sqlx::query(
            "DELETE FROM egress_allowlist_cidrs WHERE id = $1
             RETURNING id, cidr, purpose, description, created_by_user_id, created_at",
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?;

        let Some(row) = deleted else {
            return Ok(false);
        };
        let parsed = row_to_allowlist(&row)?;

        append_c08_audit_in_tx(
            tx,
            principal,
            source_ip,
            request_id,
            "egress_allowlist.deleted",
            Some(json!({ "id": parsed.id, "cidr": parsed.cidr.to_string(), "purpose": parsed.purpose })),
            None,
        )
        .await?;

        Ok(true)
    }

    /// Check `idempotency_keys` in PostgreSQL inside an active transaction.
    pub async fn check_idempotency_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        actor_user_id: UserId,
        action_type: &str,
        idempotency_key: &str,
        request_digest: &[u8],
    ) -> CoreResult<IdempotencyLookup> {
        let existing = sqlx::query(
            "SELECT request_digest, status, http_status, response_body
             FROM idempotency_keys
             WHERE actor_user_id = $1 AND action_type = $2 AND idempotency_key = $3
             FOR UPDATE",
        )
        .bind(actor_user_id.0)
        .bind(action_type)
        .bind(idempotency_key)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?;

        let Some(row) = existing else {
            return Ok(IdempotencyLookup::Proceed);
        };

        let stored_digest: Vec<u8> = row.try_get("request_digest").map_err(map_db_err)?;
        if stored_digest != request_digest {
            return Err(CoreError::new(
                ErrorCode::IdempotencyKeyConflict,
                "Idempotency-Key was previously used with different request parameters",
            ));
        }

        let status: String = row.try_get("status").map_err(map_db_err)?;
        if status == "terminal" {
            let http_status: i32 = row.try_get("http_status").map_err(map_db_err)?;
            let response_body: Option<Value> = row.try_get("response_body").map_err(map_db_err)?;
            return Ok(IdempotencyLookup::Replay {
                http_status: u16::try_from(http_status).unwrap_or(200),
                response_body: response_body.unwrap_or_else(|| json!({})),
            });
        }

        Err(CoreError::new(
            ErrorCode::ResourceConflict,
            "An identical request with this Idempotency-Key is currently in progress",
        ))
    }

    /// Record terminal idempotency outcome (`expires_at >= terminal_at + 24 hours`).
    pub async fn store_terminal_idempotency_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        record: &TerminalIdempotencyRecord<'_>,
    ) -> CoreResult<()> {
        let expires_at = record.now + ChronoDuration::hours(24);
        sqlx::query(
            "INSERT INTO idempotency_keys (
                actor_user_id, action_type, idempotency_key, request_digest,
                status, http_status, response_body, terminal_at, expires_at
             ) VALUES ($1, $2, $3, $4, 'terminal', $5, $6, $7, $8)
             ON CONFLICT (actor_user_id, action_type, idempotency_key) DO UPDATE
             SET status = 'terminal',
                 http_status = EXCLUDED.http_status,
                 response_body = EXCLUDED.response_body,
                 terminal_at = EXCLUDED.terminal_at,
                 expires_at = EXCLUDED.expires_at",
        )
        .bind(record.actor_user_id.0)
        .bind(record.action_type)
        .bind(record.idempotency_key)
        .bind(record.request_digest)
        .bind(i32::from(record.http_status))
        .bind(record.response_body)
        .bind(record.now)
        .bind(expires_at)
        .execute(&mut **tx)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    /// Atomically enqueue a notification outbox row inside an existing business transaction,
    /// enforcing `(event_id, channel_id)` / `dedupe_key` deduplication.
    pub async fn enqueue_outbox_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        input: &EnqueueOutboxInput,
    ) -> CoreResult<OutboxEnqueueOutcome> {
        let event_type = input.event_type.trim();
        if event_type.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "outbox event_type must not be empty",
            ));
        }
        let max_attempts = input.max_attempts.max(1);
        let dedupe_key = input
            .dedupe_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                canonical_event_channel_dedupe_key(input.event_id, input.channel_id)
            });
        let next_attempt_at = input.next_attempt_at.unwrap_or_else(Utc::now);
        let severity_str = severity_to_db_str(input.severity);

        // Enforce `(event_id, channel_id)` dedupe even if caller supplied an alternate dedupe_key.
        if let Some(existing_pair) = sqlx::query(
            "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
             FROM notification_outbox
             WHERE event_id = $1 AND channel_id = $2
             LIMIT 1",
        )
        .bind(input.event_id)
        .bind(input.channel_id.0)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?
        {
            return Ok(OutboxEnqueueOutcome {
                row: row_to_outbox(&existing_pair)?,
                deduplicated: true,
            });
        }

        let inserted = sqlx::query(
            "INSERT INTO notification_outbox (
                tenant_user_id, channel_id, event_id, event_type, severity,
                dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                next_attempt_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', 0, $8, $9)
             ON CONFLICT (dedupe_key) DO NOTHING
             RETURNING id, tenant_user_id, channel_id, event_id, event_type, severity,
                       dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                       next_attempt_at, provider_receipt_id, last_error, created_at, sent_at",
        )
        .bind(input.tenant_user_id.map(|u| u.0))
        .bind(input.channel_id.0)
        .bind(input.event_id)
        .bind(event_type)
        .bind(severity_str)
        .bind(&dedupe_key)
        .bind(&input.payload_redacted)
        .bind(max_attempts)
        .bind(next_attempt_at)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_db_err)?;

        if let Some(row) = inserted {
            return Ok(OutboxEnqueueOutcome {
                row: row_to_outbox(&row)?,
                deduplicated: false,
            });
        }

        let existing = sqlx::query(
            "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
             FROM notification_outbox
             WHERE dedupe_key = $1",
        )
        .bind(&dedupe_key)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_db_err)?;

        Ok(OutboxEnqueueOutcome {
            row: row_to_outbox(&existing)?,
            deduplicated: true,
        })
    }

    /// Enqueue a notification outbox row in its own RLS-scoped transaction for `principal`.
    pub async fn enqueue_outbox(
        &self,
        principal: &AuthPrincipal,
        input: &EnqueueOutboxInput,
    ) -> CoreResult<OutboxEnqueueOutcome> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let outcome = Self::enqueue_outbox_in_tx(&mut tx, input).await?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(outcome)
    }

    /// Claim up to `limit` due outbox rows using `FOR UPDATE SKIP LOCKED` under `cp_system` worker scope.
    /// Transitions claimed rows to `'sending'`, increments `attempt_count`, and sets a lease deadline
    /// in `next_attempt_at` so crashed workers recover cleanly.
    pub async fn claim_pending_outbox_batch(
        &self,
        limit: i64,
        now: DateTime<Utc>,
        lease_duration_secs: i64,
    ) -> CoreResult<Vec<NotificationOutboxRow>> {
        let bounded_limit = limit.clamp(1, 500);
        let lease_until = now + ChronoDuration::seconds(lease_duration_secs.max(5));

        let mut tx = begin_worker_tx(&self.pool).await?;
        let rows = sqlx::query(
            "WITH candidate AS (
                SELECT id
                FROM notification_outbox
                WHERE status IN ('pending', 'sending')
                  AND next_attempt_at <= $1
                  AND attempt_count < max_attempts
                ORDER BY next_attempt_at ASC, created_at ASC
                LIMIT $2
                FOR UPDATE SKIP LOCKED
             )
             UPDATE notification_outbox o
             SET status = 'sending',
                 attempt_count = o.attempt_count + 1,
                 next_attempt_at = $3
             FROM candidate
             WHERE o.id = candidate.id
             RETURNING o.id, o.tenant_user_id, o.channel_id, o.event_id, o.event_type, o.severity,
                       o.dedupe_key, o.payload_redacted, o.status, o.attempt_count, o.max_attempts,
                       o.next_attempt_at, o.provider_receipt_id, o.last_error, o.created_at, o.sent_at",
        )
        .bind(now)
        .bind(bounded_limit)
        .bind(lease_until)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(row_to_outbox(row)?);
        }
        Ok(out)
    }

    /// Record provider acceptance (`sending` -> `accepted`) with `provider_receipt_id` and `accepted_at`.
    pub async fn mark_outbox_accepted(
        &self,
        id: NotificationOutboxId,
        provider_receipt_id: Option<&str>,
        accepted_at: DateTime<Utc>,
    ) -> CoreResult<NotificationOutboxRow> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        let row = sqlx::query(
            "UPDATE notification_outbox
             SET status = 'accepted',
                 provider_receipt_id = COALESCE($2, provider_receipt_id),
                 sent_at = $3,
                 last_error = NULL
             WHERE id = $1 AND status = 'sending'
             RETURNING id, tenant_user_id, channel_id, event_id, event_type, severity,
                       dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                       next_attempt_at, provider_receipt_id, last_error, created_at, sent_at",
        )
        .bind(id.0)
        .bind(provider_receipt_id)
        .bind(accepted_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let updated = match row {
            Some(r) => row_to_outbox(&r)?,
            None => {
                return Err(classify_missing_or_conflict(&mut tx, id).await);
            }
        };
        tx.commit().await.map_err(map_db_err)?;
        Ok(updated)
    }

    /// Record final delivery confirmation (`sending | accepted` -> `delivered`).
    pub async fn mark_outbox_delivered(
        &self,
        id: NotificationOutboxId,
        provider_receipt_id: Option<&str>,
        delivered_at: DateTime<Utc>,
    ) -> CoreResult<NotificationOutboxRow> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        let row = sqlx::query(
            "UPDATE notification_outbox
             SET status = 'delivered',
                 provider_receipt_id = COALESCE($2, provider_receipt_id),
                 sent_at = COALESCE(sent_at, $3),
                 last_error = NULL
             WHERE id = $1 AND status IN ('sending', 'accepted')
             RETURNING id, tenant_user_id, channel_id, event_id, event_type, severity,
                       dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                       next_attempt_at, provider_receipt_id, last_error, created_at, sent_at",
        )
        .bind(id.0)
        .bind(provider_receipt_id)
        .bind(delivered_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let updated = match row {
            Some(r) => row_to_outbox(&r)?,
            None => {
                return Err(classify_missing_or_conflict(&mut tx, id).await);
            }
        };
        tx.commit().await.map_err(map_db_err)?;
        Ok(updated)
    }

    /// Handle a failed delivery attempt (`sending` -> `pending` with exponential backoff, or `failed`
    /// if non-retryable or `attempt_count >= max_attempts`).
    pub async fn mark_outbox_retry_or_failed(
        &self,
        id: NotificationOutboxId,
        error_message: &str,
        retryable: bool,
        now: DateTime<Utc>,
        base_backoff_secs: i64,
    ) -> CoreResult<NotificationOutboxRow> {
        let sanitized_err = truncate_error(error_message);
        let mut tx = begin_worker_tx(&self.pool).await?;

        let current = sqlx::query(
            "SELECT status, attempt_count, max_attempts
             FROM notification_outbox
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(cur) = current else {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                format!("notification_outbox row {} not found", id.0),
            ));
        };

        let status_str: String = cur.try_get("status").map_err(map_db_err)?;
        if status_str != "sending" {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                format!(
                    "cannot transition outbox {} from status '{status_str}'",
                    id.0
                ),
            ));
        }

        let attempt_count: i32 = cur.try_get("attempt_count").map_err(map_db_err)?;
        let max_attempts: i32 = cur.try_get("max_attempts").map_err(map_db_err)?;

        let (next_status, next_attempt_at) = if !retryable || attempt_count >= max_attempts {
            ("failed", now)
        } else {
            let exp = u32::try_from((attempt_count - 1).clamp(0, 10)).unwrap_or(0);
            let factor = 1_i64.checked_shl(exp).unwrap_or(1024);
            let backoff_secs = base_backoff_secs.max(1).saturating_mul(factor).min(3600);
            ("pending", now + ChronoDuration::seconds(backoff_secs))
        };

        let updated = sqlx::query(
            "UPDATE notification_outbox
             SET status = $2,
                 next_attempt_at = $3,
                 last_error = $4
             WHERE id = $1
             RETURNING id, tenant_user_id, channel_id, event_id, event_type, severity,
                       dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                       next_attempt_at, provider_receipt_id, last_error, created_at, sent_at",
        )
        .bind(id.0)
        .bind(next_status)
        .bind(next_attempt_at)
        .bind(&sanitized_err)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let out = row_to_outbox(&updated)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(out)
    }

    /// Suppress a pending/sending outbox row (e.g., quiet hours, unsubscribed, or RBAC revoked).
    pub async fn mark_outbox_suppressed(
        &self,
        id: NotificationOutboxId,
        reason: &str,
    ) -> CoreResult<NotificationOutboxRow> {
        let sanitized_reason = truncate_error(reason);
        let mut tx = begin_worker_tx(&self.pool).await?;
        let row = sqlx::query(
            "UPDATE notification_outbox
             SET status = 'suppressed',
                 last_error = $2
             WHERE id = $1 AND status IN ('pending', 'sending')
             RETURNING id, tenant_user_id, channel_id, event_id, event_type, severity,
                       dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                       next_attempt_at, provider_receipt_id, last_error, created_at, sent_at",
        )
        .bind(id.0)
        .bind(&sanitized_reason)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let updated = match row {
            Some(r) => row_to_outbox(&r)?,
            None => {
                return Err(classify_missing_or_conflict(&mut tx, id).await);
            }
        };
        tx.commit().await.map_err(map_db_err)?;
        Ok(updated)
    }

    /// Mark expired `'sending'` rows that already reached `max_attempts` as `'failed'`.
    pub async fn reap_exhausted_sending_leases(
        &self,
        now: DateTime<Utc>,
    ) -> CoreResult<Vec<NotificationOutboxRow>> {
        let mut tx = begin_worker_tx(&self.pool).await?;
        let rows = sqlx::query(
            "UPDATE notification_outbox
             SET status = 'failed',
                 last_error = COALESCE(last_error, 'worker lease expired at max_attempts')
             WHERE status = 'sending'
               AND next_attempt_at <= $1
               AND attempt_count >= max_attempts
             RETURNING id, tenant_user_id, channel_id, event_id, event_type, severity,
                       dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                       next_attempt_at, provider_receipt_id, last_error, created_at, sent_at",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_outbox(r)?);
        }
        Ok(out)
    }

    /// Read a single outbox row scoped by principal RLS.
    pub async fn get_outbox_by_id(
        &self,
        principal: &AuthPrincipal,
        id: NotificationOutboxId,
    ) -> CoreResult<Option<NotificationOutboxRow>> {
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let row = sqlx::query(
            "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
             FROM notification_outbox
             WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        row.as_ref().map(row_to_outbox).transpose()
    }

    /// List outbox rows visible to `principal` under forced RLS.
    pub async fn list_outbox_for_principal(
        &self,
        principal: &AuthPrincipal,
        limit: i64,
    ) -> CoreResult<Vec<NotificationOutboxRow>> {
        let bounded = limit.clamp(1, 200);
        let mut tx = begin_rls_tx(&self.pool, principal).await?;
        let rows = sqlx::query(
            "SELECT id, tenant_user_id, channel_id, event_id, event_type, severity,
                    dedupe_key, payload_redacted, status, attempt_count, max_attempts,
                    next_attempt_at, provider_receipt_id, last_error, created_at, sent_at
             FROM notification_outbox
             ORDER BY created_at DESC, id DESC
             LIMIT $1",
        )
        .bind(bounded)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_outbox(r)?);
        }
        Ok(out)
    }
}

async fn query_allowlist_in_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> CoreResult<Vec<EgressAllowlistRow>> {
    let rows = sqlx::query(
        "SELECT id, cidr, purpose, description, created_by_user_id, created_at
         FROM egress_allowlist_cidrs
         ORDER BY cidr ASC, id ASC",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(map_db_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        out.push(row_to_allowlist(r)?);
    }
    Ok(out)
}

async fn append_c08_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    principal: &AuthPrincipal,
    source_ip: Option<IpAddr>,
    request_id: Option<&str>,
    action: &str,
    before_state: Option<Value>,
    after_state: Option<Value>,
) -> CoreResult<()> {
    let identity_type = match principal.identity_type {
        AuthIdentityType::Session => "session",
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "system",
    };
    let entry_point = match principal.identity_type {
        AuthIdentityType::Session => AuditEntryPoint::Ui,
        AuthIdentityType::ApiToken => AuditEntryPoint::ApiToken,
        AuthIdentityType::Cli => AuditEntryPoint::Cli,
        AuthIdentityType::Scheduler => AuditEntryPoint::Scheduler,
        AuthIdentityType::System => AuditEntryPoint::Worker,
    };
    let entry_point_str = match entry_point {
        AuditEntryPoint::Ui => "ui",
        AuditEntryPoint::ApiToken => "api_token",
        AuditEntryPoint::Scheduler => "scheduler",
        AuditEntryPoint::Worker => "worker",
        AuditEntryPoint::Cli => "cli",
    };

    sqlx::query(
        "INSERT INTO audit_logs (
            actor_user_id, beneficiary_user_id, auth_identity_type, source_ip,
            entry_point, action, before_state, after_state, request_id, outcome
         ) VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, $8, 'succeeded')",
    )
    .bind(principal.user_id.0)
    .bind(identity_type)
    .bind(source_ip.map(IpNet::from))
    .bind(entry_point_str)
    .bind(action)
    .bind(before_state)
    .bind(after_state)
    .bind(request_id)
    .execute(&mut **tx)
    .await
    .map_err(map_db_err)?;

    Ok(())
}

async fn classify_missing_or_conflict(
    tx: &mut Transaction<'_, Postgres>,
    id: NotificationOutboxId,
) -> CoreError {
    match sqlx::query_scalar::<_, String>("SELECT status FROM notification_outbox WHERE id = $1")
        .bind(id.0)
        .fetch_optional(&mut **tx)
        .await
    {
        Ok(Some(status)) => CoreError::new(
            ErrorCode::ResourceConflict,
            format!("invalid notification_outbox transition from status '{status}'"),
        ),
        Ok(None) => CoreError::new(
            ErrorCode::NotFound,
            format!("notification_outbox row {} not found", id.0),
        ),
        Err(e) => map_db_err(e),
    }
}

fn row_to_allowlist(row: &sqlx::postgres::PgRow) -> CoreResult<EgressAllowlistRow> {
    Ok(EgressAllowlistRow {
        id: row.try_get("id").map_err(map_db_err)?,
        cidr: row.try_get("cidr").map_err(map_db_err)?,
        purpose: row.try_get("purpose").map_err(map_db_err)?,
        description: row.try_get("description").map_err(map_db_err)?,
        created_by_user_id: UserId::from(
            row.try_get::<Uuid, _>("created_by_user_id")
                .map_err(map_db_err)?,
        ),
        created_at: row.try_get("created_at").map_err(map_db_err)?,
    })
}

fn row_to_outbox(row: &sqlx::postgres::PgRow) -> CoreResult<NotificationOutboxRow> {
    let severity_str: String = row.try_get("severity").map_err(map_db_err)?;
    let status_str: String = row.try_get("status").map_err(map_db_err)?;
    Ok(NotificationOutboxRow {
        id: NotificationOutboxId::from(row.try_get::<Uuid, _>("id").map_err(map_db_err)?),
        tenant_user_id: row
            .try_get::<Option<Uuid>, _>("tenant_user_id")
            .map_err(map_db_err)?
            .map(UserId::from),
        channel_id: NotificationChannelId::from(
            row.try_get::<Uuid, _>("channel_id").map_err(map_db_err)?,
        ),
        event_id: row.try_get("event_id").map_err(map_db_err)?,
        event_type: row.try_get("event_type").map_err(map_db_err)?,
        severity: severity_from_db_str(&severity_str)?,
        dedupe_key: row.try_get("dedupe_key").map_err(map_db_err)?,
        payload_redacted: row.try_get("payload_redacted").map_err(map_db_err)?,
        status: status_from_db_str(&status_str)?,
        attempt_count: row.try_get("attempt_count").map_err(map_db_err)?,
        max_attempts: row.try_get("max_attempts").map_err(map_db_err)?,
        next_attempt_at: row.try_get("next_attempt_at").map_err(map_db_err)?,
        provider_receipt_id: row.try_get("provider_receipt_id").map_err(map_db_err)?,
        last_error: row.try_get("last_error").map_err(map_db_err)?,
        created_at: row.try_get("created_at").map_err(map_db_err)?,
        sent_at: row.try_get("sent_at").map_err(map_db_err)?,
    })
}

const fn severity_to_db_str(sev: NotificationSeverity) -> &'static str {
    match sev {
        NotificationSeverity::Info => "info",
        NotificationSeverity::Warning => "warning",
        NotificationSeverity::High => "high",
        NotificationSeverity::Critical => "critical",
    }
}

fn severity_from_db_str(raw: &str) -> CoreResult<NotificationSeverity> {
    match raw {
        "info" => Ok(NotificationSeverity::Info),
        "warning" => Ok(NotificationSeverity::Warning),
        "high" => Ok(NotificationSeverity::High),
        "critical" => Ok(NotificationSeverity::Critical),
        _ => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected notification severity in database: {raw}"),
        )),
    }
}

fn status_from_db_str(raw: &str) -> CoreResult<NotificationOutboxStatus> {
    match raw {
        "pending" => Ok(NotificationOutboxStatus::Pending),
        "sending" => Ok(NotificationOutboxStatus::Sending),
        "accepted" => Ok(NotificationOutboxStatus::Accepted),
        "delivered" => Ok(NotificationOutboxStatus::Delivered),
        "failed" => Ok(NotificationOutboxStatus::Failed),
        "suppressed" => Ok(NotificationOutboxStatus::Suppressed),
        _ => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unexpected notification outbox status in database: {raw}"),
        )),
    }
}

fn truncate_error(msg: &str) -> String {
    const MAX_LEN: usize = 1024;
    if msg.len() <= MAX_LEN {
        msg.to_string()
    } else {
        let mut end = MAX_LEN;
        while !msg.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &msg[..end])
    }
}

fn map_db_err(err: sqlx::Error) -> CoreError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(
                ErrorCode::Forbidden,
                "row-level security denied database operation",
            );
        }
    }
    CoreError::new(
        ErrorCode::DatabaseError,
        format!("database operation failed: {err}"),
    )
}
