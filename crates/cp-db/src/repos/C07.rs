//! Task C07: Append-only audit, cloud API, and login audit log repository (`LOG-01`).
//!
//! Enforces strict pre-write redaction of credentials, session/API tokens, private keys,
//! full startup scripts, notification secrets, and raw sensitive request bodies before
//! writing to PostgreSQL, executes all reads/writes inside forced-RLS `SET LOCAL`
//! transactions, provides `request_id -> job_id -> aws_request_id` correlation tracing,
//! and enforces archiver-only (`cp_system` + `archiver` scope) retention pruning gated on
//! verified `billing_period_archives`.

use crate::db::{begin_archiver_tx, begin_rls_tx, DbContext};
use async_trait::async_trait;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use cp_core::{
    AccountId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuditRepo, AuthIdentityType,
    CoreError, CoreResult, ErrorCode, InstanceId, JobId, Role, SortDir, UserId,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{postgres::PgRow, PgPool, Postgres, QueryBuilder, Row, Transaction};
use std::collections::BTreeSet;
use std::net::IpAddr;
use uuid::Uuid;

/// Replacement placeholder for redacted secrets and sensitive payloads.
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Maximum page size allowed on repository log queries.
pub const MAX_LOG_PAGE_LIMIT: u32 = 200;
/// Default page size on repository log queries.
pub const DEFAULT_LOG_PAGE_LIMIT: u32 = 50;

/// Dataset names allowed in `data_retention_policies` (`migrations/0011`).
pub const ALLOWED_RETENTION_DATASETS: &[&str] = &[
    "traffic_metric_buckets_300s",
    "traffic_rollups_hourly",
    "traffic_rollups_daily",
    "audit_logs",
    "cloud_api_logs",
    "login_audit_logs",
    "jobs",
    "notification_outbox",
    "backup_records",
];

// ============================================================================
// Pre-Write Redaction Engine (defense-in-depth at DB repository boundary)
// ============================================================================

const SENSITIVE_JSON_KEYS: &[&str] = &[
    "password",
    "new_password",
    "current_password",
    "old_password",
    "rdp_password",
    "smtp_password",
    "passphrase",
    "secret",
    "client_secret",
    "secret_key",
    "secret_access_key",
    "aws_secret_access_key",
    "access_key_secret",
    "session_token",
    "aws_session_token",
    "api_token",
    "access_token",
    "refresh_token",
    "csrf_token",
    "confirmation_token",
    "setup_token",
    "bootstrap_token",
    "invite_token",
    "reset_token",
    "token",
    "bot_token",
    "device_key",
    "api_key",
    "x_api_key",
    "x_confirmation_token",
    "x_csrf_token",
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "totp_secret",
    "encrypted_secret",
    "recovery_code",
    "recovery_codes",
    "webhook_secret",
    "signing_secret",
    "encryption_key",
    "master_key",
    "backup_key",
    "private_key",
    "private_key_pem",
    "ssh_private_key",
    "cert_key",
    "client_key",
    "user_data",
    "startup_script",
    "launch_script",
    "init_script",
    "cloud_init",
    "webhook_url",
    "smtp_url",
    "database_url",
    "dsn",
    "raw_body",
    "raw_request_body",
    "request_body",
    "sensitive_body",
    "credential",
    "credentials",
];

#[must_use]
fn is_sensitive_json_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('-', "_");
    if matches!(
        normalized.as_str(),
        "idempotency_key"
            | "request_id"
            | "aws_request_id"
            | "token_version"
            | "user_token_version"
            | "token_id"
            | "api_token_id"
            | "key_version"
            | "key_pair_name"
            | "ssh_key_id"
            | "equivalence_group_key"
            | "dedup_key"
            | "bucket_key"
            | "token_prefix"
            | "has_user_data"
            | "user_data_sha256"
    ) {
        return false;
    }
    if SENSITIVE_JSON_KEYS.contains(&normalized.as_str()) {
        return true;
    }
    normalized.ends_with("_password")
        || normalized.ends_with("_passwd")
        || normalized.ends_with("_secret")
        || normalized.ends_with("_token")
        || normalized.ends_with("_private_key")
        || normalized.ends_with("_api_key")
        || normalized.contains("passphrase")
        || normalized.contains("startup_script")
        || normalized.contains("user_data")
        || normalized.contains("raw_body")
        || normalized.contains("request_body")
}

#[must_use]
pub fn strip_control_chars(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\0' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// Sanitize a JSON payload recursively before DB persistence or export.
#[must_use]
pub fn sanitize_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_json_key(k) {
                    out.insert(k.clone(), Value::String(REDACTED_VALUE.to_string()));
                } else {
                    out.insert(k.clone(), sanitize_json_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sanitize_json_value).collect()),
        Value::String(s) => Value::String(sanitize_text(s)),
        other => other.clone(),
    }
}

/// Sanitize free-form text by stripping startup scripts, PEM private key blocks,
/// URL credentials, webhook secrets, AWS keys, Bearer/Basic/CloudPilot tokens, and sensitive KV pairs.
#[must_use]
pub fn sanitize_text(input: &str) -> String {
    if contains_startup_script(input) {
        return redact_startup_scripts(input);
    }
    let mut s = redact_pem_blocks(input);
    s = redact_url_userinfo(&s);
    s = redact_webhook_urls(&s);
    s = redact_token_prefixes(&s);
    s = redact_kv_secrets(&s);
    s
}

#[must_use]
fn sanitize_single_line(input: &str) -> String {
    strip_control_chars(&sanitize_text(input))
}

#[must_use]
fn contains_startup_script(input: &str) -> bool {
    let trimmed = input.trim_start();
    trimmed.starts_with("#!/bin/")
        || trimmed.starts_with("#!/usr/bin/")
        || trimmed.starts_with("#!/usr/local/bin/")
        || trimmed.starts_with("#cloud-config")
        || trimmed.starts_with("<powershell>")
        || input.contains("\n#!/bin/")
        || input.contains("\n#!/usr/bin/")
        || input.contains("\n#cloud-config")
        || input.contains("<powershell>")
}

fn redact_startup_scripts(input: &str) -> String {
    let trimmed = input.trim_start();
    if trimmed.starts_with("#!/bin/")
        || trimmed.starts_with("#!/usr/bin/")
        || trimmed.starts_with("#!/usr/local/bin/")
        || trimmed.starts_with("#cloud-config")
        || trimmed.starts_with("<powershell>")
    {
        return REDACTED_VALUE.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut skipping_script = false;
    for line in input.lines() {
        let lt = line.trim_start();
        if lt.starts_with("#!/bin/")
            || lt.starts_with("#!/usr/bin/")
            || lt.starts_with("#!/usr/local/bin/")
            || lt.starts_with("#cloud-config")
            || lt.starts_with("<powershell>")
        {
            if !skipping_script {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(REDACTED_VALUE);
                skipping_script = true;
            }
            continue;
        }
        if skipping_script {
            if lt.contains("</powershell>") {
                skipping_script = false;
            }
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(line);
    }
    let mut cleaned = redact_pem_blocks(&out);
    cleaned = redact_url_userinfo(&cleaned);
    cleaned = redact_webhook_urls(&cleaned);
    cleaned = redact_token_prefixes(&cleaned);
    cleaned = redact_kv_secrets(&cleaned);
    cleaned
}

fn redact_pem_blocks(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        result.push_str(&rest[..start]);
        let after_start = &rest[start..];
        if let Some(end_marker_pos) = after_start.find("-----END ") {
            let after_end_marker = &after_start[end_marker_pos..];
            if let Some(closing_dashes) = after_end_marker[9..].find("-----") {
                let block_end = end_marker_pos + 9 + closing_dashes + 5;
                result.push_str(REDACTED_VALUE);
                rest = &after_start[block_end..];
                continue;
            }
        }
        result.push_str(REDACTED_VALUE);
        return result;
    }
    result.push_str(rest);
    result
}

fn redact_url_userinfo(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = &rest[scheme_pos + 3..];
        let auth_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            result.push_str(&rest[..scheme_pos + 3]);
            result.push_str(REDACTED_VALUE);
            result.push('@');
            result.push_str(&authority[at_pos + 1..]);
            rest = &after_scheme[auth_end..];
        } else {
            result.push_str(&rest[..scheme_pos + 3]);
            rest = after_scheme;
        }
    }
    result.push_str(rest);
    result
}

fn redact_webhook_urls(input: &str) -> String {
    const WEBHOOK_PREFIXES: &[&str] = &[
        "https://hooks.slack.com/services/",
        "https://discord.com/api/webhooks/",
        "https://discordapp.com/api/webhooks/",
        "https://api.telegram.org/bot",
        "https://api.day.app/",
    ];
    let mut s = input.to_string();
    for prefix in WEBHOOK_PREFIXES {
        let mut out = String::with_capacity(s.len());
        let mut rest = s.as_str();
        while let Some(pos) = rest.find(prefix) {
            out.push_str(&rest[..pos + prefix.len()]);
            let after = &rest[pos + prefix.len()..];
            let end = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}')
                })
                .unwrap_or(after.len());
            out.push_str(REDACTED_VALUE);
            rest = &after[end..];
        }
        out.push_str(rest);
        s = out;
    }
    s
}

fn redact_token_prefixes(input: &str) -> String {
    let mut s = input.to_string();
    for prefix in [
        "Bearer ", "bearer ", "Basic ", "basic ", "cp_tok_", "cp_pat_", "cp_sess_", "cp_conf_",
        "cp_inv_", "cp_rst_", "AKIA", "ASIA",
    ] {
        s = redact_prefixed_token(&s, prefix);
    }
    s
}

fn redact_prefixed_token(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        let boundary_ok = pos == 0
            || !rest[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !boundary_ok {
            out.push_str(&rest[..pos + prefix.len()]);
            rest = &rest[pos + prefix.len()..];
            continue;
        }
        let after_prefix = &rest[pos + prefix.len()..];
        let tok_len = after_prefix
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(after_prefix.len());
        if tok_len == 0 {
            out.push_str(&rest[..pos + prefix.len()]);
            rest = after_prefix;
            continue;
        }
        if (prefix == "AKIA" || prefix == "ASIA")
            && (tok_len < 12
                || !after_prefix[..tok_len]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric()))
        {
            out.push_str(&rest[..pos + prefix.len()]);
            rest = after_prefix;
            continue;
        }
        out.push_str(&rest[..pos]);
        if prefix.ends_with(' ') {
            out.push_str(prefix);
        }
        out.push_str(REDACTED_VALUE);
        rest = &after_prefix[tok_len..];
    }
    out.push_str(rest);
    out
}

fn redact_kv_secrets(input: &str) -> String {
    const KV_KEYS: &[&str] = &[
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-confirmation-token",
        "x-csrf-token",
        "aws_secret_access_key",
        "aws_session_token",
        "secret_access_key",
        "session_token",
        "confirmation_token",
        "api_token",
        "access_token",
        "refresh_token",
        "csrf_token",
        "webhook_secret",
        "signing_secret",
        "smtp_password",
        "private_key",
        "password",
        "passwd",
        "passphrase",
        "secret",
        "api_key",
        "token",
    ];
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;
    let bytes = input.as_bytes();

    while idx < bytes.len() {
        let mut matched: Option<(&str, usize)> = None;
        for key in KV_KEYS {
            if lower[idx..].starts_with(key) {
                let boundary_ok =
                    idx == 0 || (!bytes[idx - 1].is_ascii_alphanumeric() && bytes[idx - 1] != b'_');
                if boundary_ok {
                    let after_key = idx + key.len();
                    if after_key < bytes.len()
                        && (bytes[after_key] == b'=' || bytes[after_key] == b':')
                    {
                        matched = Some((*key, after_key));
                        break;
                    }
                }
            }
        }

        if let Some((_key, sep_pos)) = matched {
            let mut val_start = sep_pos + 1;
            while val_start < bytes.len() && bytes[val_start] == b' ' {
                val_start += 1;
            }
            out.push_str(&input[idx..val_start]);

            if val_start < bytes.len() && (bytes[val_start] == b'"' || bytes[val_start] == b'\'') {
                let quote = bytes[val_start];
                out.push(quote as char);
                let inner = &input[val_start + 1..];
                let end_rel = inner.find(quote as char).unwrap_or(inner.len());
                out.push_str(REDACTED_VALUE);
                if val_start + 1 + end_rel < bytes.len() {
                    out.push(quote as char);
                    idx = val_start + 1 + end_rel + 1;
                } else {
                    idx = bytes.len();
                }
            } else {
                let rest = &input[val_start..];
                let end_rel = rest
                    .find(|c: char| c.is_whitespace() || matches!(c, '&' | ';' | ',' | ')' | '}'))
                    .unwrap_or(rest.len());
                out.push_str(REDACTED_VALUE);
                idx = val_start + end_rel;
            }
        } else {
            let ch = input[idx..].chars().next().unwrap_or('\0');
            out.push(ch);
            idx += ch.len_utf8();
        }
    }
    out
}

/// Sanitize an [`AuditLogEntry`] before database insertion.
#[must_use]
pub fn sanitize_audit_entry(entry: &AuditLogEntry) -> AuditLogEntry {
    let mut sanitized = entry.clone();
    sanitized.action = sanitize_single_line(&entry.action);
    sanitized.region = entry.region.as_deref().map(sanitize_single_line);
    sanitized.request_id = entry.request_id.as_deref().map(sanitize_single_line);
    sanitized.aws_request_id = entry.aws_request_id.as_deref().map(sanitize_single_line);
    sanitized.error_code = entry.error_code.as_deref().map(sanitize_single_line);
    sanitized.threshold_evidence = entry.threshold_evidence.as_ref().map(sanitize_json_value);
    sanitized.before_state = entry.before_state.as_ref().map(sanitize_json_value);
    sanitized.after_state = entry.after_state.as_ref().map(sanitize_json_value);
    sanitized.attempt_count = entry.attempt_count.max(1);
    sanitized.duration_ms = entry.duration_ms.map(|d| d.max(0));
    sanitized
}

// ============================================================================
// Domain/DB Row Types & Enum Conversions
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditLogRow {
    pub id: i64,
    pub external_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub actor_user_id: Option<UserId>,
    pub beneficiary_user_id: Option<UserId>,
    pub auth_identity_type: AuthIdentityType,
    pub source_ip: Option<IpAddr>,
    pub entry_point: AuditEntryPoint,
    pub cloud_account_id: Option<AccountId>,
    pub region: Option<String>,
    pub instance_id: Option<InstanceId>,
    pub resource_generation: Option<i64>,
    pub action: String,
    pub policy_id: Option<Uuid>,
    pub threshold_evidence: Option<Value>,
    pub before_state: Option<Value>,
    pub after_state: Option<Value>,
    pub request_id: Option<String>,
    pub aws_request_id: Option<String>,
    pub job_id: Option<JobId>,
    pub attempt_count: i32,
    pub duration_ms: Option<i32>,
    pub outcome: AuditOutcome,
    pub error_code: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudApiOutcome {
    Succeeded,
    Throttled,
    TransientError,
    PermissionDenied,
    ClientError,
    TimeoutUnknown,
}

impl CloudApiOutcome {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Throttled => "throttled",
            Self::TransientError => "transient_error",
            Self::PermissionDenied => "permission_denied",
            Self::ClientError => "client_error",
            Self::TimeoutUnknown => "timeout_unknown",
        }
    }

    pub fn from_db_str(s: &str) -> CoreResult<Self> {
        match s {
            "succeeded" => Ok(Self::Succeeded),
            "throttled" => Ok(Self::Throttled),
            "transient_error" => Ok(Self::TransientError),
            "permission_denied" => Ok(Self::PermissionDenied),
            "client_error" => Ok(Self::ClientError),
            "timeout_unknown" => Ok(Self::TimeoutUnknown),
            other => Err(CoreError::new(
                ErrorCode::DatabaseError,
                format!("unknown cloud_api_logs.outcome: {other}"),
            )),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewCloudApiLog {
    pub occurred_at: DateTime<Utc>,
    pub request_id: Option<String>,
    pub job_id: Option<JobId>,
    pub cloud_account_id: Option<AccountId>,
    pub region: Option<String>,
    pub service_name: String,
    pub operation: String,
    pub aws_request_id: Option<String>,
    pub http_status: Option<i32>,
    pub duration_ms: i32,
    pub throttled: bool,
    pub outcome: CloudApiOutcome,
    pub error_code: Option<String>,
}

impl NewCloudApiLog {
    #[must_use]
    pub fn sanitized(&self) -> Self {
        Self {
            occurred_at: self.occurred_at,
            request_id: self.request_id.as_deref().map(sanitize_single_line),
            job_id: self.job_id,
            cloud_account_id: self.cloud_account_id,
            region: self.region.as_deref().map(sanitize_single_line),
            service_name: sanitize_single_line(&self.service_name),
            operation: sanitize_single_line(&self.operation),
            aws_request_id: self.aws_request_id.as_deref().map(sanitize_single_line),
            http_status: self.http_status,
            duration_ms: self.duration_ms.max(0),
            throttled: self.throttled,
            outcome: self.outcome,
            error_code: self.error_code.as_deref().map(sanitize_single_line),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudApiLogRow {
    pub id: i64,
    pub occurred_at: DateTime<Utc>,
    pub request_id: Option<String>,
    pub job_id: Option<JobId>,
    pub cloud_account_id: Option<AccountId>,
    pub region: Option<String>,
    pub service_name: String,
    pub operation: String,
    pub aws_request_id: Option<String>,
    pub http_status: Option<i32>,
    pub duration_ms: i32,
    pub throttled: bool,
    pub outcome: CloudApiOutcome,
    pub error_code: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginAuthMethod {
    Password,
    Totp,
    Passkey,
    RecoveryCode,
    Bootstrap,
    Invite,
}

impl LoginAuthMethod {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Totp => "totp",
            Self::Passkey => "passkey",
            Self::RecoveryCode => "recovery_code",
            Self::Bootstrap => "bootstrap",
            Self::Invite => "invite",
        }
    }

    pub fn from_db_str(s: &str) -> CoreResult<Self> {
        match s {
            "password" => Ok(Self::Password),
            "totp" => Ok(Self::Totp),
            "passkey" => Ok(Self::Passkey),
            "recovery_code" => Ok(Self::RecoveryCode),
            "bootstrap" => Ok(Self::Bootstrap),
            "invite" => Ok(Self::Invite),
            other => Err(CoreError::new(
                ErrorCode::DatabaseError,
                format!("unknown login_audit_logs.auth_method: {other}"),
            )),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginOutcome {
    Succeeded,
    Failed,
    RateLimited,
    MfaRequired,
}

impl LoginOutcome {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::RateLimited => "rate_limited",
            Self::MfaRequired => "mfa_required",
        }
    }

    pub fn from_db_str(s: &str) -> CoreResult<Self> {
        match s {
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "rate_limited" => Ok(Self::RateLimited),
            "mfa_required" => Ok(Self::MfaRequired),
            other => Err(CoreError::new(
                ErrorCode::DatabaseError,
                format!("unknown login_audit_logs.outcome: {other}"),
            )),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewLoginAuditLog {
    pub occurred_at: DateTime<Utc>,
    pub user_id: Option<UserId>,
    pub username_attempted: String,
    pub source_ip: Option<IpAddr>,
    pub user_agent: String,
    pub auth_method: LoginAuthMethod,
    pub outcome: LoginOutcome,
    pub failure_reason: Option<String>,
}

impl NewLoginAuditLog {
    #[must_use]
    pub fn sanitized(&self) -> Self {
        Self {
            occurred_at: self.occurred_at,
            user_id: self.user_id,
            username_attempted: sanitize_single_line(&self.username_attempted),
            source_ip: self.source_ip,
            user_agent: sanitize_single_line(&self.user_agent),
            auth_method: self.auth_method,
            outcome: self.outcome,
            failure_reason: self.failure_reason.as_deref().map(sanitize_single_line),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginAuditLogRow {
    pub id: i64,
    pub occurred_at: DateTime<Utc>,
    pub user_id: Option<UserId>,
    pub username_attempted: String,
    pub source_ip: Option<IpAddr>,
    pub user_agent: String,
    pub auth_method: LoginAuthMethod,
    pub outcome: LoginOutcome,
    pub failure_reason: Option<String>,
}

// ============================================================================
// Query Filters, Keyset Cursors, Correlation & Retention DTOs
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TimelineCursor {
    pub occurred_at: DateTime<Utc>,
    pub id: i64,
}

#[derive(Clone, Debug)]
pub struct AuditLogFilter {
    pub action: Option<String>,
    pub resource_id: Option<InstanceId>,
    pub request_id: Option<String>,
    pub aws_request_id: Option<String>,
    pub job_id: Option<JobId>,
    pub outcomes: Option<Vec<AuditOutcome>>,
    pub actor_user_id: Option<UserId>,
    pub beneficiary_user_id: Option<UserId>,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    pub limit: u32,
    pub sort_dir: SortDir,
    pub cursor: Option<TimelineCursor>,
}

impl Default for AuditLogFilter {
    fn default() -> Self {
        Self {
            action: None,
            resource_id: None,
            request_id: None,
            aws_request_id: None,
            job_id: None,
            outcomes: None,
            actor_user_id: None,
            beneficiary_user_id: None,
            start: None,
            end: None,
            limit: DEFAULT_LOG_PAGE_LIMIT,
            sort_dir: SortDir::Desc,
            cursor: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CloudApiLogFilter {
    pub account_id: Option<AccountId>,
    pub throttled: Option<bool>,
    pub request_id: Option<String>,
    pub job_id: Option<JobId>,
    pub aws_request_id: Option<String>,
    pub service_name: Option<String>,
    pub operation: Option<String>,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    pub limit: u32,
    pub sort_dir: SortDir,
    pub cursor: Option<TimelineCursor>,
}

impl Default for CloudApiLogFilter {
    fn default() -> Self {
        Self {
            account_id: None,
            throttled: None,
            request_id: None,
            job_id: None,
            aws_request_id: None,
            service_name: None,
            operation: None,
            start: None,
            end: None,
            limit: DEFAULT_LOG_PAGE_LIMIT,
            sort_dir: SortDir::Desc,
            cursor: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LoginLogFilter {
    pub user_id: Option<UserId>,
    pub auth_method: Option<LoginAuthMethod>,
    pub outcome: Option<LoginOutcome>,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    pub limit: u32,
    pub sort_dir: SortDir,
    pub cursor: Option<TimelineCursor>,
}

impl Default for LoginLogFilter {
    fn default() -> Self {
        Self {
            user_id: None,
            auth_method: None,
            outcome: None,
            start: None,
            end: None,
            limit: DEFAULT_LOG_PAGE_LIMIT,
            sort_dir: SortDir::Desc,
            cursor: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CorrelationTrace {
    pub request_id: Option<String>,
    pub job_ids: Vec<JobId>,
    pub aws_request_ids: Vec<String>,
    pub audit_logs: Vec<AuditLogRow>,
    pub cloud_api_logs: Vec<CloudApiLogRow>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DataRetentionPolicyRow {
    pub dataset_name: String,
    pub retain_days: i32,
    pub require_billing_archive: bool,
    pub last_archived_before: Option<DateTime<Utc>>,
    pub last_pruned_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BillingPeriodArchiveRow {
    pub billing_period_month: NaiveDate,
    pub archive_status: String,
    pub archive_checksum_sha256: Option<Vec<u8>>,
    pub archived_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetentionPruneReport {
    pub dataset_name: String,
    pub cutoff: DateTime<Utc>,
    pub deleted_rows: u64,
    pub verified_months: Vec<NaiveDate>,
}

// ============================================================================
// Helper Conversions & Error Mapping
// ============================================================================

#[must_use]
fn auth_identity_to_db(v: AuthIdentityType) -> &'static str {
    match v {
        AuthIdentityType::Session => "session",
        AuthIdentityType::ApiToken => "api_token",
        AuthIdentityType::Cli => "cli",
        AuthIdentityType::Scheduler => "scheduler",
        AuthIdentityType::System => "system",
    }
}

fn auth_identity_from_db(s: &str) -> CoreResult<AuthIdentityType> {
    match s {
        "session" => Ok(AuthIdentityType::Session),
        "api_token" => Ok(AuthIdentityType::ApiToken),
        "cli" => Ok(AuthIdentityType::Cli),
        "scheduler" => Ok(AuthIdentityType::Scheduler),
        "system" => Ok(AuthIdentityType::System),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown audit_logs.auth_identity_type: {other}"),
        )),
    }
}

#[must_use]
fn entry_point_to_db(v: AuditEntryPoint) -> &'static str {
    match v {
        AuditEntryPoint::Ui => "ui",
        AuditEntryPoint::ApiToken => "api_token",
        AuditEntryPoint::Scheduler => "scheduler",
        AuditEntryPoint::Worker => "worker",
        AuditEntryPoint::Cli => "cli",
    }
}

fn entry_point_from_db(s: &str) -> CoreResult<AuditEntryPoint> {
    match s {
        "ui" => Ok(AuditEntryPoint::Ui),
        "api_token" => Ok(AuditEntryPoint::ApiToken),
        "scheduler" => Ok(AuditEntryPoint::Scheduler),
        "worker" => Ok(AuditEntryPoint::Worker),
        "cli" => Ok(AuditEntryPoint::Cli),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown audit_logs.entry_point: {other}"),
        )),
    }
}

#[must_use]
pub fn audit_outcome_to_db(v: AuditOutcome) -> &'static str {
    match v {
        AuditOutcome::Intent => "intent",
        AuditOutcome::Succeeded => "succeeded",
        AuditOutcome::Failed => "failed",
        AuditOutcome::Denied => "denied",
        AuditOutcome::Cancelled => "cancelled",
        AuditOutcome::UnknownOutcome => "unknown_outcome",
    }
}

pub fn audit_outcome_from_db(s: &str) -> CoreResult<AuditOutcome> {
    match s {
        "intent" => Ok(AuditOutcome::Intent),
        "succeeded" => Ok(AuditOutcome::Succeeded),
        "failed" => Ok(AuditOutcome::Failed),
        "denied" => Ok(AuditOutcome::Denied),
        "cancelled" => Ok(AuditOutcome::Cancelled),
        "unknown_outcome" => Ok(AuditOutcome::UnknownOutcome),
        other => Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!("unknown audit_logs.outcome: {other}"),
        )),
    }
}

fn map_sqlx_error(err: sqlx::Error, context: &str) -> CoreError {
    if let sqlx::Error::Database(db_err) = &err {
        if db_err.code().as_deref() == Some("42501") {
            return CoreError::new(
                ErrorCode::Forbidden,
                format!("{context}: permission denied or append-only enforcement triggered"),
            );
        }
        if db_err.code().as_deref() == Some("23505") {
            return CoreError::new(ErrorCode::ResourceConflict, format!("{context}: conflict"));
        }
        if db_err.code().as_deref() == Some("23503") || db_err.code().as_deref() == Some("23514") {
            return CoreError::new(
                ErrorCode::ValidationError,
                format!("{context}: constraint check failed"),
            );
        }
    }
    CoreError::new(ErrorCode::DatabaseError, format!("{context}: {err}"))
}

fn normalize_page_limit(limit: u32) -> i64 {
    let clamped = if limit == 0 {
        DEFAULT_LOG_PAGE_LIMIT
    } else {
        limit.min(MAX_LOG_PAGE_LIMIT)
    };
    i64::from(clamped)
}

fn decode_audit_row(row: &PgRow) -> CoreResult<AuditLogRow> {
    let auth_str: String = row
        .try_get("auth_identity_type")
        .map_err(|e| map_sqlx_error(e, "decode auth_identity_type"))?;
    let ep_str: String = row
        .try_get("entry_point")
        .map_err(|e| map_sqlx_error(e, "decode entry_point"))?;
    let outcome_str: String = row
        .try_get("outcome")
        .map_err(|e| map_sqlx_error(e, "decode outcome"))?;
    let source_ip: Option<IpNet> = row
        .try_get("source_ip")
        .map_err(|e| map_sqlx_error(e, "decode source_ip"))?;

    Ok(AuditLogRow {
        id: row
            .try_get("id")
            .map_err(|e| map_sqlx_error(e, "decode id"))?,
        external_id: row
            .try_get("external_id")
            .map_err(|e| map_sqlx_error(e, "decode external_id"))?,
        occurred_at: row
            .try_get("occurred_at")
            .map_err(|e| map_sqlx_error(e, "decode occurred_at"))?,
        actor_user_id: row
            .try_get::<Option<Uuid>, _>("actor_user_id")
            .map_err(|e| map_sqlx_error(e, "decode actor_user_id"))?
            .map(UserId::from),
        beneficiary_user_id: row
            .try_get::<Option<Uuid>, _>("beneficiary_user_id")
            .map_err(|e| map_sqlx_error(e, "decode beneficiary_user_id"))?
            .map(UserId::from),
        auth_identity_type: auth_identity_from_db(&auth_str)?,
        source_ip: source_ip.map(|net| net.addr()),
        entry_point: entry_point_from_db(&ep_str)?,
        cloud_account_id: row
            .try_get::<Option<Uuid>, _>("cloud_account_id")
            .map_err(|e| map_sqlx_error(e, "decode cloud_account_id"))?
            .map(AccountId::from),
        region: row
            .try_get("region")
            .map_err(|e| map_sqlx_error(e, "decode region"))?,
        instance_id: row
            .try_get::<Option<Uuid>, _>("instance_id")
            .map_err(|e| map_sqlx_error(e, "decode instance_id"))?
            .map(InstanceId::from),
        resource_generation: row
            .try_get("resource_generation")
            .map_err(|e| map_sqlx_error(e, "decode resource_generation"))?,
        action: row
            .try_get("action")
            .map_err(|e| map_sqlx_error(e, "decode action"))?,
        policy_id: row
            .try_get("policy_id")
            .map_err(|e| map_sqlx_error(e, "decode policy_id"))?,
        threshold_evidence: row
            .try_get("threshold_evidence")
            .map_err(|e| map_sqlx_error(e, "decode threshold_evidence"))?,
        before_state: row
            .try_get("before_state")
            .map_err(|e| map_sqlx_error(e, "decode before_state"))?,
        after_state: row
            .try_get("after_state")
            .map_err(|e| map_sqlx_error(e, "decode after_state"))?,
        request_id: row
            .try_get("request_id")
            .map_err(|e| map_sqlx_error(e, "decode request_id"))?,
        aws_request_id: row
            .try_get("aws_request_id")
            .map_err(|e| map_sqlx_error(e, "decode aws_request_id"))?,
        job_id: row
            .try_get::<Option<Uuid>, _>("job_id")
            .map_err(|e| map_sqlx_error(e, "decode job_id"))?
            .map(JobId::from),
        attempt_count: row
            .try_get("attempt_count")
            .map_err(|e| map_sqlx_error(e, "decode attempt_count"))?,
        duration_ms: row
            .try_get("duration_ms")
            .map_err(|e| map_sqlx_error(e, "decode duration_ms"))?,
        outcome: audit_outcome_from_db(&outcome_str)?,
        error_code: row
            .try_get("error_code")
            .map_err(|e| map_sqlx_error(e, "decode error_code"))?,
    })
}

fn decode_cloud_api_row(row: &PgRow) -> CoreResult<CloudApiLogRow> {
    let outcome_str: String = row
        .try_get("outcome")
        .map_err(|e| map_sqlx_error(e, "decode outcome"))?;
    Ok(CloudApiLogRow {
        id: row
            .try_get("id")
            .map_err(|e| map_sqlx_error(e, "decode id"))?,
        occurred_at: row
            .try_get("occurred_at")
            .map_err(|e| map_sqlx_error(e, "decode occurred_at"))?,
        request_id: row
            .try_get("request_id")
            .map_err(|e| map_sqlx_error(e, "decode request_id"))?,
        job_id: row
            .try_get::<Option<Uuid>, _>("job_id")
            .map_err(|e| map_sqlx_error(e, "decode job_id"))?
            .map(JobId::from),
        cloud_account_id: row
            .try_get::<Option<Uuid>, _>("cloud_account_id")
            .map_err(|e| map_sqlx_error(e, "decode cloud_account_id"))?
            .map(AccountId::from),
        region: row
            .try_get("region")
            .map_err(|e| map_sqlx_error(e, "decode region"))?,
        service_name: row
            .try_get("service_name")
            .map_err(|e| map_sqlx_error(e, "decode service_name"))?,
        operation: row
            .try_get("operation")
            .map_err(|e| map_sqlx_error(e, "decode operation"))?,
        aws_request_id: row
            .try_get("aws_request_id")
            .map_err(|e| map_sqlx_error(e, "decode aws_request_id"))?,
        http_status: row
            .try_get("http_status")
            .map_err(|e| map_sqlx_error(e, "decode http_status"))?,
        duration_ms: row
            .try_get("duration_ms")
            .map_err(|e| map_sqlx_error(e, "decode duration_ms"))?,
        throttled: row
            .try_get("throttled")
            .map_err(|e| map_sqlx_error(e, "decode throttled"))?,
        outcome: CloudApiOutcome::from_db_str(&outcome_str)?,
        error_code: row
            .try_get("error_code")
            .map_err(|e| map_sqlx_error(e, "decode error_code"))?,
    })
}

fn decode_login_row(row: &PgRow) -> CoreResult<LoginAuditLogRow> {
    let method_str: String = row
        .try_get("auth_method")
        .map_err(|e| map_sqlx_error(e, "decode auth_method"))?;
    let outcome_str: String = row
        .try_get("outcome")
        .map_err(|e| map_sqlx_error(e, "decode outcome"))?;
    let source_ip: Option<IpNet> = row
        .try_get("source_ip")
        .map_err(|e| map_sqlx_error(e, "decode source_ip"))?;

    Ok(LoginAuditLogRow {
        id: row
            .try_get("id")
            .map_err(|e| map_sqlx_error(e, "decode id"))?,
        occurred_at: row
            .try_get("occurred_at")
            .map_err(|e| map_sqlx_error(e, "decode occurred_at"))?,
        user_id: row
            .try_get::<Option<Uuid>, _>("user_id")
            .map_err(|e| map_sqlx_error(e, "decode user_id"))?
            .map(UserId::from),
        username_attempted: row
            .try_get("username_attempted")
            .map_err(|e| map_sqlx_error(e, "decode username_attempted"))?,
        source_ip: source_ip.map(|net| net.addr()),
        user_agent: row
            .try_get("user_agent")
            .map_err(|e| map_sqlx_error(e, "decode user_agent"))?,
        auth_method: LoginAuthMethod::from_db_str(&method_str)?,
        outcome: LoginOutcome::from_db_str(&outcome_str)?,
        failure_reason: row
            .try_get("failure_reason")
            .map_err(|e| map_sqlx_error(e, "decode failure_reason"))?,
    })
}

// ============================================================================
// C07Repo
// ============================================================================

#[derive(Clone, Debug)]
pub struct C07Repo {
    pool: PgPool,
    system_pool: Option<PgPool>,
}

impl C07Repo {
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

    /// Append an audit row inside an existing RLS/system transaction, enforcing strict pre-write redaction.
    pub async fn append_audit_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        entry: &AuditLogEntry,
    ) -> CoreResult<AuditLogRow> {
        let s = sanitize_audit_entry(entry);
        let external_id = Uuid::new_v4();
        let source_ip = s.source_ip.map(IpNet::from);
        sqlx::query(
            "INSERT INTO audit_logs (
                external_id, occurred_at, actor_user_id, beneficiary_user_id, auth_identity_type,
                source_ip, entry_point, cloud_account_id, region, instance_id,
                resource_generation, action, policy_id, threshold_evidence,
                before_state, after_state, request_id, aws_request_id, job_id,
                attempt_count, duration_ms, outcome, error_code
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9, $10,
                $11, $12, $13, $14,
                $15, $16, $17, $18, $19,
                $20, $21, $22, $23
            )",
        )
        .bind(external_id)
        .bind(s.occurred_at)
        .bind(s.actor_user_id.map(|u| u.0))
        .bind(s.beneficiary_user_id.map(|u| u.0))
        .bind(auth_identity_to_db(s.auth_identity_type))
        .bind(source_ip)
        .bind(entry_point_to_db(s.entry_point))
        .bind(s.cloud_account_id.map(|a| a.0))
        .bind(s.region.as_deref())
        .bind(s.instance_id.map(|i| i.0))
        .bind(s.resource_generation)
        .bind(s.action.as_str())
        .bind(s.policy_id)
        .bind(s.threshold_evidence.as_ref())
        .bind(s.before_state.as_ref())
        .bind(s.after_state.as_ref())
        .bind(s.request_id.as_deref())
        .bind(s.aws_request_id.as_deref())
        .bind(s.job_id.map(|j| j.0))
        .bind(s.attempt_count)
        .bind(s.duration_ms)
        .bind(audit_outcome_to_db(s.outcome))
        .bind(s.error_code.as_deref())
        .execute(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to append audit_logs row"))?;

        let id: i64 =
            sqlx::query_scalar("SELECT currval(pg_get_serial_sequence('audit_logs', 'id'))")
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_sqlx_error(e, "failed to read audit_logs sequence id"))?;

        Ok(AuditLogRow {
            id,
            external_id,
            occurred_at: s.occurred_at,
            actor_user_id: s.actor_user_id,
            beneficiary_user_id: s.beneficiary_user_id,
            auth_identity_type: s.auth_identity_type,
            source_ip: s.source_ip,
            entry_point: s.entry_point,
            cloud_account_id: s.cloud_account_id,
            region: s.region,
            instance_id: s.instance_id,
            resource_generation: s.resource_generation,
            action: s.action,
            policy_id: s.policy_id,
            threshold_evidence: s.threshold_evidence,
            before_state: s.before_state,
            after_state: s.after_state,
            request_id: s.request_id,
            aws_request_id: s.aws_request_id,
            job_id: s.job_id,
            attempt_count: s.attempt_count,
            duration_ms: s.duration_ms,
            outcome: s.outcome,
            error_code: s.error_code,
        })
    }

    /// Append an audit row in a forced-RLS transaction using the provided `DbContext`.
    pub async fn append_audit_with_ctx(
        &self,
        ctx: impl Into<DbContext>,
        entry: &AuditLogEntry,
    ) -> CoreResult<AuditLogRow> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let inserted = Self::append_audit_in_tx(&mut tx, entry).await?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit audit_logs transaction"))?;
        Ok(inserted)
    }

    /// Append an audit row via a specific pool (e.g., `cp_system` or `cp_scanner`) and `DbContext`.
    pub async fn append_audit_on_pool(
        pool: &PgPool,
        ctx: impl Into<DbContext>,
        entry: &AuditLogEntry,
    ) -> CoreResult<AuditLogRow> {
        let mut tx = begin_rls_tx(pool, ctx).await?;
        let inserted = Self::append_audit_in_tx(&mut tx, entry).await?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit audit_logs transaction"))?;
        Ok(inserted)
    }

    /// Append a Cloud API call log row inside an existing transaction, enforcing pre-write redaction.
    pub async fn append_cloud_api_log_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        entry: &NewCloudApiLog,
    ) -> CoreResult<CloudApiLogRow> {
        let s = entry.sanitized();
        sqlx::query(
            "INSERT INTO cloud_api_logs (
                occurred_at, request_id, job_id, cloud_account_id, region,
                service_name, operation, aws_request_id, http_status,
                duration_ms, throttled, outcome, error_code
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9,
                $10, $11, $12, $13
            )",
        )
        .bind(s.occurred_at)
        .bind(s.request_id.as_deref())
        .bind(s.job_id.map(|j| j.0))
        .bind(s.cloud_account_id.map(|a| a.0))
        .bind(s.region.as_deref())
        .bind(s.service_name.as_str())
        .bind(s.operation.as_str())
        .bind(s.aws_request_id.as_deref())
        .bind(s.http_status)
        .bind(s.duration_ms)
        .bind(s.throttled)
        .bind(s.outcome.as_db_str())
        .bind(s.error_code.as_deref())
        .execute(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to append cloud_api_logs row"))?;

        let id: i64 =
            sqlx::query_scalar("SELECT currval(pg_get_serial_sequence('cloud_api_logs', 'id'))")
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_sqlx_error(e, "failed to read cloud_api_logs sequence id"))?;

        Ok(CloudApiLogRow {
            id,
            occurred_at: s.occurred_at,
            request_id: s.request_id,
            job_id: s.job_id,
            cloud_account_id: s.cloud_account_id,
            region: s.region,
            service_name: s.service_name,
            operation: s.operation,
            aws_request_id: s.aws_request_id,
            http_status: s.http_status,
            duration_ms: s.duration_ms,
            throttled: s.throttled,
            outcome: s.outcome,
            error_code: s.error_code,
        })
    }

    /// Append a Cloud API call log row using the provided `DbContext`.
    pub async fn append_cloud_api_log(
        &self,
        ctx: impl Into<DbContext>,
        entry: &NewCloudApiLog,
    ) -> CoreResult<CloudApiLogRow> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let inserted = Self::append_cloud_api_log_in_tx(&mut tx, entry).await?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit cloud_api_logs transaction"))?;
        Ok(inserted)
    }

    /// Append a Cloud API call log row via a specific pool (`cp_system`, `cp_scanner`, or `cp_app`).
    pub async fn append_cloud_api_log_on_pool(
        pool: &PgPool,
        ctx: impl Into<DbContext>,
        entry: &NewCloudApiLog,
    ) -> CoreResult<CloudApiLogRow> {
        let mut tx = begin_rls_tx(pool, ctx).await?;
        let inserted = Self::append_cloud_api_log_in_tx(&mut tx, entry).await?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit cloud_api_logs transaction"))?;
        Ok(inserted)
    }

    /// Append a login audit log row inside an existing transaction, enforcing pre-write redaction.
    pub async fn append_login_audit_log_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        entry: &NewLoginAuditLog,
    ) -> CoreResult<LoginAuditLogRow> {
        let s = entry.sanitized();
        let source_ip = s.source_ip.map(IpNet::from);
        sqlx::query(
            "INSERT INTO login_audit_logs (
                occurred_at, user_id, username_attempted, source_ip,
                user_agent, auth_method, outcome, failure_reason
            ) VALUES (
                $1, $2, $3, $4,
                $5, $6, $7, $8
            )",
        )
        .bind(s.occurred_at)
        .bind(s.user_id.map(|u| u.0))
        .bind(s.username_attempted.as_str())
        .bind(source_ip)
        .bind(s.user_agent.as_str())
        .bind(s.auth_method.as_db_str())
        .bind(s.outcome.as_db_str())
        .bind(s.failure_reason.as_deref())
        .execute(&mut **tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to append login_audit_logs row"))?;

        let id: i64 =
            sqlx::query_scalar("SELECT currval(pg_get_serial_sequence('login_audit_logs', 'id'))")
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_sqlx_error(e, "failed to read login_audit_logs sequence id"))?;

        Ok(LoginAuditLogRow {
            id,
            occurred_at: s.occurred_at,
            user_id: s.user_id,
            username_attempted: s.username_attempted,
            source_ip: s.source_ip,
            user_agent: s.user_agent,
            auth_method: s.auth_method,
            outcome: s.outcome,
            failure_reason: s.failure_reason,
        })
    }

    /// Append a login audit log row using the provided `DbContext` (e.g. `DbContext::auth_scope()`).
    pub async fn append_login_audit_log(
        &self,
        ctx: impl Into<DbContext>,
        entry: &NewLoginAuditLog,
    ) -> CoreResult<LoginAuditLogRow> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let inserted = Self::append_login_audit_log_in_tx(&mut tx, entry).await?;
        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit login_audit_logs transaction"))?;
        Ok(inserted)
    }

    /// Query `audit_logs` under forced RLS with keyset pagination (`limit + 1` rows returned).
    pub async fn query_audit_logs(
        &self,
        ctx: impl Into<DbContext>,
        filter: &AuditLogFilter,
    ) -> CoreResult<Vec<AuditLogRow>> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let limit_plus_one = normalize_page_limit(filter.limit) + 1;

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT id, external_id, occurred_at, actor_user_id, beneficiary_user_id,
                    auth_identity_type, source_ip, entry_point, cloud_account_id, region,
                    instance_id, resource_generation, action, policy_id, threshold_evidence,
                    before_state, after_state, request_id, aws_request_id, job_id,
                    attempt_count, duration_ms, outcome, error_code
             FROM audit_logs
             WHERE 1=1",
        );

        if let Some(ref action) = filter.action {
            qb.push(" AND action = ");
            qb.push_bind(action);
        }
        if let Some(resource_id) = filter.resource_id {
            qb.push(" AND instance_id = ");
            qb.push_bind(resource_id.0);
        }
        if let Some(ref request_id) = filter.request_id {
            qb.push(" AND request_id = ");
            qb.push_bind(request_id);
        }
        if let Some(ref aws_request_id) = filter.aws_request_id {
            qb.push(" AND aws_request_id = ");
            qb.push_bind(aws_request_id);
        }
        if let Some(job_id) = filter.job_id {
            qb.push(" AND job_id = ");
            qb.push_bind(job_id.0);
        }
        if let Some(ref outcomes) = filter.outcomes {
            if !outcomes.is_empty() {
                let list: Vec<&str> = outcomes.iter().copied().map(audit_outcome_to_db).collect();
                qb.push(" AND outcome = ANY(");
                qb.push_bind(list);
                qb.push(")");
            }
        }
        if let Some(actor_id) = filter.actor_user_id {
            qb.push(" AND actor_user_id = ");
            qb.push_bind(actor_id.0);
        }
        if let Some(beneficiary_id) = filter.beneficiary_user_id {
            qb.push(" AND beneficiary_user_id = ");
            qb.push_bind(beneficiary_id.0);
        }
        if let Some(start) = filter.start {
            qb.push(" AND occurred_at >= ");
            qb.push_bind(start);
        }
        if let Some(end) = filter.end {
            qb.push(" AND occurred_at <= ");
            qb.push_bind(end);
        }
        if let Some(cursor) = filter.cursor {
            match filter.sort_dir {
                SortDir::Desc => {
                    qb.push(" AND (occurred_at, id) < (");
                    qb.push_bind(cursor.occurred_at);
                    qb.push(", ");
                    qb.push_bind(cursor.id);
                    qb.push(")");
                }
                SortDir::Asc => {
                    qb.push(" AND (occurred_at, id) > (");
                    qb.push_bind(cursor.occurred_at);
                    qb.push(", ");
                    qb.push_bind(cursor.id);
                    qb.push(")");
                }
            }
        }

        match filter.sort_dir {
            SortDir::Desc => qb.push(" ORDER BY occurred_at DESC, id DESC"),
            SortDir::Asc => qb.push(" ORDER BY occurred_at ASC, id ASC"),
        };
        qb.push(" LIMIT ");
        qb.push_bind(limit_plus_one);

        let rows = qb
            .build()
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "failed to query audit_logs"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit audit_logs query"))?;

        rows.iter().map(decode_audit_row).collect()
    }

    /// Query `cloud_api_logs` under forced RLS with keyset pagination (`limit + 1` rows returned).
    pub async fn query_cloud_api_logs(
        &self,
        ctx: impl Into<DbContext>,
        filter: &CloudApiLogFilter,
    ) -> CoreResult<Vec<CloudApiLogRow>> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let limit_plus_one = normalize_page_limit(filter.limit) + 1;

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT id, occurred_at, request_id, job_id, cloud_account_id, region,
                    service_name, operation, aws_request_id, http_status,
                    duration_ms, throttled, outcome, error_code
             FROM cloud_api_logs
             WHERE 1=1",
        );

        if let Some(account_id) = filter.account_id {
            qb.push(" AND cloud_account_id = ");
            qb.push_bind(account_id.0);
        }
        if let Some(throttled) = filter.throttled {
            qb.push(" AND throttled = ");
            qb.push_bind(throttled);
        }
        if let Some(ref request_id) = filter.request_id {
            qb.push(" AND request_id = ");
            qb.push_bind(request_id);
        }
        if let Some(job_id) = filter.job_id {
            qb.push(" AND job_id = ");
            qb.push_bind(job_id.0);
        }
        if let Some(ref aws_request_id) = filter.aws_request_id {
            qb.push(" AND aws_request_id = ");
            qb.push_bind(aws_request_id);
        }
        if let Some(ref service_name) = filter.service_name {
            qb.push(" AND service_name = ");
            qb.push_bind(service_name);
        }
        if let Some(ref operation) = filter.operation {
            qb.push(" AND operation = ");
            qb.push_bind(operation);
        }
        if let Some(start) = filter.start {
            qb.push(" AND occurred_at >= ");
            qb.push_bind(start);
        }
        if let Some(end) = filter.end {
            qb.push(" AND occurred_at <= ");
            qb.push_bind(end);
        }
        if let Some(cursor) = filter.cursor {
            match filter.sort_dir {
                SortDir::Desc => {
                    qb.push(" AND (occurred_at, id) < (");
                    qb.push_bind(cursor.occurred_at);
                    qb.push(", ");
                    qb.push_bind(cursor.id);
                    qb.push(")");
                }
                SortDir::Asc => {
                    qb.push(" AND (occurred_at, id) > (");
                    qb.push_bind(cursor.occurred_at);
                    qb.push(", ");
                    qb.push_bind(cursor.id);
                    qb.push(")");
                }
            }
        }

        match filter.sort_dir {
            SortDir::Desc => qb.push(" ORDER BY occurred_at DESC, id DESC"),
            SortDir::Asc => qb.push(" ORDER BY occurred_at ASC, id ASC"),
        };
        qb.push(" LIMIT ");
        qb.push_bind(limit_plus_one);

        let rows = qb
            .build()
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "failed to query cloud_api_logs"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit cloud_api_logs query"))?;

        rows.iter().map(decode_cloud_api_row).collect()
    }

    /// Query `login_audit_logs` under forced RLS with keyset pagination (`limit + 1` rows returned).
    pub async fn query_login_audit_logs(
        &self,
        ctx: impl Into<DbContext>,
        filter: &LoginLogFilter,
    ) -> CoreResult<Vec<LoginAuditLogRow>> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;
        let limit_plus_one = normalize_page_limit(filter.limit) + 1;

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            "SELECT id, occurred_at, user_id, username_attempted, source_ip,
                    user_agent, auth_method, outcome, failure_reason
             FROM login_audit_logs
             WHERE 1=1",
        );

        if let Some(user_id) = filter.user_id {
            qb.push(" AND user_id = ");
            qb.push_bind(user_id.0);
        }
        if let Some(method) = filter.auth_method {
            qb.push(" AND auth_method = ");
            qb.push_bind(method.as_db_str());
        }
        if let Some(outcome) = filter.outcome {
            qb.push(" AND outcome = ");
            qb.push_bind(outcome.as_db_str());
        }
        if let Some(start) = filter.start {
            qb.push(" AND occurred_at >= ");
            qb.push_bind(start);
        }
        if let Some(end) = filter.end {
            qb.push(" AND occurred_at <= ");
            qb.push_bind(end);
        }
        if let Some(cursor) = filter.cursor {
            match filter.sort_dir {
                SortDir::Desc => {
                    qb.push(" AND (occurred_at, id) < (");
                    qb.push_bind(cursor.occurred_at);
                    qb.push(", ");
                    qb.push_bind(cursor.id);
                    qb.push(")");
                }
                SortDir::Asc => {
                    qb.push(" AND (occurred_at, id) > (");
                    qb.push_bind(cursor.occurred_at);
                    qb.push(", ");
                    qb.push_bind(cursor.id);
                    qb.push(")");
                }
            }
        }

        match filter.sort_dir {
            SortDir::Desc => qb.push(" ORDER BY occurred_at DESC, id DESC"),
            SortDir::Asc => qb.push(" ORDER BY occurred_at ASC, id ASC"),
        };
        qb.push(" LIMIT ");
        qb.push_bind(limit_plus_one);

        let rows = qb
            .build()
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "failed to query login_audit_logs"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit login_audit_logs query"))?;

        rows.iter().map(decode_login_row).collect()
    }

    /// Correlate `request_id -> job_id -> aws_request_id` across `audit_logs` and `cloud_api_logs`
    /// inside a forced-RLS transaction.
    pub async fn correlate_by_request_id(
        &self,
        ctx: impl Into<DbContext>,
        request_id: &str,
    ) -> CoreResult<CorrelationTrace> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let audit_pg_rows = sqlx::query(
            "SELECT id, external_id, occurred_at, actor_user_id, beneficiary_user_id,
                    auth_identity_type, source_ip, entry_point, cloud_account_id, region,
                    instance_id, resource_generation, action, policy_id, threshold_evidence,
                    before_state, after_state, request_id, aws_request_id, job_id,
                    attempt_count, duration_ms, outcome, error_code
             FROM audit_logs
             WHERE request_id = $1
             ORDER BY occurred_at ASC, id ASC",
        )
        .bind(request_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to correlate audit_logs by request_id"))?;

        let audit_logs: Vec<AuditLogRow> = audit_pg_rows
            .iter()
            .map(decode_audit_row)
            .collect::<CoreResult<Vec<_>>>()?;

        let mut job_id_set: BTreeSet<Uuid> = audit_logs
            .iter()
            .filter_map(|r| r.job_id.map(|j| j.0))
            .collect();
        let job_uuids: Vec<Uuid> = job_id_set.iter().copied().collect();

        let cloud_pg_rows = sqlx::query(
            "SELECT id, occurred_at, request_id, job_id, cloud_account_id, region,
                    service_name, operation, aws_request_id, http_status,
                    duration_ms, throttled, outcome, error_code
             FROM cloud_api_logs
             WHERE request_id = $1 OR (cardinality($2::uuid[]) > 0 AND job_id = ANY($2::uuid[]))
             ORDER BY occurred_at ASC, id ASC",
        )
        .bind(request_id)
        .bind(&job_uuids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to correlate cloud_api_logs by request_id"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit correlation query"))?;

        let cloud_api_logs: Vec<CloudApiLogRow> = cloud_pg_rows
            .iter()
            .map(decode_cloud_api_row)
            .collect::<CoreResult<Vec<_>>>()?;

        for c in &cloud_api_logs {
            if let Some(jid) = c.job_id {
                job_id_set.insert(jid.0);
            }
        }

        let mut aws_req_set: BTreeSet<String> = BTreeSet::new();
        for a in &audit_logs {
            if let Some(ref aws_id) = a.aws_request_id {
                aws_req_set.insert(aws_id.clone());
            }
        }
        for c in &cloud_api_logs {
            if let Some(ref aws_id) = c.aws_request_id {
                aws_req_set.insert(aws_id.clone());
            }
        }

        Ok(CorrelationTrace {
            request_id: Some(request_id.to_string()),
            job_ids: job_id_set.into_iter().map(JobId::from).collect(),
            aws_request_ids: aws_req_set.into_iter().collect(),
            audit_logs,
            cloud_api_logs,
        })
    }

    /// Correlate `job_id -> request_id / aws_request_id` across `audit_logs` and `cloud_api_logs`.
    pub async fn correlate_by_job_id(
        &self,
        ctx: impl Into<DbContext>,
        job_id: JobId,
    ) -> CoreResult<CorrelationTrace> {
        let mut tx = begin_rls_tx(&self.pool, ctx).await?;

        let audit_pg_rows = sqlx::query(
            "SELECT id, external_id, occurred_at, actor_user_id, beneficiary_user_id,
                    auth_identity_type, source_ip, entry_point, cloud_account_id, region,
                    instance_id, resource_generation, action, policy_id, threshold_evidence,
                    before_state, after_state, request_id, aws_request_id, job_id,
                    attempt_count, duration_ms, outcome, error_code
             FROM audit_logs
             WHERE job_id = $1
             ORDER BY occurred_at ASC, id ASC",
        )
        .bind(job_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to correlate audit_logs by job_id"))?;

        let audit_logs: Vec<AuditLogRow> = audit_pg_rows
            .iter()
            .map(decode_audit_row)
            .collect::<CoreResult<Vec<_>>>()?;

        let cloud_pg_rows = sqlx::query(
            "SELECT id, occurred_at, request_id, job_id, cloud_account_id, region,
                    service_name, operation, aws_request_id, http_status,
                    duration_ms, throttled, outcome, error_code
             FROM cloud_api_logs
             WHERE job_id = $1
             ORDER BY occurred_at ASC, id ASC",
        )
        .bind(job_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to correlate cloud_api_logs by job_id"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit job correlation query"))?;

        let cloud_api_logs: Vec<CloudApiLogRow> = cloud_pg_rows
            .iter()
            .map(decode_cloud_api_row)
            .collect::<CoreResult<Vec<_>>>()?;

        let request_id = audit_logs
            .iter()
            .find_map(|a| a.request_id.clone())
            .or_else(|| cloud_api_logs.iter().find_map(|c| c.request_id.clone()));

        let mut aws_req_set: BTreeSet<String> = BTreeSet::new();
        for a in &audit_logs {
            if let Some(ref aws_id) = a.aws_request_id {
                aws_req_set.insert(aws_id.clone());
            }
        }
        for c in &cloud_api_logs {
            if let Some(ref aws_id) = c.aws_request_id {
                aws_req_set.insert(aws_id.clone());
            }
        }

        Ok(CorrelationTrace {
            request_id,
            job_ids: vec![job_id],
            aws_request_ids: aws_req_set.into_iter().collect(),
            audit_logs,
            cloud_api_logs,
        })
    }

    // ========================================================================
    // Archiver & Data Retention (cp_system + app.system_scope = 'archiver')
    // ========================================================================

    /// Read a retention policy row under forced RLS.
    pub async fn get_retention_policy(
        pool: &PgPool,
        ctx: impl Into<DbContext>,
        dataset_name: &str,
    ) -> CoreResult<Option<DataRetentionPolicyRow>> {
        if !ALLOWED_RETENTION_DATASETS.contains(&dataset_name) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported retention dataset: {dataset_name}"),
            ));
        }
        let mut tx = begin_rls_tx(pool, ctx).await?;
        let row = sqlx::query(
            "SELECT dataset_name, retain_days, require_billing_archive,
                    last_archived_before, last_pruned_at, updated_at
             FROM data_retention_policies
             WHERE dataset_name = $1",
        )
        .bind(dataset_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to load data_retention_policies"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit retention policy read"))?;

        row.map(|r| {
            Ok(DataRetentionPolicyRow {
                dataset_name: r
                    .try_get("dataset_name")
                    .map_err(|e| map_sqlx_error(e, "decode dataset_name"))?,
                retain_days: r
                    .try_get("retain_days")
                    .map_err(|e| map_sqlx_error(e, "decode retain_days"))?,
                require_billing_archive: r
                    .try_get("require_billing_archive")
                    .map_err(|e| map_sqlx_error(e, "decode require_billing_archive"))?,
                last_archived_before: r
                    .try_get("last_archived_before")
                    .map_err(|e| map_sqlx_error(e, "decode last_archived_before"))?,
                last_pruned_at: r
                    .try_get("last_pruned_at")
                    .map_err(|e| map_sqlx_error(e, "decode last_pruned_at"))?,
                updated_at: r
                    .try_get("updated_at")
                    .map_err(|e| map_sqlx_error(e, "decode updated_at"))?,
            })
        })
        .transpose()
    }

    /// Update a retention policy's `retain_days` and `require_billing_archive` (`super_admin` or `archiver`).
    pub async fn update_retention_policy(
        pool: &PgPool,
        ctx: impl Into<DbContext>,
        dataset_name: &str,
        retain_days: i32,
        require_billing_archive: bool,
    ) -> CoreResult<DataRetentionPolicyRow> {
        if !ALLOWED_RETENTION_DATASETS.contains(&dataset_name) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported retention dataset: {dataset_name}"),
            ));
        }
        if retain_days < 1 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "retain_days must be >= 1",
            ));
        }
        let mut tx = begin_rls_tx(pool, ctx).await?;
        let r = sqlx::query(
            "UPDATE data_retention_policies
             SET retain_days = $2,
                 require_billing_archive = $3,
                 updated_at = now()
             WHERE dataset_name = $1
             RETURNING dataset_name, retain_days, require_billing_archive,
                       last_archived_before, last_pruned_at, updated_at",
        )
        .bind(dataset_name)
        .bind(retain_days)
        .bind(require_billing_archive)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to update data_retention_policies"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit retention policy update"))?;

        Ok(DataRetentionPolicyRow {
            dataset_name: r
                .try_get("dataset_name")
                .map_err(|e| map_sqlx_error(e, "decode dataset_name"))?,
            retain_days: r
                .try_get("retain_days")
                .map_err(|e| map_sqlx_error(e, "decode retain_days"))?,
            require_billing_archive: r
                .try_get("require_billing_archive")
                .map_err(|e| map_sqlx_error(e, "decode require_billing_archive"))?,
            last_archived_before: r
                .try_get("last_archived_before")
                .map_err(|e| map_sqlx_error(e, "decode last_archived_before"))?,
            last_pruned_at: r
                .try_get("last_pruned_at")
                .map_err(|e| map_sqlx_error(e, "decode last_pruned_at"))?,
            updated_at: r
                .try_get("updated_at")
                .map_err(|e| map_sqlx_error(e, "decode updated_at"))?,
        })
    }

    /// Upsert a billing period archive record (`super_admin` or `cp_system` `archiver`).
    pub async fn upsert_billing_period_archive(
        pool: &PgPool,
        ctx: impl Into<DbContext>,
        billing_period_month: NaiveDate,
        archive_status: &str,
        archive_checksum_sha256: Option<&[u8]>,
        archived_at: Option<DateTime<Utc>>,
    ) -> CoreResult<BillingPeriodArchiveRow> {
        if !matches!(archive_status, "open" | "closing" | "archived_verified") {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid archive_status: {archive_status}"),
            ));
        }
        let mut tx = begin_rls_tx(pool, ctx).await?;
        let r = sqlx::query(
            "INSERT INTO billing_period_archives (
                billing_period_month, archive_status, archive_checksum_sha256, archived_at
             ) VALUES ($1, $2, $3, $4)
             ON CONFLICT (billing_period_month) DO UPDATE SET
                archive_status = EXCLUDED.archive_status,
                archive_checksum_sha256 = EXCLUDED.archive_checksum_sha256,
                archived_at = EXCLUDED.archived_at,
                updated_at = now()
             RETURNING billing_period_month, archive_status, archive_checksum_sha256, archived_at, updated_at",
        )
        .bind(billing_period_month)
        .bind(archive_status)
        .bind(archive_checksum_sha256)
        .bind(archived_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to upsert billing_period_archives"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit billing_period_archives upsert"))?;

        Ok(BillingPeriodArchiveRow {
            billing_period_month: r
                .try_get("billing_period_month")
                .map_err(|e| map_sqlx_error(e, "decode month"))?,
            archive_status: r
                .try_get("archive_status")
                .map_err(|e| map_sqlx_error(e, "decode archive_status"))?,
            archive_checksum_sha256: r
                .try_get("archive_checksum_sha256")
                .map_err(|e| map_sqlx_error(e, "decode checksum"))?,
            archived_at: r
                .try_get("archived_at")
                .map_err(|e| map_sqlx_error(e, "decode archived_at"))?,
            updated_at: r
                .try_get("updated_at")
                .map_err(|e| map_sqlx_error(e, "decode updated_at"))?,
        })
    }

    /// Execute retention pruning ONLY under `cp_system` (`archiver` scope) AFTER verifying
    /// billing-period archive completeness for every affected billing period month.
    pub async fn prune_dataset_with_retention(
        system_pool: &PgPool,
        dataset_name: &str,
        now: DateTime<Utc>,
        force_billing_archive_check: bool,
    ) -> CoreResult<RetentionPruneReport> {
        if !ALLOWED_RETENTION_DATASETS.contains(&dataset_name) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported retention dataset: {dataset_name}"),
            ));
        }

        let mut tx = begin_archiver_tx(system_pool).await?;

        // Strictly verify active PostgreSQL session role & scope inside the transaction.
        let role_row = sqlx::query(
            "SELECT current_user::text AS pg_user, NULLIF(current_setting('app.system_scope', true), '') AS scope",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to verify archiver execution context"))?;
        let pg_user: String = role_row
            .try_get("pg_user")
            .map_err(|e| map_sqlx_error(e, "decode pg_user"))?;
        let scope: Option<String> = role_row
            .try_get("scope")
            .map_err(|e| map_sqlx_error(e, "decode scope"))?;
        if !matches!(pg_user.as_str(), "cp_system" | "cp_migrator")
            || scope.as_deref() != Some("archiver")
        {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                format!(
                    "retention pruning requires cp_system with archiver scope (got user={pg_user}, scope={scope:?})"
                ),
            ));
        }

        let policy_row = sqlx::query(
            "SELECT retain_days, require_billing_archive
             FROM data_retention_policies
             WHERE dataset_name = $1
             FOR UPDATE",
        )
        .bind(dataset_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to lock retention policy"))?
        .ok_or_else(|| {
            CoreError::new(
                ErrorCode::NotFound,
                format!("retention policy not found for dataset {dataset_name}"),
            )
        })?;

        let retain_days: i32 = policy_row
            .try_get("retain_days")
            .map_err(|e| map_sqlx_error(e, "decode retain_days"))?;
        let policy_requires_archive: bool = policy_row
            .try_get("require_billing_archive")
            .map_err(|e| map_sqlx_error(e, "decode require_billing_archive"))?;
        let require_archive = policy_requires_archive || force_billing_archive_check;
        let cutoff = now - Duration::days(i64::from(retain_days));

        let (months_sql, delete_sql) = retention_dataset_sql(dataset_name)?;

        let candidate_months: Vec<NaiveDate> = sqlx::query_scalar(months_sql)
            .bind(cutoff)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "failed to inspect candidate retention months"))?;

        let mut verified_months = Vec::with_capacity(candidate_months.len());
        for month in &candidate_months {
            let archive_row = sqlx::query(
                "SELECT archive_status, archive_checksum_sha256, archived_at
                 FROM billing_period_archives
                 WHERE billing_period_month = $1",
            )
            .bind(month)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "failed to inspect billing_period_archives"))?;

            match archive_row {
                Some(row) => {
                    let status: String = row
                        .try_get("archive_status")
                        .map_err(|e| map_sqlx_error(e, "decode archive_status"))?;
                    let checksum: Option<Vec<u8>> = row
                        .try_get("archive_checksum_sha256")
                        .map_err(|e| map_sqlx_error(e, "decode archive_checksum_sha256"))?;
                    let archived_at: Option<DateTime<Utc>> = row
                        .try_get("archived_at")
                        .map_err(|e| map_sqlx_error(e, "decode archived_at"))?;

                    let is_complete = status == "archived_verified"
                        && checksum.as_ref().is_some_and(|c| c.len() == 32)
                        && archived_at.is_some();

                    if !is_complete {
                        return Err(CoreError::new(
                            ErrorCode::ResourceConflict,
                            format!(
                                "retention purge blocked: billing period archive for {month} has status '{status}' and is incomplete"
                            ),
                        )
                        .with_detail("billing_period_month", month.to_string()));
                    }
                    verified_months.push(*month);
                }
                None if require_archive => {
                    return Err(CoreError::new(
                        ErrorCode::ResourceConflict,
                        format!(
                            "retention purge blocked: missing verified billing period archive for {month}"
                        ),
                    )
                    .with_detail("billing_period_month", month.to_string()));
                }
                None => {}
            }
        }

        let res = sqlx::query(delete_sql)
            .bind(cutoff)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "failed to delete expired retention rows"))?;
        let deleted_rows = res.rows_affected();

        sqlx::query(
            "UPDATE data_retention_policies
             SET last_pruned_at = $2,
                 last_archived_before = CASE
                     WHEN $3 THEN GREATEST(COALESCE(last_archived_before, $1), $1)
                     ELSE last_archived_before
                 END,
                 updated_at = now()
             WHERE dataset_name = $4",
        )
        .bind(cutoff)
        .bind(now)
        .bind(require_archive)
        .bind(dataset_name)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "failed to update retention policy metadata"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "failed to commit retention purge"))?;

        Ok(RetentionPruneReport {
            dataset_name: dataset_name.to_string(),
            cutoff,
            deleted_rows,
            verified_months,
        })
    }
}

fn retention_dataset_sql(dataset_name: &str) -> CoreResult<(&'static str, &'static str)> {
    match dataset_name {
        "audit_logs" => Ok((
            "SELECT DISTINCT (date_trunc('month', occurred_at AT TIME ZONE 'UTC'))::date AS m
             FROM audit_logs WHERE occurred_at < $1 ORDER BY m",
            "DELETE FROM audit_logs WHERE occurred_at < $1",
        )),
        "cloud_api_logs" => Ok((
            "SELECT DISTINCT (date_trunc('month', occurred_at AT TIME ZONE 'UTC'))::date AS m
             FROM cloud_api_logs WHERE occurred_at < $1 ORDER BY m",
            "DELETE FROM cloud_api_logs WHERE occurred_at < $1",
        )),
        "login_audit_logs" => Ok((
            "SELECT DISTINCT (date_trunc('month', occurred_at AT TIME ZONE 'UTC'))::date AS m
             FROM login_audit_logs WHERE occurred_at < $1 ORDER BY m",
            "DELETE FROM login_audit_logs WHERE occurred_at < $1",
        )),
        "traffic_metric_buckets_300s" => Ok((
            "SELECT DISTINCT (date_trunc('month', bucket_start AT TIME ZONE 'UTC'))::date AS m
             FROM traffic_metric_buckets_300s WHERE bucket_start < $1 ORDER BY m",
            "DELETE FROM traffic_metric_buckets_300s WHERE bucket_start < $1",
        )),
        "traffic_rollups_hourly" => Ok((
            "SELECT DISTINCT (date_trunc('month', bucket_hour AT TIME ZONE 'UTC'))::date AS m
             FROM traffic_rollups_hourly WHERE bucket_hour < $1 ORDER BY m",
            "DELETE FROM traffic_rollups_hourly WHERE bucket_hour < $1",
        )),
        "traffic_rollups_daily" => Ok((
            "SELECT DISTINCT (date_trunc('month', bucket_day::timestamp AT TIME ZONE 'UTC'))::date AS m
             FROM traffic_rollups_daily WHERE bucket_day < ($1 AT TIME ZONE 'UTC')::date ORDER BY m",
            "DELETE FROM traffic_rollups_daily WHERE bucket_day < ($1 AT TIME ZONE 'UTC')::date",
        )),
        "jobs" => Ok((
            "SELECT DISTINCT (date_trunc('month', created_at AT TIME ZONE 'UTC'))::date AS m
             FROM jobs WHERE created_at < $1 AND status IN ('succeeded', 'failed', 'cancelled') ORDER BY m",
            "DELETE FROM jobs WHERE created_at < $1 AND status IN ('succeeded', 'failed', 'cancelled')",
        )),
        "notification_outbox" => Ok((
            "SELECT DISTINCT (date_trunc('month', created_at AT TIME ZONE 'UTC'))::date AS m
             FROM notification_outbox WHERE created_at < $1 AND status IN ('sent', 'failed', 'dead_letter') ORDER BY m",
            "DELETE FROM notification_outbox WHERE created_at < $1 AND status IN ('sent', 'failed', 'dead_letter')",
        )),
        "backup_records" => Ok((
            "SELECT DISTINCT (date_trunc('month', started_at AT TIME ZONE 'UTC'))::date AS m
             FROM backup_records WHERE started_at < $1 AND status IN ('expired', 'failed') ORDER BY m",
            "DELETE FROM backup_records WHERE started_at < $1 AND status IN ('expired', 'failed')",
        )),
        other => Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("unsupported retention dataset: {other}"),
        )),
    }
}

#[async_trait]
impl AuditRepo for C07Repo {
    async fn append_audit(&self, entry: &AuditLogEntry) -> CoreResult<()> {
        if matches!(
            entry.entry_point,
            AuditEntryPoint::Worker | AuditEntryPoint::Scheduler
        ) {
            if let Some(ref sys_pool) = self.system_pool {
                let ctx = match entry.entry_point {
                    AuditEntryPoint::Scheduler => DbContext::scheduler_scope(),
                    _ => DbContext::worker_scope(),
                };
                Self::append_audit_on_pool(sys_pool, ctx, entry).await?;
                return Ok(());
            }
        }

        let ctx = match entry.actor_user_id {
            Some(uid) => DbContext::for_user(uid, Role::Member),
            None => DbContext::auth_scope(),
        };
        self.append_audit_with_ctx(ctx, entry).await?;
        Ok(())
    }
}
