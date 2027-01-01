//! Task C07: Intent/outcome/AWS request ID audit recording, RLS-scoped search,
//! streaming redacted export, bounded system log store, and retention/archiver service (`LOG-01`).

use chrono::{DateTime, Utc};
use cp_core::{
    AccountId, ApiTokenId, AuditEntryPoint, AuditLogEntry, AuditOutcome, AuthIdentityType,
    AuthPrincipal, CoreError, CoreResult, ErrorCode, InstanceId, JobId, JobStatus, Role, SortDir,
    UserId,
};
use cp_db::db::DbContext;
pub use cp_db::repos::c07::{
    sanitize_audit_entry, sanitize_json_value, sanitize_text, strip_control_chars, AuditLogFilter,
    AuditLogRow, BillingPeriodArchiveRow, C07Repo, CloudApiLogFilter, CloudApiLogRow,
    CloudApiOutcome, CorrelationTrace, DataRetentionPolicyRow, LoginAuditLogRow, LoginAuthMethod,
    LoginLogFilter, LoginOutcome, NewCloudApiLog, NewLoginAuditLog, RetentionPruneReport,
    TimelineCursor,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use ulid::Ulid;
use uuid::Uuid;

/// Maximum rows fetched per streaming export batch to bound memory usage (matches `MAX_LOG_PAGE_LIMIT`).
pub const EXPORT_BATCH_SIZE: u32 = 200;
/// Maximum cached export jobs in [`LogExportStore`].
const MAX_CACHED_EXPORT_JOBS: usize = 256;
/// Maximum cached system log entries in [`SystemLogStore`].
const MAX_SYSTEM_LOG_ENTRIES: usize = 5_000;

/// Contract readiness marker preserved from Stage GA.
pub fn audit_module_ready() -> CoreResult<()> {
    Ok(())
}

// ============================================================================
// Pure Domain Redaction Re-exports & Helpers
// ============================================================================

/// Redact secrets, tokens, private keys, webhook credentials, and startup scripts in text.
#[must_use]
pub fn redact_text(input: &str) -> String {
    sanitize_text(input)
}

/// Redact sensitive keys and embedded secrets recursively in JSON values.
#[must_use]
pub fn redact_json(value: &Value) -> Value {
    sanitize_json_value(value)
}

/// Redact all sensitive fields of an [`AuditLogRow`] prior to serialization or export.
#[must_use]
pub fn redact_audit_row(row: &AuditLogRow) -> AuditLogRow {
    let mut out = row.clone();
    out.action = strip_control_chars(&sanitize_text(&out.action));
    out.region = out
        .region
        .as_deref()
        .map(|s| strip_control_chars(&sanitize_text(s)));
    out.request_id = out
        .request_id
        .as_deref()
        .map(|s| strip_control_chars(&sanitize_text(s)));
    out.aws_request_id = out
        .aws_request_id
        .as_deref()
        .map(|s| strip_control_chars(&sanitize_text(s)));
    out.error_code = out
        .error_code
        .as_deref()
        .map(|s| strip_control_chars(&sanitize_text(s)));
    out.threshold_evidence = out.threshold_evidence.as_ref().map(sanitize_json_value);
    out.before_state = out.before_state.as_ref().map(sanitize_json_value);
    out.after_state = out.after_state.as_ref().map(sanitize_json_value);
    out
}

/// Redact all sensitive fields of a [`CloudApiLogRow`] prior to serialization or export.
#[must_use]
pub fn redact_cloud_api_row(row: &CloudApiLogRow) -> CloudApiLogRow {
    let mut out = row.clone();
    out.request_id = out
        .request_id
        .as_deref()
        .map(|s| strip_control_chars(&sanitize_text(s)));
    out.region = out
        .region
        .as_deref()
        .map(|s| strip_control_chars(&sanitize_text(s)));
    out.service_name = strip_control_chars(&sanitize_text(&out.service_name));
    out.operation = strip_control_chars(&sanitize_text(&out.operation));
    out.aws_request_id = out
        .aws_request_id
        .as_deref()
        .map(|s| strip_control_chars(&sanitize_text(s)));
    out.error_code = out
        .error_code
        .as_deref()
        .map(|s| strip_control_chars(&sanitize_text(s)));
    out
}

/// Redact all sensitive fields of a [`LoginAuditLogRow`] prior to serialization or export.
#[must_use]
pub fn redact_login_row(row: &LoginAuditLogRow) -> LoginAuditLogRow {
    let mut out = row.clone();
    out.username_attempted = strip_control_chars(&sanitize_text(&out.username_attempted));
    out.user_agent = strip_control_chars(&sanitize_text(&out.user_agent));
    out.failure_reason = out
        .failure_reason
        .as_deref()
        .map(|s| strip_control_chars(&sanitize_text(s)));
    out
}

// ============================================================================
// Intent / Outcome Builders & AuditService
// ============================================================================

/// Full metadata descriptor for recording an audit intent or outcome (`LOG-01`).
#[derive(Clone, Debug)]
pub struct AuditRecordInput {
    pub occurred_at: DateTime<Utc>,
    pub actor_user_id: Option<UserId>,
    pub beneficiary_user_id: Option<UserId>,
    pub auth_identity_type: AuthIdentityType,
    pub token_id: Option<ApiTokenId>,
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

impl AuditRecordInput {
    #[must_use]
    pub fn intent(
        action: impl Into<String>,
        auth_identity_type: AuthIdentityType,
        entry_point: AuditEntryPoint,
    ) -> Self {
        Self {
            occurred_at: Utc::now(),
            actor_user_id: None,
            beneficiary_user_id: None,
            auth_identity_type,
            token_id: None,
            source_ip: None,
            entry_point,
            cloud_account_id: None,
            region: None,
            instance_id: None,
            resource_generation: None,
            action: action.into(),
            policy_id: None,
            threshold_evidence: None,
            before_state: None,
            after_state: None,
            request_id: None,
            aws_request_id: None,
            job_id: None,
            attempt_count: 1,
            duration_ms: None,
            outcome: AuditOutcome::Intent,
            error_code: None,
        }
    }

    #[must_use]
    pub fn to_sanitized_entry(&self) -> AuditLogEntry {
        let entry = AuditLogEntry {
            occurred_at: self.occurred_at,
            actor_user_id: self.actor_user_id,
            beneficiary_user_id: self.beneficiary_user_id,
            auth_identity_type: self.auth_identity_type,
            source_ip: self.source_ip,
            entry_point: self.entry_point,
            cloud_account_id: self.cloud_account_id,
            region: self.region.clone(),
            instance_id: self.instance_id,
            resource_generation: self.resource_generation,
            action: self.action.clone(),
            policy_id: self.policy_id,
            threshold_evidence: self.threshold_evidence.clone(),
            before_state: self.before_state.clone(),
            after_state: self.after_state.clone(),
            request_id: self.request_id.clone(),
            aws_request_id: self.aws_request_id.clone(),
            job_id: self.job_id,
            attempt_count: self.attempt_count.max(1),
            duration_ms: self.duration_ms.map(|d| d.max(0)),
            outcome: self.outcome,
            error_code: self.error_code.clone(),
        };
        sanitize_audit_entry(&entry)
    }
}

/// Domain service for `LOG-01` audit persistence, correlation, search, export, and retention.
#[derive(Clone, Debug)]
pub struct AuditService {
    repo: C07Repo,
}

impl AuditService {
    #[must_use]
    pub fn new(repo: C07Repo) -> Self {
        Self { repo }
    }

    #[must_use]
    pub fn repo(&self) -> &C07Repo {
        &self.repo
    }

    pub async fn record_intent(
        &self,
        ctx: impl Into<DbContext>,
        input: &AuditRecordInput,
    ) -> CoreResult<AuditLogRow> {
        let mut entry = input.to_sanitized_entry();
        entry.outcome = AuditOutcome::Intent;
        self.repo.append_audit_with_ctx(ctx, &entry).await
    }

    pub async fn record_outcome(
        &self,
        ctx: impl Into<DbContext>,
        input: &AuditRecordInput,
    ) -> CoreResult<AuditLogRow> {
        let entry = input.to_sanitized_entry();
        self.repo.append_audit_with_ctx(ctx, &entry).await
    }

    pub async fn record_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        input: &AuditRecordInput,
    ) -> CoreResult<AuditLogRow> {
        let entry = input.to_sanitized_entry();
        C07Repo::append_audit_in_tx(tx, &entry).await
    }

    pub async fn record_cloud_api_call(
        &self,
        ctx: impl Into<DbContext>,
        entry: &NewCloudApiLog,
    ) -> CoreResult<CloudApiLogRow> {
        self.repo.append_cloud_api_log(ctx, entry).await
    }

    pub async fn record_login_event(
        &self,
        ctx: impl Into<DbContext>,
        entry: &NewLoginAuditLog,
    ) -> CoreResult<LoginAuditLogRow> {
        self.repo.append_login_audit_log(ctx, entry).await
    }

    pub async fn query_audit_logs(
        &self,
        principal: &AuthPrincipal,
        filter: &AuditLogFilter,
    ) -> CoreResult<Vec<AuditLogRow>> {
        let rows = self
            .repo
            .query_audit_logs(DbContext::for_principal(principal), filter)
            .await?;
        Ok(rows.iter().map(redact_audit_row).collect())
    }

    pub async fn query_cloud_api_logs(
        &self,
        principal: &AuthPrincipal,
        filter: &CloudApiLogFilter,
    ) -> CoreResult<Vec<CloudApiLogRow>> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "Cloud API logs require super_admin role",
            ));
        }
        let rows = self
            .repo
            .query_cloud_api_logs(DbContext::for_principal(principal), filter)
            .await?;
        Ok(rows.iter().map(redact_cloud_api_row).collect())
    }

    pub async fn query_login_logs(
        &self,
        principal: &AuthPrincipal,
        filter: &LoginLogFilter,
    ) -> CoreResult<Vec<LoginAuditLogRow>> {
        let rows = self
            .repo
            .query_login_audit_logs(DbContext::for_principal(principal), filter)
            .await?;
        Ok(rows.iter().map(redact_login_row).collect())
    }

    pub async fn correlate_by_request_id(
        &self,
        principal: &AuthPrincipal,
        request_id: &str,
    ) -> CoreResult<CorrelationTrace> {
        let mut trace = self
            .repo
            .correlate_by_request_id(DbContext::for_principal(principal), request_id)
            .await?;
        trace.audit_logs = trace.audit_logs.iter().map(redact_audit_row).collect();
        trace.cloud_api_logs = trace
            .cloud_api_logs
            .iter()
            .map(redact_cloud_api_row)
            .collect();
        Ok(trace)
    }

    pub async fn correlate_by_job_id(
        &self,
        principal: &AuthPrincipal,
        job_id: JobId,
    ) -> CoreResult<CorrelationTrace> {
        let mut trace = self
            .repo
            .correlate_by_job_id(DbContext::for_principal(principal), job_id)
            .await?;
        trace.audit_logs = trace.audit_logs.iter().map(redact_audit_row).collect();
        trace.cloud_api_logs = trace
            .cloud_api_logs
            .iter()
            .map(redact_cloud_api_row)
            .collect();
        Ok(trace)
    }

    pub async fn prune_dataset_with_retention(
        system_pool: &PgPool,
        dataset_name: &str,
        now: DateTime<Utc>,
        force_billing_archive_check: bool,
    ) -> CoreResult<RetentionPruneReport> {
        C07Repo::prune_dataset_with_retention(
            system_pool,
            dataset_name,
            now,
            force_billing_archive_check,
        )
        .await
    }

    pub async fn get_retention_policy(
        pool: &PgPool,
        ctx: impl Into<DbContext>,
        dataset_name: &str,
    ) -> CoreResult<Option<DataRetentionPolicyRow>> {
        C07Repo::get_retention_policy(pool, ctx, dataset_name).await
    }

    pub async fn upsert_billing_period_archive(
        pool: &PgPool,
        ctx: impl Into<DbContext>,
        billing_period_month: chrono::NaiveDate,
        archive_status: &str,
        archive_checksum_sha256: Option<&[u8]>,
        archived_at: Option<DateTime<Utc>>,
    ) -> CoreResult<BillingPeriodArchiveRow> {
        C07Repo::upsert_billing_period_archive(
            pool,
            ctx,
            billing_period_month,
            archive_status,
            archive_checksum_sha256,
            archived_at,
        )
        .await
    }
}

// ============================================================================
// OpenAPI Wire DTOs
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditLogItem {
    pub id: String,
    pub occurred_at: DateTime<Utc>,
    pub actor_user_id: Option<String>,
    pub beneficiary_user_id: Option<String>,
    pub auth_identity: String,
    pub source_ip: String,
    pub entrypoint: String,
    pub account_id: Option<String>,
    pub region: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub resource_generation: Option<i64>,
    pub action: String,
    pub policy_id: Option<String>,
    pub threshold_evidence: Option<Value>,
    pub before_state: Option<Value>,
    pub after_state: Option<Value>,
    pub request_id: String,
    pub aws_request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    pub attempts: i32,
    pub duration_ms: i32,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

impl From<&AuditLogRow> for AuditLogItem {
    fn from(row: &AuditLogRow) -> Self {
        let r = redact_audit_row(row);
        let auth_identity = match r.auth_identity_type {
            AuthIdentityType::Session => "session",
            AuthIdentityType::ApiToken => "api_token",
            AuthIdentityType::Cli => "cli",
            AuthIdentityType::Scheduler => "scheduler",
            AuthIdentityType::System => "system",
        };
        let entrypoint = match r.entry_point {
            AuditEntryPoint::Ui => "ui",
            AuditEntryPoint::ApiToken => "api_token",
            AuditEntryPoint::Scheduler => "scheduler",
            AuditEntryPoint::Worker => "worker",
            AuditEntryPoint::Cli => "cli",
        };
        let result = match r.outcome {
            AuditOutcome::Succeeded => "succeeded",
            AuditOutcome::Denied => "denied",
            AuditOutcome::Failed | AuditOutcome::Cancelled => "failed",
            AuditOutcome::Intent | AuditOutcome::UnknownOutcome => "unknown",
        };
        Self {
            id: r.id.to_string(),
            occurred_at: r.occurred_at,
            actor_user_id: r.actor_user_id.map(|u| u.0.to_string()),
            beneficiary_user_id: r.beneficiary_user_id.map(|u| u.0.to_string()),
            auth_identity: auth_identity.to_string(),
            source_ip: r.source_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            entrypoint: entrypoint.to_string(),
            account_id: r.cloud_account_id.map(|a| a.0.to_string()),
            region: r.region,
            resource_type: r.instance_id.map(|_| "instance".to_string()),
            resource_id: r.instance_id.map(|i| i.0.to_string()),
            resource_generation: r.resource_generation,
            action: r.action,
            policy_id: r.policy_id.map(|p| p.to_string()),
            threshold_evidence: r.threshold_evidence,
            before_state: r.before_state,
            after_state: r.after_state,
            request_id: r.request_id.unwrap_or_default(),
            aws_request_id: r.aws_request_id,
            job_id: r.job_id.map(|j| j.0.to_string()),
            attempts: r.attempt_count,
            duration_ms: r.duration_ms.unwrap_or(0),
            result: result.to_string(),
            error_code: r.error_code,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudApiLogItem {
    pub id: String,
    pub occurred_at: DateTime<Utc>,
    pub account_id: String,
    pub region: String,
    pub service: String,
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub aws_request_id: Option<String>,
    pub job_id: Option<String>,
    pub status_code: i32,
    pub throttled: bool,
    pub duration_ms: i32,
    pub error_code: Option<String>,
}

impl From<&CloudApiLogRow> for CloudApiLogItem {
    fn from(row: &CloudApiLogRow) -> Self {
        let r = redact_cloud_api_row(row);
        Self {
            id: r.id.to_string(),
            occurred_at: r.occurred_at,
            account_id: r
                .cloud_account_id
                .map(|a| a.0.to_string())
                .unwrap_or_default(),
            region: r.region.unwrap_or_default(),
            service: r.service_name,
            operation: r.operation,
            request_id: r.request_id,
            aws_request_id: r.aws_request_id,
            job_id: r.job_id.map(|j| j.0.to_string()),
            status_code: r.http_status.unwrap_or(0),
            throttled: r.throttled,
            duration_ms: r.duration_ms,
            error_code: r.error_code,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginLogItem {
    pub id: String,
    pub occurred_at: DateTime<Utc>,
    pub user_id: Option<String>,
    pub identifier: String,
    pub method: String,
    pub source_ip: String,
    pub user_agent: Option<String>,
    pub result: String,
}

impl From<&LoginAuditLogRow> for LoginLogItem {
    fn from(row: &LoginAuditLogRow) -> Self {
        let r = redact_login_row(row);
        let method = match r.auth_method {
            LoginAuthMethod::Password => "password",
            LoginAuthMethod::Totp => "totp",
            LoginAuthMethod::Passkey => "passkey",
            LoginAuthMethod::RecoveryCode => "recovery_code",
            LoginAuthMethod::Bootstrap => "bootstrap",
            LoginAuthMethod::Invite => "invite",
        };
        let result = match r.outcome {
            LoginOutcome::Succeeded => "succeeded",
            LoginOutcome::Failed | LoginOutcome::MfaRequired => "failed",
            LoginOutcome::RateLimited => "rate_limited",
        };
        Self {
            id: r.id.to_string(),
            occurred_at: r.occurred_at,
            user_id: r.user_id.map(|u| u.0.to_string()),
            identifier: r.username_attempted,
            method: method.to_string(),
            source_ip: r.source_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            user_agent: if r.user_agent.is_empty() {
                None
            } else {
                Some(r.user_agent)
            },
            result: result.to_string(),
        }
    }
}

// ============================================================================
// Bounded Sanitized System Logs Store
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemLogLevel {
    Info,
    Warn,
    Error,
}

impl SystemLogLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported system log level: {other}"),
            )),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemLogItem {
    pub id: String,
    pub occurred_at: DateTime<Utc>,
    pub level: SystemLogLevel,
    pub component: String,
    pub message: String,
    pub context: Option<Value>,
}

#[derive(Clone, Debug)]
struct StoredSystemLog {
    seq_id: i64,
    item: SystemLogItem,
}

#[derive(Clone, Debug)]
pub struct SystemLogStore {
    inner: Arc<RwLock<SystemLogRing>>,
}

#[derive(Debug)]
struct SystemLogRing {
    next_seq: i64,
    entries: VecDeque<StoredSystemLog>,
}

impl Default for SystemLogStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemLogStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(SystemLogRing {
                next_seq: 1,
                entries: VecDeque::with_capacity(256),
            })),
        }
    }

    /// Record a sanitized system component log entry into the bounded ring buffer.
    pub fn push(
        &self,
        occurred_at: DateTime<Utc>,
        level: SystemLogLevel,
        component: impl AsRef<str>,
        message: impl AsRef<str>,
        context: Option<&Value>,
    ) -> SystemLogItem {
        let sanitized_component = strip_control_chars(&sanitize_text(component.as_ref()));
        let sanitized_message = strip_control_chars(&sanitize_text(message.as_ref()));
        let sanitized_context = context.map(sanitize_json_value);

        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let seq_id = guard.next_seq;
        guard.next_seq += 1;

        let item = SystemLogItem {
            id: seq_id.to_string(),
            occurred_at,
            level,
            component: sanitized_component,
            message: sanitized_message,
            context: sanitized_context,
        };
        if guard.entries.len() >= MAX_SYSTEM_LOG_ENTRIES {
            guard.entries.pop_front();
        }
        guard.entries.push_back(StoredSystemLog {
            seq_id,
            item: item.clone(),
        });
        item
    }

    /// Query system logs using keyset pagination (`(occurred_at, seq_id)`).
    pub fn query(
        &self,
        level: Option<SystemLogLevel>,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        sort_dir: SortDir,
        cursor: Option<TimelineCursor>,
        limit: u32,
    ) -> Vec<SystemLogItem> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let mut filtered: Vec<&StoredSystemLog> = guard
            .entries
            .iter()
            .filter(|e| level.is_none_or(|l| e.item.level == l))
            .filter(|e| start.is_none_or(|s| e.item.occurred_at >= s))
            .filter(|e| end.is_none_or(|end_ts| e.item.occurred_at <= end_ts))
            .collect();

        filtered.sort_by(|a, b| match sort_dir {
            SortDir::Desc => b
                .item
                .occurred_at
                .cmp(&a.item.occurred_at)
                .then_with(|| b.seq_id.cmp(&a.seq_id)),
            SortDir::Asc => a
                .item
                .occurred_at
                .cmp(&b.item.occurred_at)
                .then_with(|| a.seq_id.cmp(&b.seq_id)),
        });

        let limit_plus_one = usize::try_from(limit.clamp(1, 200)).unwrap_or(50) + 1;
        filtered
            .into_iter()
            .filter(|e| match cursor {
                None => true,
                Some(c) => match sort_dir {
                    SortDir::Desc => (e.item.occurred_at, e.seq_id) < (c.occurred_at, c.id),
                    SortDir::Asc => (e.item.occurred_at, e.seq_id) > (c.occurred_at, c.id),
                },
            })
            .take(limit_plus_one)
            .map(|e| {
                let mut item = e.item.clone();
                item.message = strip_control_chars(&sanitize_text(&item.message));
                item.context = item.context.as_ref().map(sanitize_json_value);
                item
            })
            .collect()
    }
}

// ============================================================================
// Redacted Export Engine & Job Store
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogKind {
    Audit,
    CloudApi,
    Logins,
    System,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Csv,
    Jsonl,
    Json,
}

impl ExportFormat {
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Csv => "text/csv; charset=utf-8",
            Self::Jsonl => "application/x-ndjson; charset=utf-8",
            Self::Json => "application/json; charset=utf-8",
        }
    }

    #[must_use]
    pub const fn file_ext(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Jsonl => "jsonl",
            Self::Json => "json",
        }
    }

    pub fn parse(raw: &str) -> CoreResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "csv" => Ok(Self::Csv),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            "json" => Ok(Self::Json),
            other => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("unsupported export format: {other}"),
            )),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogExportJob {
    pub id: String,
    pub log_kind: LogKind,
    pub format: ExportFormat,
    pub status: JobStatus,
    pub download_url: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct StoredLogExport {
    pub owner_user_id: UserId,
    pub job: LogExportJob,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct LogExportStore {
    inner: Arc<RwLock<LogExportRing>>,
}

#[derive(Debug)]
struct LogExportRing {
    order: VecDeque<String>,
    jobs: HashMap<String, StoredLogExport>,
}

impl Default for LogExportStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LogExportStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(LogExportRing {
                order: VecDeque::with_capacity(64),
                jobs: HashMap::with_capacity(64),
            })),
        }
    }

    #[must_use]
    pub fn generate_id() -> String {
        format!("exp_{}", Ulid::generate())
    }

    pub fn insert(&self, record: StoredLogExport) {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let id = record.job.id.clone();
        if !guard.jobs.contains_key(&id) {
            if guard.order.len() >= MAX_CACHED_EXPORT_JOBS {
                if let Some(oldest) = guard.order.pop_front() {
                    guard.jobs.remove(&oldest);
                }
            }
            guard.order.push_back(id.clone());
        }
        guard.jobs.insert(id, record);
    }

    #[must_use]
    pub fn get_visible(
        &self,
        id: &str,
        requester_id: UserId,
        role: Role,
    ) -> Option<StoredLogExport> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let entry = guard.jobs.get(id)?;
        if role.is_super_admin() || entry.owner_user_id == requester_id {
            Some(entry.clone())
        } else {
            None
        }
    }
}

/// Format a CSV cell using RFC 4180 quoting after neutralizing control characters.
#[must_use]
pub fn csv_escape(raw: &str) -> String {
    let cleaned = strip_control_chars(raw);
    if cleaned.contains([',', '"', '\n', '\r']) {
        let escaped = cleaned.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        cleaned
    }
}

pub const AUDIT_CSV_HEADER: &str = "id,occurred_at,actor_user_id,beneficiary_user_id,auth_identity,source_ip,entrypoint,account_id,region,resource_id,resource_generation,action,policy_id,request_id,aws_request_id,job_id,attempts,duration_ms,result,error_code,threshold_evidence,before_state,after_state\n";

#[must_use]
pub fn format_audit_csv_row(row: &AuditLogRow) -> String {
    let item = AuditLogItem::from(row);
    let te = item
        .threshold_evidence
        .as_ref()
        .map(|v| v.to_string())
        .unwrap_or_default();
    let bs = item
        .before_state
        .as_ref()
        .map(|v| v.to_string())
        .unwrap_or_default();
    let afs = item
        .after_state
        .as_ref()
        .map(|v| v.to_string())
        .unwrap_or_default();
    format!(
        "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
        csv_escape(&item.id),
        csv_escape(&item.occurred_at.to_rfc3339()),
        csv_escape(item.actor_user_id.as_deref().unwrap_or("")),
        csv_escape(item.beneficiary_user_id.as_deref().unwrap_or("")),
        csv_escape(&item.auth_identity),
        csv_escape(&item.source_ip),
        csv_escape(&item.entrypoint),
        csv_escape(item.account_id.as_deref().unwrap_or("")),
        csv_escape(item.region.as_deref().unwrap_or("")),
        csv_escape(item.resource_id.as_deref().unwrap_or("")),
        item.resource_generation
            .map(|g| g.to_string())
            .unwrap_or_default(),
        csv_escape(&item.action),
        csv_escape(item.policy_id.as_deref().unwrap_or("")),
        csv_escape(&item.request_id),
        csv_escape(item.aws_request_id.as_deref().unwrap_or("")),
        csv_escape(item.job_id.as_deref().unwrap_or("")),
        item.attempts,
        item.duration_ms,
        csv_escape(&item.result),
        csv_escape(item.error_code.as_deref().unwrap_or("")),
        csv_escape(&te),
        csv_escape(&bs),
        csv_escape(&afs),
    )
}

pub const CLOUD_API_CSV_HEADER: &str = "id,occurred_at,account_id,region,service,operation,request_id,aws_request_id,job_id,status_code,throttled,duration_ms,error_code\n";

#[must_use]
pub fn format_cloud_api_csv_row(row: &CloudApiLogRow) -> String {
    let item = CloudApiLogItem::from(row);
    format!(
        "{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
        csv_escape(&item.id),
        csv_escape(&item.occurred_at.to_rfc3339()),
        csv_escape(&item.account_id),
        csv_escape(&item.region),
        csv_escape(&item.service),
        csv_escape(&item.operation),
        csv_escape(item.request_id.as_deref().unwrap_or("")),
        csv_escape(item.aws_request_id.as_deref().unwrap_or("")),
        csv_escape(item.job_id.as_deref().unwrap_or("")),
        item.status_code,
        item.throttled,
        item.duration_ms,
        csv_escape(item.error_code.as_deref().unwrap_or("")),
    )
}

pub const LOGIN_CSV_HEADER: &str =
    "id,occurred_at,user_id,identifier,method,source_ip,user_agent,result\n";

#[must_use]
pub fn format_login_csv_row(row: &LoginAuditLogRow) -> String {
    let item = LoginLogItem::from(row);
    format!(
        "{},{},{},{},{},{},{},{}\n",
        csv_escape(&item.id),
        csv_escape(&item.occurred_at.to_rfc3339()),
        csv_escape(item.user_id.as_deref().unwrap_or("")),
        csv_escape(&item.identifier),
        csv_escape(&item.method),
        csv_escape(&item.source_ip),
        csv_escape(item.user_agent.as_deref().unwrap_or("")),
        csv_escape(&item.result),
    )
}

pub const SYSTEM_CSV_HEADER: &str = "id,occurred_at,level,component,message,context\n";

#[must_use]
pub fn format_system_csv_row(item: &SystemLogItem) -> String {
    let clean_msg = strip_control_chars(&sanitize_text(&item.message));
    let clean_comp = strip_control_chars(&sanitize_text(&item.component));
    let clean_ctx = item
        .context
        .as_ref()
        .map(|v| sanitize_json_value(v).to_string())
        .unwrap_or_default();
    format!(
        "{},{},{},{},{},{}\n",
        csv_escape(&item.id),
        csv_escape(&item.occurred_at.to_rfc3339()),
        csv_escape(item.level.as_str()),
        csv_escape(&clean_comp),
        csv_escape(&clean_msg),
        csv_escape(&clean_ctx),
    )
}

#[derive(Clone, Debug)]
pub enum ParsedExportFilter {
    Audit(AuditLogFilter),
    CloudApi(CloudApiLogFilter),
    Logins(LoginLogFilter),
    System {
        level: Option<SystemLogLevel>,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
    },
}

fn filter_opt_str<'a>(
    map: &'a serde_json::Map<String, Value>,
    key: &str,
) -> CoreResult<Option<&'a str>> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(_) => Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("Invalid filter '{key}'"),
        )
        .with_detail(format!("filters.{key}"), "must be a string")),
    }
}

fn filter_opt_uuid(map: &serde_json::Map<String, Value>, key: &str) -> CoreResult<Option<Uuid>> {
    let Some(raw) = filter_opt_str(map, key)? else {
        return Ok(None);
    };
    Uuid::parse_str(raw).map(Some).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("Invalid filter '{key}'"),
        )
        .with_detail(format!("filters.{key}"), "must be a valid UUID")
    })
}

fn filter_opt_bool(map: &serde_json::Map<String, Value>, key: &str) -> CoreResult<Option<bool>> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(Value::String(s)) => match s.trim() {
            "true" | "1" => Ok(Some(true)),
            "false" | "0" => Ok(Some(false)),
            "" => Ok(None),
            _ => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("Invalid filter '{key}'"),
            )
            .with_detail(format!("filters.{key}"), "must be a boolean")),
        },
        Some(_) => Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("Invalid filter '{key}'"),
        )
        .with_detail(format!("filters.{key}"), "must be a boolean")),
    }
}

fn parse_audit_outcome_filter(raw: &str, field: &str) -> CoreResult<Vec<AuditOutcome>> {
    match raw {
        "succeeded" => Ok(vec![AuditOutcome::Succeeded]),
        "denied" => Ok(vec![AuditOutcome::Denied]),
        "failed" => Ok(vec![AuditOutcome::Failed, AuditOutcome::Cancelled]),
        "cancelled" => Ok(vec![AuditOutcome::Cancelled]),
        "intent" => Ok(vec![AuditOutcome::Intent]),
        "unknown" | "unknown_outcome" => {
            Ok(vec![AuditOutcome::Intent, AuditOutcome::UnknownOutcome])
        }
        _ => Err(
            CoreError::new(ErrorCode::ValidationError, "Invalid result filter").with_detail(
                field,
                "must be one of: succeeded, denied, failed, cancelled, intent, unknown",
            ),
        ),
    }
}

/// Validate and convert optional JSON `filters` into typed repository/store filter structs.
pub fn parse_export_filters(
    kind: LogKind,
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    raw_filters: Option<&Value>,
) -> CoreResult<ParsedExportFilter> {
    let empty_map = serde_json::Map::new();
    let map = match raw_filters {
        None | Some(Value::Null) => &empty_map,
        Some(Value::Object(m)) => m,
        Some(_) => {
            return Err(
                CoreError::new(ErrorCode::ValidationError, "Invalid filters payload")
                    .with_detail("filters", "filters must be a JSON object"),
            );
        }
    };

    match kind {
        LogKind::Audit => {
            let action = filter_opt_str(map, "action")?.map(ToString::to_string);
            let resource_id = filter_opt_uuid(map, "resource_id")?.map(InstanceId::from);
            let request_id = filter_opt_str(map, "request_id")?.map(ToString::to_string);
            let aws_request_id = filter_opt_str(map, "aws_request_id")?.map(ToString::to_string);
            let job_id = filter_opt_uuid(map, "job_id")?.map(JobId::from);
            let actor_user_id = filter_opt_uuid(map, "actor_user_id")?.map(UserId::from);
            let beneficiary_user_id =
                filter_opt_uuid(map, "beneficiary_user_id")?.map(UserId::from);
            let outcomes = match filter_opt_str(map, "result")? {
                Some(r) => Some(parse_audit_outcome_filter(r, "filters.result")?),
                None => match filter_opt_str(map, "outcome")? {
                    Some(o) => Some(parse_audit_outcome_filter(o, "filters.outcome")?),
                    None => None,
                },
            };

            Ok(ParsedExportFilter::Audit(AuditLogFilter {
                action,
                resource_id,
                request_id,
                aws_request_id,
                job_id,
                outcomes,
                actor_user_id,
                beneficiary_user_id,
                start,
                end,
                limit: EXPORT_BATCH_SIZE,
                sort_dir: SortDir::Desc,
                cursor: None,
            }))
        }
        LogKind::CloudApi => {
            let account_id = filter_opt_uuid(map, "account_id")?.map(AccountId::from);
            let throttled = filter_opt_bool(map, "throttled")?;
            let request_id = filter_opt_str(map, "request_id")?.map(ToString::to_string);
            let job_id = filter_opt_uuid(map, "job_id")?.map(JobId::from);
            let aws_request_id = filter_opt_str(map, "aws_request_id")?.map(ToString::to_string);
            let service_name = match filter_opt_str(map, "service_name")? {
                Some(s) => Some(s.to_string()),
                None => filter_opt_str(map, "service")?.map(ToString::to_string),
            };
            let operation = filter_opt_str(map, "operation")?.map(ToString::to_string);

            Ok(ParsedExportFilter::CloudApi(CloudApiLogFilter {
                account_id,
                throttled,
                request_id,
                job_id,
                aws_request_id,
                service_name,
                operation,
                start,
                end,
                limit: EXPORT_BATCH_SIZE,
                sort_dir: SortDir::Desc,
                cursor: None,
            }))
        }
        LogKind::Logins => {
            let user_id = filter_opt_uuid(map, "user_id")?.map(UserId::from);
            let auth_method = match filter_opt_str(map, "method")? {
                Some(m) => Some(LoginAuthMethod::from_db_str(m).map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "Invalid login method filter")
                        .with_detail("filters.method", "unsupported auth method")
                })?),
                None => match filter_opt_str(map, "auth_method")? {
                    Some(m) => Some(LoginAuthMethod::from_db_str(m).map_err(|_| {
                        CoreError::new(
                            ErrorCode::ValidationError,
                            "Invalid login auth_method filter",
                        )
                        .with_detail("filters.auth_method", "unsupported auth method")
                    })?),
                    None => None,
                },
            };
            let outcome = match filter_opt_str(map, "result")? {
                Some(r) => Some(LoginOutcome::from_db_str(r).map_err(|_| {
                    CoreError::new(ErrorCode::ValidationError, "Invalid login result filter")
                        .with_detail("filters.result", "unsupported login result")
                })?),
                None => match filter_opt_str(map, "outcome")? {
                    Some(o) => Some(LoginOutcome::from_db_str(o).map_err(|_| {
                        CoreError::new(ErrorCode::ValidationError, "Invalid login outcome filter")
                            .with_detail("filters.outcome", "unsupported login outcome")
                    })?),
                    None => None,
                },
            };

            Ok(ParsedExportFilter::Logins(LoginLogFilter {
                user_id,
                auth_method,
                outcome,
                start,
                end,
                limit: EXPORT_BATCH_SIZE,
                sort_dir: SortDir::Desc,
                cursor: None,
            }))
        }
        LogKind::System => {
            let level = filter_opt_str(map, "level")?
                .map(SystemLogLevel::parse)
                .transpose()?;
            Ok(ParsedExportFilter::System { level, start, end })
        }
    }
}

/// Render a full sanitized export payload in CSV, JSONL, or JSON using keyset-paginated batches.
#[allow(clippy::too_many_arguments)]
pub async fn render_redacted_export(
    service: &AuditService,
    system_logs: &SystemLogStore,
    principal: &AuthPrincipal,
    kind: LogKind,
    format: ExportFormat,
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    raw_filters: Option<&Value>,
) -> CoreResult<Vec<u8>> {
    let parsed_filter = parse_export_filters(kind, start, end, raw_filters)?;
    match parsed_filter {
        ParsedExportFilter::Audit(mut filter) => {
            let mut buf = Vec::new();
            match format {
                ExportFormat::Csv => buf.extend_from_slice(AUDIT_CSV_HEADER.as_bytes()),
                ExportFormat::Json => buf.push(b'['),
                ExportFormat::Jsonl => {}
            }
            let mut cursor: Option<TimelineCursor> = None;
            let mut first = true;
            loop {
                filter.cursor = cursor;
                filter.limit = EXPORT_BATCH_SIZE;
                let mut rows = service.query_audit_logs(principal, &filter).await?;
                let has_more = rows.len() > EXPORT_BATCH_SIZE as usize;
                if has_more {
                    rows.truncate(EXPORT_BATCH_SIZE as usize);
                }
                for row in &rows {
                    match format {
                        ExportFormat::Csv => {
                            buf.extend_from_slice(format_audit_csv_row(row).as_bytes())
                        }
                        ExportFormat::Jsonl => {
                            let item = AuditLogItem::from(row);
                            let line = serde_json::to_vec(&item).map_err(|e| {
                                CoreError::new(
                                    ErrorCode::InternalError,
                                    format!("serialize audit export: {e}"),
                                )
                            })?;
                            buf.extend_from_slice(&line);
                            buf.push(b'\n');
                        }
                        ExportFormat::Json => {
                            if !first {
                                buf.push(b',');
                            }
                            first = false;
                            let item = AuditLogItem::from(row);
                            let line = serde_json::to_vec(&item).map_err(|e| {
                                CoreError::new(
                                    ErrorCode::InternalError,
                                    format!("serialize audit export: {e}"),
                                )
                            })?;
                            buf.extend_from_slice(&line);
                        }
                    }
                }
                if !has_more {
                    break;
                }
                cursor = rows.last().map(|r| TimelineCursor {
                    occurred_at: r.occurred_at,
                    id: r.id,
                });
            }
            if format == ExportFormat::Json {
                buf.push(b']');
            }
            Ok(buf)
        }
        ParsedExportFilter::CloudApi(mut filter) => {
            if !principal.role.is_super_admin() {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "Cloud API log exports require super_admin role",
                ));
            }
            let mut buf = Vec::new();
            match format {
                ExportFormat::Csv => buf.extend_from_slice(CLOUD_API_CSV_HEADER.as_bytes()),
                ExportFormat::Json => buf.push(b'['),
                ExportFormat::Jsonl => {}
            }
            let mut cursor: Option<TimelineCursor> = None;
            let mut first = true;
            loop {
                filter.cursor = cursor;
                filter.limit = EXPORT_BATCH_SIZE;
                let mut rows = service.query_cloud_api_logs(principal, &filter).await?;
                let has_more = rows.len() > EXPORT_BATCH_SIZE as usize;
                if has_more {
                    rows.truncate(EXPORT_BATCH_SIZE as usize);
                }
                for row in &rows {
                    match format {
                        ExportFormat::Csv => {
                            buf.extend_from_slice(format_cloud_api_csv_row(row).as_bytes())
                        }
                        ExportFormat::Jsonl => {
                            let item = CloudApiLogItem::from(row);
                            let line = serde_json::to_vec(&item).map_err(|e| {
                                CoreError::new(
                                    ErrorCode::InternalError,
                                    format!("serialize cloud_api export: {e}"),
                                )
                            })?;
                            buf.extend_from_slice(&line);
                            buf.push(b'\n');
                        }
                        ExportFormat::Json => {
                            if !first {
                                buf.push(b',');
                            }
                            first = false;
                            let item = CloudApiLogItem::from(row);
                            let line = serde_json::to_vec(&item).map_err(|e| {
                                CoreError::new(
                                    ErrorCode::InternalError,
                                    format!("serialize cloud_api export: {e}"),
                                )
                            })?;
                            buf.extend_from_slice(&line);
                        }
                    }
                }
                if !has_more {
                    break;
                }
                cursor = rows.last().map(|r| TimelineCursor {
                    occurred_at: r.occurred_at,
                    id: r.id,
                });
            }
            if format == ExportFormat::Json {
                buf.push(b']');
            }
            Ok(buf)
        }
        ParsedExportFilter::Logins(mut filter) => {
            let mut buf = Vec::new();
            match format {
                ExportFormat::Csv => buf.extend_from_slice(LOGIN_CSV_HEADER.as_bytes()),
                ExportFormat::Json => buf.push(b'['),
                ExportFormat::Jsonl => {}
            }
            let mut cursor: Option<TimelineCursor> = None;
            let mut first = true;
            loop {
                filter.cursor = cursor;
                filter.limit = EXPORT_BATCH_SIZE;
                let mut rows = service.query_login_logs(principal, &filter).await?;
                let has_more = rows.len() > EXPORT_BATCH_SIZE as usize;
                if has_more {
                    rows.truncate(EXPORT_BATCH_SIZE as usize);
                }
                for row in &rows {
                    match format {
                        ExportFormat::Csv => {
                            buf.extend_from_slice(format_login_csv_row(row).as_bytes())
                        }
                        ExportFormat::Jsonl => {
                            let item = LoginLogItem::from(row);
                            let line = serde_json::to_vec(&item).map_err(|e| {
                                CoreError::new(
                                    ErrorCode::InternalError,
                                    format!("serialize login export: {e}"),
                                )
                            })?;
                            buf.extend_from_slice(&line);
                            buf.push(b'\n');
                        }
                        ExportFormat::Json => {
                            if !first {
                                buf.push(b',');
                            }
                            first = false;
                            let item = LoginLogItem::from(row);
                            let line = serde_json::to_vec(&item).map_err(|e| {
                                CoreError::new(
                                    ErrorCode::InternalError,
                                    format!("serialize login export: {e}"),
                                )
                            })?;
                            buf.extend_from_slice(&line);
                        }
                    }
                }
                if !has_more {
                    break;
                }
                cursor = rows.last().map(|r| TimelineCursor {
                    occurred_at: r.occurred_at,
                    id: r.id,
                });
            }
            if format == ExportFormat::Json {
                buf.push(b']');
            }
            Ok(buf)
        }
        ParsedExportFilter::System { level, start, end } => {
            if !principal.role.is_super_admin() {
                return Err(CoreError::new(
                    ErrorCode::Forbidden,
                    "System log exports require super_admin role",
                ));
            }
            let mut buf = Vec::new();
            match format {
                ExportFormat::Csv => buf.extend_from_slice(SYSTEM_CSV_HEADER.as_bytes()),
                ExportFormat::Json => buf.push(b'['),
                ExportFormat::Jsonl => {}
            }
            let mut cursor: Option<TimelineCursor> = None;
            let mut first = true;
            loop {
                let mut rows = system_logs.query(level, start, end, SortDir::Desc, cursor, 200);
                let has_more = rows.len() > 200;
                if has_more {
                    rows.truncate(200);
                }
                for item in &rows {
                    match format {
                        ExportFormat::Csv => {
                            buf.extend_from_slice(format_system_csv_row(item).as_bytes())
                        }
                        ExportFormat::Jsonl => {
                            let line = serde_json::to_vec(item).map_err(|e| {
                                CoreError::new(
                                    ErrorCode::InternalError,
                                    format!("serialize system export: {e}"),
                                )
                            })?;
                            buf.extend_from_slice(&line);
                            buf.push(b'\n');
                        }
                        ExportFormat::Json => {
                            if !first {
                                buf.push(b',');
                            }
                            first = false;
                            let line = serde_json::to_vec(item).map_err(|e| {
                                CoreError::new(
                                    ErrorCode::InternalError,
                                    format!("serialize system export: {e}"),
                                )
                            })?;
                            buf.extend_from_slice(&line);
                        }
                    }
                }
                if !has_more {
                    break;
                }
                cursor = rows.last().and_then(|r| {
                    r.id.parse::<i64>().ok().map(|id| TimelineCursor {
                        occurred_at: r.occurred_at,
                        id,
                    })
                });
                if cursor.is_none() {
                    break;
                }
            }
            if format == ExportFormat::Json {
                buf.push(b']');
            }
            Ok(buf)
        }
    }
}
