//! Task D33: Notification outbox dispatch worker across all 5 concrete adapters
//! (`TelegramAdapter`, `BarkChannel`, `SmtpMailChannel`, `DiscordWebhookChannel`, `GenericWebhookChannel`),
//! `C08` `PolicyEgressValidator` + DB allowlist wiring, quiet-hours deferral vs critical bypass,
//! digest flushing, pre-send recipient authorization, bounded `Clock`-based backoff, and
//! tenant-filtered SSE event publishing (`SseEventPublisher` + `envelope_visible_to_principal`).

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, ApiTokenId, AuthPrincipal, Clock, CoreError, CoreResult, ErrorCode, EventId,
    NotificationChannel, NotificationChannelId, NotificationChannelKind, NotificationMessage,
    NotificationOutboxId, NotificationOutboxStatus, NotificationSeverity, SecretCipher, SessionId,
    SseEventEnvelope, SseEventType, UserId, UserStatus,
};
use cp_db::repos::c08::{canonical_event_channel_dedupe_key, EnqueueOutboxInput};
use cp_db::repos::d16::NotificationScope;
use cp_db::repos::d33::{
    D33Repo, DeliveryAuditInput, OutboxQueueStats, TenantEventFeedQuery, TenantEventFeedResult,
};
use cp_providers::aws::credentials::sdk::sha256_token_bytes;
use cp_providers::egress::{EgressAllowlistEntry, EgressAllowlistPurpose, PolicyEgressValidator};
use cp_providers::messaging::bark::{
    BarkChannel, BarkChannelConfig, BarkEncryptionConfig, DEFAULT_BARK_SERVER_URL,
};
use cp_providers::messaging::core::{
    evaluate_quiet_hours, redact_notification_message, redact_notification_text,
    redact_notification_value, subscription_matches_event, ChannelFactory, ChannelRegistry,
    DispatchBatchReport, EnqueueOutboxOutcome, EnqueueOutboxRequest, NotificationEventInput,
    NotificationManager, NotificationOutboxBackend, OutboxDispatchItem, QuietHoursDecision,
    QuietHoursPolicy, RouteDispatchReport, RoutingChannelInfo, RoutingSubscriptionInfo,
    DEFAULT_CLAIM_LEASE_SECS,
};
use cp_providers::messaging::discord::{DiscordChannelConfig, DiscordWebhookChannel};
use cp_providers::messaging::mail::{SmtpAuthMethod, SmtpMailChannel, SmtpMailConfig, SmtpTlsMode};
use cp_providers::messaging::telegram::{
    TelegramAdapter, TelegramConfig, TelegramOverflowMode, TelegramParseMode,
};
use cp_providers::messaging::webhook::{GenericWebhookChannel, GenericWebhookConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{broadcast, mpsc, oneshot};
use ulid::Ulid;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const DEFAULT_SSE_REPLAY_CAPACITY: usize = 1024;
pub const DEFAULT_SSE_REPLAY_WINDOW_SECS: i64 = 900;
pub const DEFAULT_DISPATCH_BACKOFF_SECS: i64 = 15;

// ============================================================================
// C08 PolicyEgressValidator + 5-Adapter Live ChannelRegistry Wiring
// ============================================================================

/// Map database `egress_allowlist_cidrs.purpose` text to [`EgressAllowlistPurpose`].
#[must_use]
pub fn parse_allowlist_purpose(raw: &str) -> EgressAllowlistPurpose {
    match raw.trim() {
        "notification_webhook" => EgressAllowlistPurpose::NotificationWebhook,
        "notification_bark" => EgressAllowlistPurpose::NotificationBark,
        "notification_smtp" => EgressAllowlistPurpose::NotificationSmtp,
        "dns_webhook" => EgressAllowlistPurpose::DnsWebhook,
        _ => EgressAllowlistPurpose::All,
    }
}

/// Load `egress_allowlist_cidrs` from PG17 under worker scope and construct a `C08` [`PolicyEgressValidator`].
pub async fn load_policy_egress_validator_from_repo(
    repo: &D33Repo,
) -> CoreResult<PolicyEgressValidator> {
    load_policy_egress_validator_with(repo, |v| v).await
}

/// Load `egress_allowlist_cidrs` from PG17 and allow callers (e.g. isolated test suites)
/// to customize additional validator flags before freezing.
pub async fn load_policy_egress_validator_with<F>(
    repo: &D33Repo,
    configure: F,
) -> CoreResult<PolicyEgressValidator>
where
    F: FnOnce(PolicyEgressValidator) -> PolicyEgressValidator,
{
    let rows = repo.list_egress_allowlist_entries().await?;
    let entries: Vec<EgressAllowlistEntry> = rows
        .into_iter()
        .map(|row| EgressAllowlistEntry {
            cidr: row.cidr,
            purpose: parse_allowlist_purpose(&row.purpose),
            description: row.description,
        })
        .collect();
    let validator = PolicyEgressValidator::new().with_allowlist(entries);
    Ok(configure(validator))
}

/// Concrete [`ChannelFactory`] for [`TelegramAdapter`].
#[derive(Clone, Debug)]
pub struct LiveTelegramChannelFactory {
    pub egress_validator: Arc<PolicyEgressValidator>,
}

#[async_trait]
impl ChannelFactory for LiveTelegramChannelFactory {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Telegram
    }

    async fn build_channel(
        &self,
        _channel_id: NotificationChannelId,
        config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        let bot_token = secrets_json
            .get("bot_token")
            .or_else(|| config_json.get("bot_token"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let chat_id = match config_json.get("chat_id") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        };
        let thread_id = config_json.get("message_thread_id").and_then(Value::as_i64);
        let base_url = config_json
            .get("api_base_url")
            .or_else(|| config_json.get("base_url"))
            .and_then(Value::as_str)
            .map(ToString::to_string);

        let mut cfg = TelegramConfig::new(bot_token, chat_id)
            .with_message_thread_id(thread_id)
            .with_base_url(base_url);

        if let Some(pm) = config_json.get("parse_mode") {
            if let Ok(mode) = serde_json::from_value::<TelegramParseMode>(pm.clone()) {
                cfg = cfg.with_parse_mode(mode);
            }
        }
        if let Some(om) = config_json.get("overflow_mode") {
            if let Ok(mode) = serde_json::from_value::<TelegramOverflowMode>(om.clone()) {
                cfg = cfg.with_overflow_mode(mode);
            }
        }
        if let Some(mc) = config_json.get("max_chunks").and_then(Value::as_u64) {
            if let Ok(mc_usize) = usize::try_from(mc) {
                cfg = cfg.with_max_chunks(mc_usize);
            }
        }
        if let Some(disable_preview) = config_json
            .get("disable_web_page_preview")
            .and_then(Value::as_bool)
        {
            cfg = cfg.with_disable_web_page_preview(disable_preview);
        }
        if let Some(disable_notif) = config_json
            .get("disable_notification")
            .and_then(Value::as_bool)
        {
            cfg = cfg.with_disable_notification(disable_notif);
        }

        let adapter =
            TelegramAdapter::with_egress_validator(cfg, (*self.egress_validator).clone())?;
        Ok(Arc::new(adapter))
    }
}

/// Concrete [`ChannelFactory`] for [`BarkChannel`].
#[derive(Clone, Debug)]
pub struct LiveBarkChannelFactory {
    pub egress_validator: Arc<PolicyEgressValidator>,
}

#[async_trait]
impl ChannelFactory for LiveBarkChannelFactory {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Bark
    }

    async fn build_channel(
        &self,
        _channel_id: NotificationChannelId,
        config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        let device_key = secrets_json
            .get("device_key")
            .or_else(|| config_json.get("device_key"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let server_url = secrets_json
            .get("server_url")
            .or_else(|| config_json.get("server_url"))
            .or_else(|| config_json.get("url"))
            .or_else(|| config_json.get("base_url"))
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_BARK_SERVER_URL)
            .to_string();
        let group = config_json
            .get("group")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let sound = config_json
            .get("sound")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let icon = config_json
            .get("icon")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let is_archive = config_json.get("is_archive").and_then(Value::as_bool);
        let encryption = secrets_json
            .get("encryption")
            .or_else(|| config_json.get("encryption"))
            .and_then(|v| serde_json::from_value::<BarkEncryptionConfig>(v.clone()).ok());

        let mut cfg = BarkChannelConfig::with_server_url(server_url, device_key);
        if group.is_some() {
            cfg.group = group;
        }
        cfg.sound = sound;
        cfg.icon = icon;
        cfg.is_archive = is_archive;
        cfg.encryption = encryption;

        let channel = BarkChannel::new(cfg, Arc::clone(&self.egress_validator))?;
        Ok(Arc::new(channel))
    }
}

/// Concrete [`ChannelFactory`] for [`SmtpMailChannel`].
#[derive(Clone, Debug)]
pub struct LiveSmtpChannelFactory {
    pub egress_validator: Arc<PolicyEgressValidator>,
}

#[async_trait]
impl ChannelFactory for LiveSmtpChannelFactory {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Email
    }

    async fn build_channel(
        &self,
        _channel_id: NotificationChannelId,
        config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        let host = config_json
            .get("smtp_host")
            .or_else(|| config_json.get("host"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let port = config_json
            .get("smtp_port")
            .or_else(|| config_json.get("port"))
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(587);
        let tls_mode = match config_json
            .get("tls_mode")
            .and_then(Value::as_str)
            .unwrap_or("starttls")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "smtps" | "implicit_tls" | "ssl" => SmtpTlsMode::Smtps,
            "plain" | "none" => SmtpTlsMode::Plain,
            _ => SmtpTlsMode::StartTls,
        };
        let from = config_json
            .get("from")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let to = match secrets_json.get("to").or_else(|| config_json.get("to")) {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect(),
            _ => Vec::new(),
        };
        let username = secrets_json
            .get("username")
            .or_else(|| config_json.get("username"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let password = secrets_json
            .get("password")
            .or_else(|| config_json.get("password"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_string()));
        let auth_method = if username.is_some() && password.is_some() {
            SmtpAuthMethod::Auto
        } else {
            SmtpAuthMethod::None
        };

        let defaults = SmtpMailConfig {
            host,
            port,
            tls_mode,
            auth_method,
            username,
            password,
            from,
            to,
            reply_to: config_json
                .get("reply_to")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            subject_prefix: config_json
                .get("subject_prefix")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            ehlo_domain: config_json
                .get("ehlo_domain")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            extra_ca_pem: config_json
                .get("extra_ca_pem")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            connect_timeout: std::time::Duration::from_secs(5),
            request_timeout: std::time::Duration::from_secs(15),
        };

        let channel = SmtpMailChannel::new(defaults, Arc::clone(&self.egress_validator))?;
        Ok(Arc::new(channel))
    }
}

/// Concrete [`ChannelFactory`] for [`DiscordWebhookChannel`].
#[derive(Clone, Debug)]
pub struct LiveDiscordChannelFactory {
    pub egress_validator: Arc<PolicyEgressValidator>,
}

#[async_trait]
impl ChannelFactory for LiveDiscordChannelFactory {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Discord
    }

    async fn build_channel(
        &self,
        _channel_id: NotificationChannelId,
        config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        let webhook_url = secrets_json
            .get("webhook_url")
            .or_else(|| config_json.get("webhook_url"))
            .or_else(|| secrets_json.get("url"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut cfg = DiscordChannelConfig::new(webhook_url);
        if let Some(username) = config_json
            .get("channel_name")
            .or_else(|| config_json.get("username"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            cfg = cfg.with_username(username);
        }
        if let Some(avatar) = config_json
            .get("avatar_url")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            cfg = cfg.with_avatar_url(avatar);
        }
        if let Some(thread_id) = config_json
            .get("thread_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            cfg = cfg.with_thread_id(thread_id);
        }
        if let Some(wait) = config_json.get("wait").and_then(Value::as_bool) {
            cfg = cfg.with_wait(wait);
        }

        let channel =
            DiscordWebhookChannel::with_validator(cfg, Arc::clone(&self.egress_validator))?;
        Ok(Arc::new(channel))
    }
}

/// Concrete [`ChannelFactory`] for [`GenericWebhookChannel`].
#[derive(Clone)]
pub struct LiveWebhookChannelFactory {
    pub egress_validator: Arc<PolicyEgressValidator>,
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for LiveWebhookChannelFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveWebhookChannelFactory")
            .field("egress_validator", &self.egress_validator)
            .finish()
    }
}

#[async_trait]
impl ChannelFactory for LiveWebhookChannelFactory {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::CustomWebhook
    }

    async fn build_channel(
        &self,
        _channel_id: NotificationChannelId,
        config_json: &Value,
        secrets_json: &Value,
    ) -> CoreResult<Arc<dyn NotificationChannel>> {
        let url = secrets_json
            .get("url")
            .or_else(|| config_json.get("url"))
            .or_else(|| secrets_json.get("webhook_url"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut cfg = GenericWebhookConfig::new(url);
        if let Some(secret) = secrets_json
            .get("signing_secret")
            .or_else(|| secrets_json.get("webhook_secret"))
            .or_else(|| config_json.get("signing_secret"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            cfg = cfg.with_signing_secret(secret);
        }
        let channel = GenericWebhookChannel::with_clock(
            cfg,
            Arc::clone(&self.egress_validator),
            Arc::clone(&self.clock),
        )?;
        Ok(Arc::new(channel))
    }
}

/// Register all 5 production notification channel factories on `registry`.
pub fn register_live_channel_factories(
    registry: &ChannelRegistry,
    egress_validator: Arc<PolicyEgressValidator>,
    clock: Arc<dyn Clock>,
) {
    registry.register_factory(Arc::new(LiveTelegramChannelFactory {
        egress_validator: Arc::clone(&egress_validator),
    }));
    registry.register_factory(Arc::new(LiveBarkChannelFactory {
        egress_validator: Arc::clone(&egress_validator),
    }));
    registry.register_factory(Arc::new(LiveSmtpChannelFactory {
        egress_validator: Arc::clone(&egress_validator),
    }));
    registry.register_factory(Arc::new(LiveDiscordChannelFactory {
        egress_validator: Arc::clone(&egress_validator),
    }));
    registry.register_factory(Arc::new(LiveWebhookChannelFactory {
        egress_validator,
        clock,
    }));
}

/// Build a [`ChannelRegistry`] pre-wired with all 5 concrete notification adapters.
#[must_use]
pub fn build_live_channel_registry(
    egress_validator: Arc<PolicyEgressValidator>,
    clock: Arc<dyn Clock>,
) -> Arc<ChannelRegistry> {
    let registry = Arc::new(ChannelRegistry::new());
    register_live_channel_factories(&registry, egress_validator, clock);
    registry
}

// ============================================================================
// Tenant-Filtered SSE Envelope Publisher & API-Token Revocation Teardown Hub
// ============================================================================

/// Scoped visibility metadata attached out-of-band to every published [`SseEventEnvelope`].
///
/// Never serialized onto the wire payload for unauthorized viewers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventVisibilityScope {
    pub tenant_user_id: Option<UserId>,
    pub cloud_account_id: Option<AccountId>,
    pub granted_user_ids: Vec<UserId>,
    pub target_session_id: Option<SessionId>,
    pub target_api_token_id: Option<ApiTokenId>,
    pub super_admin_only: bool,
}

impl EventVisibilityScope {
    #[must_use]
    pub fn tenant(user_id: UserId) -> Self {
        Self {
            tenant_user_id: Some(user_id),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn tenant_in_account(user_id: UserId, account_id: AccountId) -> Self {
        Self {
            tenant_user_id: Some(user_id),
            cloud_account_id: Some(account_id),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn shared_account(account_id: AccountId) -> Self {
        Self {
            tenant_user_id: None,
            cloud_account_id: Some(account_id),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn super_admin_only() -> Self {
        Self {
            super_admin_only: true,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn session_revoked(
        user_id: UserId,
        session_id: Option<SessionId>,
        api_token_id: Option<ApiTokenId>,
    ) -> Self {
        Self {
            tenant_user_id: Some(user_id),
            target_session_id: session_id,
            target_api_token_id: api_token_id,
            ..Self::default()
        }
    }
}

/// Wire [`SseEventEnvelope`] paired with strict server-side visibility scope.
#[derive(Clone, Debug)]
pub struct ScopedSseEvent {
    pub event_id: EventId,
    pub envelope: SseEventEnvelope,
    pub scope: EventVisibilityScope,
}

/// Authenticated principal visibility context for SSE subscription & replay filtering.
#[derive(Clone, Debug)]
pub struct PrincipalVisibilityContext {
    pub principal: AuthPrincipal,
    pub granted_account_ids: HashSet<AccountId>,
    pub active: bool,
}

impl PrincipalVisibilityContext {
    #[must_use]
    pub fn from_principal(principal: AuthPrincipal) -> Self {
        let active = principal.status == UserStatus::Active;
        Self {
            principal,
            granted_account_ids: HashSet::new(),
            active,
        }
    }

    #[must_use]
    pub fn with_granted_accounts(mut self, accounts: impl IntoIterator<Item = AccountId>) -> Self {
        self.granted_account_ids.extend(accounts);
        self
    }

    #[must_use]
    pub fn with_active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }
}

/// Strict per-principal tenant/grant visibility filter for SSE envelopes.
///
/// Guarantees zero cross-tenant SSE leak:
/// - `session.revoked` is delivered ONLY to the matching `user_id` (and matching `session_id`/`api_token_id` if set).
/// - Inactive/revoked principals receive no domain events.
/// - `super_admin` sees all domain events.
/// - `member`/`readonly` ONLY see events owned by `principal.user_id`, explicitly granted via
///   `granted_user_ids`, or account-level events (`tenant_user_id == None`) for a granted `cloud_account_id`.
///   Even on shared cloud accounts, User A CANNOT see User B's tenant-owned instance/job/countdown/breaker/notification events.
#[must_use]
pub fn envelope_visible_to_principal(
    event: &ScopedSseEvent,
    ctx: &PrincipalVisibilityContext,
) -> bool {
    if event.envelope.event_type == SseEventType::SessionRevoked {
        if event.scope.tenant_user_id != Some(ctx.principal.user_id) {
            return false;
        }
        if let Some(target_sid) = event.scope.target_session_id {
            if ctx.principal.session_id != Some(target_sid) {
                return false;
            }
        }
        if let Some(target_tid) = event.scope.target_api_token_id {
            if ctx.principal.api_token_id != Some(target_tid) {
                return false;
            }
        }
        return true;
    }

    if !ctx.active || ctx.principal.status != UserStatus::Active {
        return false;
    }

    if matches!(
        event.envelope.event_type,
        SseEventType::Ping | SseEventType::ResyncRequired
    ) {
        return match event.scope.tenant_user_id {
            Some(uid) => uid == ctx.principal.user_id || ctx.principal.role.is_super_admin(),
            None => true,
        };
    }

    if ctx.principal.role.is_super_admin() {
        return true;
    }

    if event.scope.super_admin_only {
        return false;
    }

    if event.scope.tenant_user_id == Some(ctx.principal.user_id) {
        return true;
    }

    if event
        .scope
        .granted_user_ids
        .contains(&ctx.principal.user_id)
    {
        return true;
    }

    if event.scope.tenant_user_id.is_none() {
        if let Some(acc_id) = event.scope.cloud_account_id {
            return ctx.granted_account_ids.contains(&acc_id);
        }
    }

    false
}

/// Real-time API token revocation/rotation teardown hub for SSE streams (`API-01`, `ID-01`).
#[derive(Clone, Debug)]
pub struct ApiTokenRevocationEvent {
    pub user_id: UserId,
    pub api_token_id: Option<ApiTokenId>,
    pub revoke_all_tokens: bool,
    pub reason: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct ApiTokenRevocationHub {
    tx: broadcast::Sender<ApiTokenRevocationEvent>,
}

impl Default for ApiTokenRevocationHub {
    fn default() -> Self {
        Self::new(512)
    }
}

impl ApiTokenRevocationHub {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    pub fn publish_token_revoked(
        &self,
        user_id: UserId,
        api_token_id: ApiTokenId,
        reason: impl Into<String>,
        occurred_at: DateTime<Utc>,
    ) {
        let _ = self.tx.send(ApiTokenRevocationEvent {
            user_id,
            api_token_id: Some(api_token_id),
            revoke_all_tokens: false,
            reason: reason.into(),
            occurred_at,
        });
    }

    pub fn publish_user_tokens_revoked(
        &self,
        user_id: UserId,
        reason: impl Into<String>,
        occurred_at: DateTime<Utc>,
    ) {
        let _ = self.tx.send(ApiTokenRevocationEvent {
            user_id,
            api_token_id: None,
            revoke_all_tokens: true,
            reason: reason.into(),
            occurred_at,
        });
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ApiTokenRevocationEvent> {
        self.tx.subscribe()
    }

    /// Subscribe to immediate teardown notifications for a specific `(user_id, api_token_id)`.
    #[must_use]
    pub fn subscribe_principal(
        &self,
        user_id: UserId,
        api_token_id: Option<ApiTokenId>,
    ) -> oneshot::Receiver<String> {
        let (tx, rx) = oneshot::channel::<String>();
        let mut bcast = self.tx.subscribe();
        tokio::spawn(async move {
            let mut tx = Some(tx);
            loop {
                tokio::select! {
                    _ = async {
                        if let Some(ref mut sender) = tx {
                            sender.closed().await;
                        }
                    } => {
                        break;
                    }
                    msg = bcast.recv() => {
                        match msg {
                            Ok(ev) => {
                                let matches_user = ev.user_id == user_id;
                                let matches_token = ev.revoke_all_tokens
                                    || api_token_id.is_some_and(|tid| ev.api_token_id == Some(tid));
                                if matches_user && matches_token {
                                    if let Some(sender) = tx.take() {
                                        let _ = sender.send(ev.reason);
                                    }
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(sender) = tx.take() {
                                    let _ = sender.send("api_token_revocation_stream_lagged".to_string());
                                }
                                break;
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
        rx
    }
}

pub type SseExternalSink = Arc<dyn Fn(SseEventEnvelope) + Send + Sync>;

/// Replay result returned by [`SseEventPublisher::replay_for_principal`].
#[derive(Clone, Debug)]
pub enum SseReplayOutcome {
    Events(Vec<SseEventEnvelope>),
    ResyncRequired {
        reason: String,
        suggested_endpoints: Vec<String>,
    },
}

#[derive(Debug)]
struct ReplayRingState {
    events: VecDeque<ScopedSseEvent>,
    oldest_evicted_id: Option<EventId>,
    last_ulid: Option<Ulid>,
}

/// Typed, tenant-filtered SSE event publisher with monotonic ULID cursors,
/// bounded `Last-Event-ID` replay window, `resync_required` gap signaling, and
/// API-token revocation teardown hooks.
pub struct SseEventPublisher {
    clock: Arc<dyn Clock>,
    replay_capacity: usize,
    replay_window: ChronoDuration,
    tx: broadcast::Sender<ScopedSseEvent>,
    ring: Mutex<ReplayRingState>,
    api_token_revocations: Arc<ApiTokenRevocationHub>,
    external_sink: RwLock<Option<SseExternalSink>>,
}

impl std::fmt::Debug for SseEventPublisher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = self.ring.lock().map(|g| g.events.len()).unwrap_or(0);
        f.debug_struct("SseEventPublisher")
            .field("replay_capacity", &self.replay_capacity)
            .field("replay_window_secs", &self.replay_window.num_seconds())
            .field("buffered_events", &len)
            .finish()
    }
}

impl SseEventPublisher {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::with_replay_config(
            clock,
            DEFAULT_SSE_REPLAY_CAPACITY,
            ChronoDuration::seconds(DEFAULT_SSE_REPLAY_WINDOW_SECS),
        )
    }

    #[must_use]
    pub fn with_replay_config(
        clock: Arc<dyn Clock>,
        replay_capacity: usize,
        replay_window: ChronoDuration,
    ) -> Self {
        let cap = replay_capacity.max(16);
        let (tx, _) = broadcast::channel(cap);
        Self {
            clock,
            replay_capacity: cap,
            replay_window: replay_window.max(ChronoDuration::seconds(1)),
            tx,
            ring: Mutex::new(ReplayRingState {
                events: VecDeque::with_capacity(cap),
                oldest_evicted_id: None,
                last_ulid: None,
            }),
            api_token_revocations: Arc::new(ApiTokenRevocationHub::default()),
            external_sink: RwLock::new(None),
        }
    }

    #[must_use]
    pub fn with_api_token_revocation_hub(mut self, hub: Arc<ApiTokenRevocationHub>) -> Self {
        self.api_token_revocations = hub;
        self
    }

    pub fn set_external_sink(&self, sink: SseExternalSink) {
        if let Ok(mut guard) = self.external_sink.write() {
            *guard = Some(sink);
        }
    }

    #[must_use]
    pub fn api_token_revocation_hub(&self) -> &Arc<ApiTokenRevocationHub> {
        &self.api_token_revocations
    }

    /// Generate a strictly monotonic ULID [`EventId`] at `clock.now_utc()` even when
    /// `SimClock` is frozen at a single millisecond.
    fn next_monotonic_event_id(&self, state: &mut ReplayRingState, now: DateTime<Utc>) -> EventId {
        let ts_ms = u64::try_from(now.timestamp_millis().max(0)).unwrap_or(0);
        let fresh = Ulid::from_parts(ts_ms, rand::random::<u128>());
        let chosen = match state.last_ulid {
            Some(prev) if fresh <= prev => {
                let raw = u128::from(prev).saturating_add(1);
                Ulid::from(raw)
            }
            _ => fresh,
        };
        state.last_ulid = Some(chosen);
        EventId::from_ulid(chosen)
    }

    /// Publish an arbitrary typed SSE event with explicit visibility scope and automatic secret redaction.
    pub fn publish_scoped(
        &self,
        event_type: SseEventType,
        payload: Value,
        scope: EventVisibilityScope,
    ) -> ScopedSseEvent {
        let now = self.clock.now_utc();
        let redacted_payload = redact_notification_value(&payload);

        let scoped = {
            let mut guard = self.ring.lock().expect("sse replay ring mutex");
            let event_id = self.next_monotonic_event_id(&mut guard, now);

            // Evict expired events outside replay_window
            let cutoff = now - self.replay_window;
            while let Some(front) = guard.events.front() {
                if front.envelope.occurred_at < cutoff {
                    if let Some(removed) = guard.events.pop_front() {
                        guard.oldest_evicted_id = Some(removed.event_id);
                    }
                } else {
                    break;
                }
            }
            while guard.events.len() >= self.replay_capacity {
                if let Some(removed) = guard.events.pop_front() {
                    guard.oldest_evicted_id = Some(removed.event_id);
                }
            }

            let envelope = SseEventEnvelope {
                event_id: event_id.to_string(),
                event_type,
                occurred_at: now,
                payload: redacted_payload,
            };
            let scoped = ScopedSseEvent {
                event_id,
                envelope,
                scope,
            };
            if event_type != SseEventType::SessionRevoked && event_type != SseEventType::Ping {
                guard.events.push_back(scoped.clone());
            }
            scoped
        };

        let _ = self.tx.send(scoped.clone());
        if let Ok(guard) = self.external_sink.read() {
            if let Some(ref sink) = *guard {
                sink(scoped.envelope.clone());
            }
        }
        scoped
    }

    // ------------------------------------------------------------------------
    // Typed SSE Event Builders (`job.updated`, `batch.updated`, `countdown.updated`,
    // `breaker.updated`, `instance.updated`, `notification.dispatched`, `session.revoked`)
    // ------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn publish_job_updated(
        &self,
        tenant_user_id: Option<UserId>,
        cloud_account_id: Option<AccountId>,
        job_id: Uuid,
        batch_id: Option<Uuid>,
        job_type: &str,
        target_id: Option<Uuid>,
        status: &str,
        attempt_count: i32,
        error_code: Option<&str>,
    ) -> ScopedSseEvent {
        let scope = match tenant_user_id {
            Some(uid) => EventVisibilityScope {
                tenant_user_id: Some(uid),
                cloud_account_id,
                ..EventVisibilityScope::default()
            },
            None => EventVisibilityScope::super_admin_only(),
        };
        self.publish_scoped(
            SseEventType::JobUpdated,
            json!({
                "job_id": job_id.to_string(),
                "batch_id": batch_id.map(|b| b.to_string()),
                "job_type": job_type,
                "target_id": target_id.map(|t| t.to_string()),
                "status": status,
                "attempt_count": attempt_count,
                "error_code": error_code,
            }),
            scope,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_batch_updated(
        &self,
        tenant_user_id: UserId,
        batch_id: Uuid,
        status: &str,
        succeeded_count: i32,
        failed_count: i32,
        pending_count: i32,
        cancelled_count: i32,
    ) -> ScopedSseEvent {
        self.publish_scoped(
            SseEventType::BatchUpdated,
            json!({
                "batch_id": batch_id.to_string(),
                "status": status,
                "succeeded_count": succeeded_count,
                "failed_count": failed_count,
                "pending_count": pending_count,
                "cancelled_count": cancelled_count,
            }),
            EventVisibilityScope::tenant(tenant_user_id),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_countdown_updated(
        &self,
        tenant_user_id: UserId,
        cloud_account_id: Option<AccountId>,
        countdown_id: Uuid,
        instance_id: Uuid,
        status: &str,
        version: i64,
        execute_after: Option<DateTime<Utc>>,
    ) -> ScopedSseEvent {
        self.publish_scoped(
            SseEventType::CountdownUpdated,
            json!({
                "countdown_id": countdown_id.to_string(),
                "instance_id": instance_id.to_string(),
                "status": status,
                "version": version,
                "execute_after": execute_after,
            }),
            EventVisibilityScope {
                tenant_user_id: Some(tenant_user_id),
                cloud_account_id,
                ..EventVisibilityScope::default()
            },
        )
    }

    pub fn publish_breaker_updated(
        &self,
        tenant_user_id: Option<UserId>,
        cloud_account_id: Option<AccountId>,
        lock_id: Uuid,
        instance_id: Option<Uuid>,
        status: &str,
        period: &str,
    ) -> ScopedSseEvent {
        let scope = match tenant_user_id {
            Some(uid) => EventVisibilityScope {
                tenant_user_id: Some(uid),
                cloud_account_id,
                ..EventVisibilityScope::default()
            },
            None => EventVisibilityScope::super_admin_only(),
        };
        self.publish_scoped(
            SseEventType::TrafficBreakerUpdated,
            json!({
                "lock_id": lock_id.to_string(),
                "instance_id": instance_id.map(|i| i.to_string()),
                "status": status,
                "period": period,
            }),
            scope,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_instance_updated(
        &self,
        tenant_user_id: Option<UserId>,
        cloud_account_id: Option<AccountId>,
        instance_id: Uuid,
        generation: i64,
        state: &str,
        public_ipv4: Option<&str>,
        active_lock_types: &[&str],
    ) -> ScopedSseEvent {
        let scope = match tenant_user_id {
            Some(uid) => EventVisibilityScope {
                tenant_user_id: Some(uid),
                cloud_account_id,
                ..EventVisibilityScope::default()
            },
            None => EventVisibilityScope::super_admin_only(),
        };
        self.publish_scoped(
            SseEventType::InstanceUpdated,
            json!({
                "instance_id": instance_id.to_string(),
                "generation": generation,
                "state": state,
                "public_ipv4": public_ipv4,
                "active_lock_types": active_lock_types,
            }),
            scope,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_notification_dispatched(
        &self,
        tenant_user_id: Option<UserId>,
        delivery_id: NotificationOutboxId,
        channel_id: NotificationChannelId,
        notification_event_id: &str,
        category: &str,
        status: NotificationOutboxStatus,
        receipt_id: Option<&str>,
    ) -> ScopedSseEvent {
        let scope = match tenant_user_id {
            Some(uid) => EventVisibilityScope::tenant(uid),
            None => EventVisibilityScope::super_admin_only(),
        };
        self.publish_scoped(
            SseEventType::NotificationDeliveryUpdated,
            json!({
                "delivery_id": delivery_id.0.to_string(),
                "channel_id": channel_id.0.to_string(),
                "notification_event_id": notification_event_id,
                "category": category,
                "status": outbox_status_str(status),
                "receipt_id": receipt_id,
            }),
            scope,
        )
    }

    pub fn publish_dns_sync_updated(
        &self,
        tenant_user_id: UserId,
        binding_id: Uuid,
        sync_status: &str,
        a_status: Option<&str>,
        aaaa_status: Option<&str>,
    ) -> ScopedSseEvent {
        self.publish_scoped(
            SseEventType::DnsSyncUpdated,
            json!({
                "binding_id": binding_id.to_string(),
                "sync_status": sync_status,
                "a_status": a_status,
                "aaaa_status": aaaa_status,
            }),
            EventVisibilityScope::tenant(tenant_user_id),
        )
    }

    pub fn publish_account_sync_updated(
        &self,
        cloud_account_id: AccountId,
        region: Option<&str>,
        overall_status: &str,
    ) -> ScopedSseEvent {
        self.publish_scoped(
            SseEventType::AccountSyncUpdated,
            json!({
                "account_id": cloud_account_id.0.to_string(),
                "region": region,
                "overall_status": overall_status,
            }),
            EventVisibilityScope::shared_account(cloud_account_id),
        )
    }

    pub fn publish_backup_updated(&self, backup_id: Uuid, status: &str) -> ScopedSseEvent {
        self.publish_scoped(
            SseEventType::BackupUpdated,
            json!({
                "backup_id": backup_id.to_string(),
                "status": status,
            }),
            EventVisibilityScope::super_admin_only(),
        )
    }

    pub fn publish_session_revoked(
        &self,
        user_id: UserId,
        session_id: Option<SessionId>,
        api_token_id: Option<ApiTokenId>,
        reason: impl Into<String>,
    ) -> ScopedSseEvent {
        let reason_str = reason.into();
        let now = self.clock.now_utc();
        if let Some(tid) = api_token_id {
            self.api_token_revocations
                .publish_token_revoked(user_id, tid, reason_str.clone(), now);
        }
        self.publish_scoped(
            SseEventType::SessionRevoked,
            json!({ "reason": reason_str }),
            EventVisibilityScope::session_revoked(user_id, session_id, api_token_id),
        )
    }

    /// Trigger immediate teardown for an API token revocation/rotation.
    pub fn notify_api_token_revoked(
        &self,
        user_id: UserId,
        api_token_id: ApiTokenId,
        reason: impl Into<String>,
    ) -> ScopedSseEvent {
        self.publish_session_revoked(user_id, None, Some(api_token_id), reason)
    }

    /// Replay buffered SSE events visible to `ctx` strictly after `after_event_id`.
    #[must_use]
    pub fn replay_for_principal(
        &self,
        ctx: &PrincipalVisibilityContext,
        after_event_id: Option<EventId>,
        invalid_cursor: bool,
        topics: &[String],
    ) -> SseReplayOutcome {
        if invalid_cursor {
            return SseReplayOutcome::ResyncRequired {
                reason: "invalid_last_event_id".to_string(),
                suggested_endpoints: default_resync_endpoints(),
            };
        }
        if !ctx.active || ctx.principal.status != UserStatus::Active {
            return SseReplayOutcome::Events(Vec::new());
        }

        let now = self.clock.now_utc();
        let guard = self.ring.lock().expect("sse replay ring mutex");

        if let Some(cursor) = after_event_id {
            let cursor_dt = DateTime::<Utc>::from(cursor.0.datetime());
            if now - cursor_dt > self.replay_window {
                return SseReplayOutcome::ResyncRequired {
                    reason: "cursor_outside_replay_window".to_string(),
                    suggested_endpoints: default_resync_endpoints(),
                };
            }
            if let Some(evicted_id) = guard.oldest_evicted_id {
                if cursor <= evicted_id {
                    return SseReplayOutcome::ResyncRequired {
                        reason: "cursor_outside_replay_window".to_string(),
                        suggested_endpoints: default_resync_endpoints(),
                    };
                }
            }
        }

        let events = guard
            .events
            .iter()
            .filter(|ev| {
                if let Some(cursor) = after_event_id {
                    if ev.event_id <= cursor {
                        return false;
                    }
                }
                envelope_visible_to_principal(ev, ctx)
                    && topic_matches_event(topics, ev.envelope.event_type)
            })
            .map(|ev| ev.envelope.clone())
            .collect();

        SseReplayOutcome::Events(events)
    }

    /// Subscribe to a tenant-filtered live stream of [`SseEventEnvelope`]s via an `mpsc::Receiver`.
    #[must_use]
    pub fn subscribe_filtered_mpsc(
        &self,
        ctx: PrincipalVisibilityContext,
        topics: Vec<String>,
        channel_capacity: usize,
    ) -> mpsc::Receiver<SseEventEnvelope> {
        let (tx, rx) = mpsc::channel(channel_capacity.max(16));
        let mut bcast = self.tx.subscribe();
        let clock = Arc::clone(&self.clock);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    msg = bcast.recv() => {
                        match msg {
                            Ok(scoped) => {
                                if !envelope_visible_to_principal(&scoped, &ctx) {
                                    continue;
                                }
                                if !topic_matches_event(&topics, scoped.envelope.event_type) {
                                    continue;
                                }
                                let is_revoked = scoped.envelope.event_type == SseEventType::SessionRevoked;
                                if tx.send(scoped.envelope).await.is_err() || is_revoked {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                let resync = SseEventEnvelope {
                                    event_id: EventId::new().to_string(),
                                    event_type: SseEventType::ResyncRequired,
                                    occurred_at: clock.now_utc(),
                                    payload: json!({
                                        "reason": "stream_lagged",
                                        "suggested_endpoints": default_resync_endpoints(),
                                    }),
                                };
                                let _ = tx.send(resync).await;
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });

        rx
    }
}

// ============================================================================
// Notification Outbox Backend + Outbox Dispatch Worker & Orchestrator
// ============================================================================

/// `D33Repo`-backed [`NotificationOutboxBackend`] integrating `D16Repo` decryption,
/// `C08Repo` outbox state transitions, quiet hours, and digest buffering.
#[derive(Clone)]
pub struct D33PgOutboxBackend {
    pub repo: D33Repo,
    pub cipher: Arc<dyn SecretCipher>,
}

impl D33PgOutboxBackend {
    #[must_use]
    pub fn new(repo: D33Repo, cipher: Arc<dyn SecretCipher>) -> Self {
        Self { repo, cipher }
    }
}

#[async_trait]
impl NotificationOutboxBackend for D33PgOutboxBackend {
    async fn list_routing_candidates(
        &self,
        tenant_user_id: Option<UserId>,
        include_system_fault: bool,
    ) -> CoreResult<Vec<RoutingChannelInfo>> {
        let rows = self
            .repo
            .list_routing_candidates_worker(tenant_user_id, include_system_fault)
            .await?;
        Ok(rows
            .into_iter()
            .map(|cand| RoutingChannelInfo {
                id: cand.channel.id,
                tenant_user_id: cand.channel.tenant_user_id,
                is_system_fault: cand.channel.scope == NotificationScope::SystemFault,
                channel_type: cand.channel.channel_type,
                is_enabled: cand.channel.is_enabled,
                quiet_hours: QuietHoursPolicy {
                    start: cand.channel.quiet_hours_start,
                    end: cand.channel.quiet_hours_end,
                    timezone: cand.channel.quiet_iana_timezone.clone(),
                    allow_urgent_override: cand.channel.allow_urgent_override,
                },
                daily_digest_enabled: cand.channel.daily_digest_enabled,
                subscriptions: cand
                    .subscriptions
                    .into_iter()
                    .map(|s| RoutingSubscriptionInfo {
                        event_type: s.event_type,
                        min_severity: s.min_severity,
                        is_enabled: s.is_enabled,
                    })
                    .collect(),
            })
            .collect())
    }

    async fn enqueue_outbox(&self, req: &EnqueueOutboxRequest) -> CoreResult<EnqueueOutboxOutcome> {
        let input = EnqueueOutboxInput {
            tenant_user_id: req.tenant_user_id,
            channel_id: req.channel_id,
            event_id: parse_or_derive_event_uuid(&req.event_id),
            event_type: req.event_type.clone(),
            severity: req.severity,
            dedupe_key: Some(req.dedupe_key.clone()),
            payload_redacted: req.payload_redacted.clone(),
            max_attempts: req.max_attempts.max(1),
            next_attempt_at: Some(req.next_attempt_at),
        };
        let out = self.repo.enqueue_outbox_worker(&input).await?;
        Ok(EnqueueOutboxOutcome {
            outbox_id: out.row.id,
            deduplicated: out.deduplicated,
            status: out.row.status,
        })
    }

    async fn buffer_digest_event(
        &self,
        req: &EnqueueOutboxRequest,
    ) -> CoreResult<EnqueueOutboxOutcome> {
        let input = EnqueueOutboxInput {
            tenant_user_id: req.tenant_user_id,
            channel_id: req.channel_id,
            event_id: parse_or_derive_event_uuid(&req.event_id),
            event_type: req.event_type.clone(),
            severity: req.severity,
            dedupe_key: Some(format!("digest_buf:{}", req.dedupe_key)),
            payload_redacted: req.payload_redacted.clone(),
            max_attempts: req.max_attempts.max(1),
            next_attempt_at: Some(req.next_attempt_at),
        };
        let out = self.repo.buffer_digest_event(&input).await?;
        Ok(EnqueueOutboxOutcome {
            outbox_id: out.row.id,
            deduplicated: out.deduplicated,
            status: out.row.status,
        })
    }

    async fn flush_due_digests(
        &self,
        now: DateTime<Utc>,
        force_all: bool,
    ) -> CoreResult<Vec<NotificationOutboxId>> {
        self.repo.flush_due_digests(now, force_all).await
    }

    async fn claim_pending_batch(
        &self,
        limit: i64,
        now: DateTime<Utc>,
        lease_secs: i64,
    ) -> CoreResult<Vec<OutboxDispatchItem>> {
        let claimed = self
            .repo
            .claim_pending_outbox_with_decrypted_channels(
                limit,
                now,
                lease_secs,
                self.cipher.as_ref(),
            )
            .await?;

        let mut items = Vec::with_capacity(claimed.len());
        for entry in claimed {
            let secrets_json = entry.decrypted_secrets?;
            items.push(OutboxDispatchItem {
                id: entry.outbox.id,
                tenant_user_id: entry.outbox.tenant_user_id,
                channel_id: entry.outbox.channel_id,
                channel_type: entry.channel.channel_type,
                event_id: entry.outbox.event_id.to_string(),
                event_type: entry.outbox.event_type,
                severity: entry.outbox.severity,
                dedupe_key: entry.outbox.dedupe_key,
                payload_redacted: entry.outbox.payload_redacted,
                attempt_count: entry.outbox.attempt_count,
                max_attempts: entry.outbox.max_attempts,
                config_json: entry.channel.config_json,
                secrets_json,
            });
        }
        Ok(items)
    }

    async fn check_recipient_authorized(&self, item: &OutboxDispatchItem) -> CoreResult<bool> {
        self.repo
            .check_recipient_authorized_worker(
                item.channel_id,
                &item.event_type,
                item.severity,
                item.tenant_user_id,
                &item.payload_redacted,
            )
            .await
    }

    async fn mark_accepted(
        &self,
        id: NotificationOutboxId,
        receipt_id: Option<&str>,
        accepted_at: DateTime<Utc>,
    ) -> CoreResult<()> {
        let _ = self
            .repo
            .mark_outbox_accepted(id, receipt_id, accepted_at)
            .await?;
        Ok(())
    }

    async fn mark_delivered(
        &self,
        id: NotificationOutboxId,
        receipt_id: Option<&str>,
        delivered_at: DateTime<Utc>,
    ) -> CoreResult<()> {
        let _ = self
            .repo
            .mark_outbox_delivered(id, receipt_id, delivered_at)
            .await?;
        Ok(())
    }

    async fn mark_retry_or_failed(
        &self,
        id: NotificationOutboxId,
        error_message: &str,
        retryable: bool,
        now: DateTime<Utc>,
        backoff_secs: i64,
    ) -> CoreResult<NotificationOutboxStatus> {
        let updated = self
            .repo
            .mark_outbox_retry_or_failed_with_delay(
                id,
                error_message,
                retryable,
                now,
                backoff_secs,
                None,
            )
            .await?;
        Ok(updated.status)
    }

    async fn mark_suppressed(&self, id: NotificationOutboxId, reason: &str) -> CoreResult<()> {
        let _ = self.repo.mark_outbox_suppressed(id, reason).await?;
        Ok(())
    }
}

/// Outbox dispatch worker draining `notification_outbox` (`SKIP LOCKED`) across all 5 concrete
/// adapters using `Clock`-driven bounded backoff (zero real sleeps in tests) and emitting
/// tenant-scoped SSE `notification.delivery_updated` events.
pub struct OutboxDispatchWorker {
    repo: D33Repo,
    cipher: Arc<dyn SecretCipher>,
    registry: Arc<ChannelRegistry>,
    sse_publisher: Arc<SseEventPublisher>,
    clock: Arc<dyn Clock>,
    base_backoff_secs: i64,
    claim_lease_secs: i64,
}

impl std::fmt::Debug for OutboxDispatchWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboxDispatchWorker")
            .field("registry", &self.registry)
            .field("base_backoff_secs", &self.base_backoff_secs)
            .field("claim_lease_secs", &self.claim_lease_secs)
            .finish()
    }
}

impl OutboxDispatchWorker {
    #[must_use]
    pub fn new(
        repo: D33Repo,
        cipher: Arc<dyn SecretCipher>,
        registry: Arc<ChannelRegistry>,
        sse_publisher: Arc<SseEventPublisher>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            repo,
            cipher,
            registry,
            sse_publisher,
            clock,
            base_backoff_secs: DEFAULT_DISPATCH_BACKOFF_SECS,
            claim_lease_secs: DEFAULT_CLAIM_LEASE_SECS,
        }
    }

    /// Construct a production-wired worker loading `egress_allowlist_cidrs` from PG17 into
    /// `C08` `PolicyEgressValidator` and registering all 5 concrete channel adapters.
    pub async fn with_db_allowlist(
        repo: D33Repo,
        cipher: Arc<dyn SecretCipher>,
        sse_publisher: Arc<SseEventPublisher>,
        clock: Arc<dyn Clock>,
    ) -> CoreResult<Self> {
        let validator = Arc::new(load_policy_egress_validator_from_repo(&repo).await?);
        let registry = build_live_channel_registry(validator, Arc::clone(&clock));
        Ok(Self::new(repo, cipher, registry, sse_publisher, clock))
    }

    #[must_use]
    pub fn with_backoff_and_lease(mut self, base_backoff_secs: i64, claim_lease_secs: i64) -> Self {
        self.base_backoff_secs = base_backoff_secs.max(1);
        self.claim_lease_secs = claim_lease_secs.max(5);
        self
    }

    #[must_use]
    pub fn registry(&self) -> &Arc<ChannelRegistry> {
        &self.registry
    }

    /// Execute one bounded `SKIP LOCKED` claim & dispatch batch at `clock.now_utc()`.
    pub async fn dispatch_once(&self, limit: i64) -> CoreResult<DispatchBatchReport> {
        let now = self.clock.now_utc();
        let reaped = self.repo.reap_exhausted_sending_leases(now).await?;
        for expired in reaped {
            self.sse_publisher.publish_notification_dispatched(
                expired.tenant_user_id,
                expired.id,
                expired.channel_id,
                &expired.event_id.to_string(),
                &expired.event_type,
                NotificationOutboxStatus::Failed,
                expired.provider_receipt_id.as_deref(),
            );
        }

        let claimed = self
            .repo
            .claim_pending_outbox_with_decrypted_channels(
                limit,
                now,
                self.claim_lease_secs,
                self.cipher.as_ref(),
            )
            .await?;

        let mut report = DispatchBatchReport {
            claimed: claimed.len(),
            ..DispatchBatchReport::default()
        };

        for entry in claimed {
            let ob = &entry.outbox;
            let is_system_fault = entry.channel.scope == NotificationScope::SystemFault;
            let sse_tenant = if is_system_fault {
                None
            } else {
                ob.tenant_user_id
            };

            let authorized = self
                .repo
                .check_recipient_authorized_worker(
                    ob.channel_id,
                    &ob.event_type,
                    ob.severity,
                    ob.tenant_user_id,
                    &ob.payload_redacted,
                )
                .await?;

            if !authorized {
                let reason = "recipient authorization revoked, unsubscribed, or channel disabled";
                let _ = self.repo.mark_outbox_suppressed(ob.id, reason).await?;
                let _ = self
                    .repo
                    .record_delivery_audit_worker(&DeliveryAuditInput {
                        beneficiary_user_id: ob.tenant_user_id,
                        channel_id: ob.channel_id,
                        outbox_id: ob.id,
                        event_type: &ob.event_type,
                        outcome: "denied",
                        attempt_count: ob.attempt_count,
                        error_code: Some("RECIPIENT_REVOKED"),
                        details: json!({ "reason": reason }),
                        occurred_at: now,
                    })
                    .await;
                self.sse_publisher.publish_notification_dispatched(
                    sse_tenant,
                    ob.id,
                    ob.channel_id,
                    &ob.event_id.to_string(),
                    &ob.event_type,
                    NotificationOutboxStatus::Suppressed,
                    None,
                );
                report.suppressed += 1;
                continue;
            }

            let secrets_json = match entry.decrypted_secrets {
                Ok(val) => val,
                Err(err) => {
                    let sanitized = redact_notification_text(&err.message);
                    let updated = self
                        .repo
                        .mark_outbox_retry_or_failed_with_delay(
                            ob.id,
                            &sanitized,
                            false,
                            now,
                            self.base_backoff_secs,
                            None,
                        )
                        .await?;
                    self.sse_publisher.publish_notification_dispatched(
                        sse_tenant,
                        ob.id,
                        ob.channel_id,
                        &ob.event_id.to_string(),
                        &ob.event_type,
                        updated.status,
                        None,
                    );
                    report.failed += 1;
                    continue;
                }
            };

            let adapter = match self
                .registry
                .resolve_channel(
                    ob.channel_id,
                    entry.channel.channel_type,
                    &entry.channel.config_json,
                    &secrets_json,
                )
                .await
            {
                Ok(ch) => ch,
                Err(err) => {
                    let sanitized = redact_notification_text(&err.message);
                    let retryable = is_retryable_error(&err);
                    let retry_after = extract_retry_after_secs(&err);
                    let updated = self
                        .repo
                        .mark_outbox_retry_or_failed_with_delay(
                            ob.id,
                            &sanitized,
                            retryable,
                            now,
                            self.base_backoff_secs,
                            retry_after,
                        )
                        .await?;
                    self.sse_publisher.publish_notification_dispatched(
                        sse_tenant,
                        ob.id,
                        ob.channel_id,
                        &ob.event_id.to_string(),
                        &ob.event_type,
                        updated.status,
                        None,
                    );
                    if updated.status == NotificationOutboxStatus::Failed {
                        report.failed += 1;
                    } else {
                        report.retried += 1;
                    }
                    continue;
                }
            };

            let dispatch_item = OutboxDispatchItem {
                id: ob.id,
                tenant_user_id: ob.tenant_user_id,
                channel_id: ob.channel_id,
                channel_type: entry.channel.channel_type,
                event_id: ob.event_id.to_string(),
                event_type: ob.event_type.clone(),
                severity: ob.severity,
                dedupe_key: ob.dedupe_key.clone(),
                payload_redacted: ob.payload_redacted.clone(),
                attempt_count: ob.attempt_count,
                max_attempts: ob.max_attempts,
                config_json: entry.channel.config_json.clone(),
                secrets_json,
            };
            let msg = build_redacted_message_from_outbox(&dispatch_item, now);

            match adapter.send(&msg).await {
                Ok(receipt) if receipt.accepted => {
                    let rid = Some(receipt.receipt_id.as_str());
                    let _ = self.repo.mark_outbox_accepted(ob.id, rid, now).await?;
                    let mut final_status = NotificationOutboxStatus::Accepted;
                    report.accepted += 1;

                    if receipt
                        .message
                        .as_deref()
                        .is_some_and(|m| m.eq_ignore_ascii_case("delivered"))
                    {
                        let _ = self.repo.mark_outbox_delivered(ob.id, rid, now).await?;
                        final_status = NotificationOutboxStatus::Delivered;
                        report.delivered += 1;
                    }

                    let _ = self
                        .repo
                        .record_delivery_audit_worker(&DeliveryAuditInput {
                            beneficiary_user_id: ob.tenant_user_id,
                            channel_id: ob.channel_id,
                            outbox_id: ob.id,
                            event_type: &ob.event_type,
                            outcome: "succeeded",
                            attempt_count: ob.attempt_count,
                            error_code: None,
                            details: json!({
                                "receipt_id": receipt.receipt_id,
                                "status": outbox_status_str(final_status),
                            }),
                            occurred_at: now,
                        })
                        .await;

                    self.sse_publisher.publish_notification_dispatched(
                        sse_tenant,
                        ob.id,
                        ob.channel_id,
                        &ob.event_id.to_string(),
                        &ob.event_type,
                        final_status,
                        rid,
                    );
                }
                Ok(receipt) => {
                    let reason = redact_notification_text(
                        receipt
                            .message
                            .as_deref()
                            .unwrap_or("provider rejected notification"),
                    );
                    let updated = self
                        .repo
                        .mark_outbox_retry_or_failed_with_delay(
                            ob.id,
                            &reason,
                            false,
                            now,
                            self.base_backoff_secs,
                            None,
                        )
                        .await?;
                    let _ = self
                        .repo
                        .record_delivery_audit_worker(&DeliveryAuditInput {
                            beneficiary_user_id: ob.tenant_user_id,
                            channel_id: ob.channel_id,
                            outbox_id: ob.id,
                            event_type: &ob.event_type,
                            outcome: "failed",
                            attempt_count: ob.attempt_count,
                            error_code: Some("PROVIDER_REJECTED"),
                            details: json!({ "error": reason }),
                            occurred_at: now,
                        })
                        .await;
                    self.sse_publisher.publish_notification_dispatched(
                        sse_tenant,
                        ob.id,
                        ob.channel_id,
                        &ob.event_id.to_string(),
                        &ob.event_type,
                        updated.status,
                        None,
                    );
                    if updated.status == NotificationOutboxStatus::Failed {
                        report.failed += 1;
                    } else {
                        report.retried += 1;
                    }
                }
                Err(err) => {
                    let retryable = is_retryable_error(&err);
                    let retry_after = extract_retry_after_secs(&err);
                    let sanitized = redact_notification_text(&err.message);
                    let updated = self
                        .repo
                        .mark_outbox_retry_or_failed_with_delay(
                            ob.id,
                            &sanitized,
                            retryable,
                            now,
                            self.base_backoff_secs,
                            retry_after,
                        )
                        .await?;
                    let _ = self
                        .repo
                        .record_delivery_audit_worker(&DeliveryAuditInput {
                            beneficiary_user_id: ob.tenant_user_id,
                            channel_id: ob.channel_id,
                            outbox_id: ob.id,
                            event_type: &ob.event_type,
                            outcome: "failed",
                            attempt_count: ob.attempt_count,
                            error_code: Some(err.code.as_str()),
                            details: json!({
                                "error": sanitized,
                                "retryable": retryable,
                                "next_attempt_at": updated.next_attempt_at,
                            }),
                            occurred_at: now,
                        })
                        .await;
                    self.sse_publisher.publish_notification_dispatched(
                        sse_tenant,
                        ob.id,
                        ob.channel_id,
                        &ob.event_id.to_string(),
                        &ob.event_type,
                        updated.status,
                        None,
                    );
                    if updated.status == NotificationOutboxStatus::Failed {
                        report.failed += 1;
                    } else {
                        report.retried += 1;
                    }
                }
            }
        }

        Ok(report)
    }
}

/// Top-level Stage D33 Event & Notification Orchestrator combining transactional outbox
/// fan-out, digest flushing, 5-adapter `SKIP LOCKED` dispatch, and tenant-filtered SSE publishing.
pub struct EventOrchestrationService {
    repo: D33Repo,
    backend: Arc<D33PgOutboxBackend>,
    manager: NotificationManager,
    worker: OutboxDispatchWorker,
    sse_publisher: Arc<SseEventPublisher>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for EventOrchestrationService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventOrchestrationService")
            .field("worker", &self.worker)
            .field("sse_publisher", &self.sse_publisher)
            .finish()
    }
}

impl EventOrchestrationService {
    #[must_use]
    pub fn new(
        repo: D33Repo,
        cipher: Arc<dyn SecretCipher>,
        registry: Arc<ChannelRegistry>,
        sse_publisher: Arc<SseEventPublisher>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let backend = Arc::new(D33PgOutboxBackend::new(repo.clone(), Arc::clone(&cipher)));
        let manager = NotificationManager::new(
            Arc::clone(&backend) as Arc<dyn NotificationOutboxBackend>,
            Arc::clone(&registry),
        );
        let worker = OutboxDispatchWorker::new(
            repo.clone(),
            cipher,
            registry,
            Arc::clone(&sse_publisher),
            Arc::clone(&clock),
        );
        Self {
            repo,
            backend,
            manager,
            worker,
            sse_publisher,
            clock,
        }
    }

    pub async fn with_db_allowlist(
        repo: D33Repo,
        cipher: Arc<dyn SecretCipher>,
        sse_publisher: Arc<SseEventPublisher>,
        clock: Arc<dyn Clock>,
    ) -> CoreResult<Self> {
        let validator = Arc::new(load_policy_egress_validator_from_repo(&repo).await?);
        let registry = build_live_channel_registry(validator, Arc::clone(&clock));
        Ok(Self::new(repo, cipher, registry, sse_publisher, clock))
    }

    #[must_use]
    pub fn repo(&self) -> &D33Repo {
        &self.repo
    }

    #[must_use]
    pub fn backend(&self) -> &Arc<D33PgOutboxBackend> {
        &self.backend
    }

    #[must_use]
    pub fn worker(&self) -> &OutboxDispatchWorker {
        &self.worker
    }

    #[must_use]
    pub fn sse_publisher(&self) -> &Arc<SseEventPublisher> {
        &self.sse_publisher
    }

    #[must_use]
    pub fn api_token_revocation_hub(&self) -> &Arc<ApiTokenRevocationHub> {
        self.sse_publisher.api_token_revocation_hub()
    }

    /// Route an event across eligible channels, applying redaction, subscription filtering,
    /// quiet-hours deferral vs critical safety override, daily digest buffering, and `(event_id, channel_id)` dedup.
    pub async fn emit_notification_event(
        &self,
        event: &NotificationEventInput,
    ) -> CoreResult<RouteDispatchReport> {
        let now = self.clock.now_utc();
        self.manager.publish_event(event, now).await
    }

    /// Flush due daily digests at `clock.now_utc()` into `digest.daily_summary` outbox items.
    pub async fn flush_due_digests(
        &self,
        force_all: bool,
    ) -> CoreResult<Vec<NotificationOutboxId>> {
        self.repo
            .flush_due_digests(self.clock.now_utc(), force_all)
            .await
    }

    /// Claim and dispatch due outbox items (`SKIP LOCKED`) across all 5 concrete adapters.
    pub async fn dispatch_due_outbox(&self, limit: i64) -> CoreResult<DispatchBatchReport> {
        self.worker.dispatch_once(limit).await
    }

    /// Flush due digests and immediately dispatch due outbox rows in one deterministic cycle.
    pub async fn run_cycle(
        &self,
        force_digest_flush: bool,
        dispatch_limit: i64,
    ) -> CoreResult<(Vec<NotificationOutboxId>, DispatchBatchReport)> {
        let flushed = self.flush_due_digests(force_digest_flush).await?;
        let report = self.dispatch_due_outbox(dispatch_limit).await?;
        Ok((flushed, report))
    }

    pub async fn outbox_stats(&self) -> CoreResult<OutboxQueueStats> {
        self.repo.get_outbox_queue_stats_worker().await
    }

    /// Build a [`PrincipalVisibilityContext`] backed by PG17 Forced-RLS grant/active checks.
    pub async fn load_principal_visibility_context(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<PrincipalVisibilityContext> {
        let scope = self
            .repo
            .load_principal_visibility_scope_rls(principal, self.clock.now_utc())
            .await?;
        let active = scope.is_active();
        Ok(PrincipalVisibilityContext {
            principal: scope.principal,
            granted_account_ids: scope.granted_account_ids,
            active,
        })
    }

    /// Catch up SSE events using `SseEventPublisher` replay buffer with PG17 Forced-RLS fallback.
    pub async fn replay_events_for_principal(
        &self,
        principal: &AuthPrincipal,
        after_event_id: Option<EventId>,
        invalid_cursor: bool,
        topics: &[String],
        limit: i64,
    ) -> CoreResult<TenantEventFeedResult> {
        let ctx = self.load_principal_visibility_context(principal).await?;
        if !ctx.active {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user or API token is inactive or revoked",
            ));
        }

        // First consult Forced-RLS PG17 event feed so persisted domain state is always authoritative
        let db_res = self
            .repo
            .query_tenant_event_feed_rls(
                principal,
                &TenantEventFeedQuery {
                    after_event_id,
                    invalid_cursor,
                    topics,
                    replay_window_secs: DEFAULT_SSE_REPLAY_WINDOW_SECS,
                    limit,
                    now: self.clock.now_utc(),
                },
            )
            .await?;

        let buf_res =
            self.sse_publisher
                .replay_for_principal(&ctx, after_event_id, invalid_cursor, topics);

        match (db_res, buf_res) {
            (
                TenantEventFeedResult::ResyncRequired {
                    reason,
                    suggested_endpoints,
                },
                _,
            )
            | (
                _,
                SseReplayOutcome::ResyncRequired {
                    reason,
                    suggested_endpoints,
                },
            ) => Ok(TenantEventFeedResult::ResyncRequired {
                reason,
                suggested_endpoints,
            }),
            (
                TenantEventFeedResult::Events {
                    events: mut db_events,
                    has_more,
                },
                SseReplayOutcome::Events(buf_events),
            ) => {
                let mut seen: HashSet<String> =
                    db_events.iter().map(|e| e.event_id.clone()).collect();
                for ev in buf_events {
                    if seen.insert(ev.event_id.clone()) {
                        db_events.push(ev);
                    }
                }
                db_events.sort_by(|a, b| {
                    a.occurred_at
                        .cmp(&b.occurred_at)
                        .then_with(|| a.event_id.cmp(&b.event_id))
                });
                let lim = usize::try_from(limit.clamp(1, 500)).unwrap_or(500);
                let truncated = db_events.len() > lim || has_more;
                db_events.truncate(lim);
                Ok(TenantEventFeedResult::Events {
                    events: db_events,
                    has_more: truncated,
                })
            }
        }
    }

    /// Evaluate quiet-hours policy explicitly for a candidate channel using `Clock`.
    pub fn evaluate_channel_quiet_hours(
        &self,
        policy: &QuietHoursPolicy,
        category: &str,
        severity: NotificationSeverity,
    ) -> CoreResult<QuietHoursDecision> {
        evaluate_quiet_hours(policy, category, severity, self.clock.now_utc())
    }
}

// ============================================================================
// Internal Helpers
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplayResponseEnvelope {
    pub events: Vec<SseEventEnvelope>,
    pub has_more: bool,
    pub resync_required: bool,
    pub resync_reason: Option<String>,
    pub suggested_endpoints: Vec<String>,
    pub last_event_id: Option<String>,
}

/// Build a redacted [`NotificationMessage`] from a claimed [`OutboxDispatchItem`].
#[must_use]
pub fn build_redacted_message_from_outbox(
    item: &OutboxDispatchItem,
    now: DateTime<Utc>,
) -> NotificationMessage {
    let payload = redact_notification_value(&item.payload_redacted);
    let title = payload
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or(&item.event_type)
        .to_string();
    let summary = payload
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or(&item.event_type)
        .to_string();
    let resource = payload.get("resource").filter(|v| !v.is_null()).cloned();
    let details = payload
        .get("details")
        .cloned()
        .unwrap_or_else(|| payload.clone());
    let action_url = payload
        .get("action_url")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let timestamp = payload
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(now);

    redact_notification_message(&NotificationMessage {
        event_id: item.event_id.clone(),
        delivery_id: item.id.0.to_string(),
        dedup_key: item.dedupe_key.clone(),
        timestamp,
        category: item.event_type.clone(),
        severity: item.severity,
        title,
        summary,
        beneficiary_user_id: item.tenant_user_id,
        resource,
        details,
        action_url,
    })
}

fn is_retryable_error(err: &CoreError) -> bool {
    err.retryable || err.code.is_retryable()
}

fn extract_retry_after_secs(err: &CoreError) -> Option<i64> {
    for detail in &err.details {
        if matches!(
            detail.field.as_str(),
            "retry_after" | "retry_after_secs" | "Retry-After"
        ) {
            if let Ok(secs) = detail.reason.trim().parse::<i64>() {
                if secs > 0 {
                    return Some(secs);
                }
            }
            if let Ok(secs_f) = detail.reason.trim().parse::<f64>() {
                if secs_f.is_finite() && secs_f > 0.0 {
                    #[allow(clippy::cast_possible_truncation)]
                    return Some((secs_f.ceil() as i64).max(1));
                }
            }
        }
    }
    None
}

fn parse_or_derive_event_uuid(event_id: &str) -> Uuid {
    if let Ok(u) = Uuid::parse_str(event_id.trim()) {
        return u;
    }
    let hash = sha256_token_bytes(event_id.trim().as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

const fn outbox_status_str(status: NotificationOutboxStatus) -> &'static str {
    match status {
        NotificationOutboxStatus::Pending => "pending",
        NotificationOutboxStatus::Sending => "sending",
        NotificationOutboxStatus::Accepted => "accepted",
        NotificationOutboxStatus::Delivered => "delivered",
        NotificationOutboxStatus::Failed => "failed",
        NotificationOutboxStatus::Suppressed => "suppressed",
    }
}

fn default_resync_endpoints() -> Vec<String> {
    vec![
        "/api/v1/overview".to_string(),
        "/api/v1/jobs".to_string(),
        "/api/v1/instances".to_string(),
        "/api/v1/destruction-countdowns".to_string(),
    ]
}

fn topic_matches_event(topics: &[String], event_type: SseEventType) -> bool {
    if topics.is_empty() {
        return true;
    }
    let wire_name = sse_event_type_name(event_type);
    let alias_name = match event_type {
        SseEventType::TrafficBreakerUpdated => Some("breaker.updated"),
        SseEventType::NotificationDeliveryUpdated => Some("notification.dispatched"),
        _ => None,
    };
    topics.iter().any(|t| {
        wire_name.starts_with(t.as_str()) || alias_name.is_some_and(|a| a.starts_with(t.as_str()))
    })
}

const fn sse_event_type_name(event_type: SseEventType) -> &'static str {
    match event_type {
        SseEventType::Ping => "ping",
        SseEventType::JobUpdated => "job.updated",
        SseEventType::BatchUpdated => "batch.updated",
        SseEventType::InstanceUpdated => "instance.updated",
        SseEventType::TrafficBreakerUpdated => "traffic.breaker_updated",
        SseEventType::CountdownUpdated => "countdown.updated",
        SseEventType::DnsSyncUpdated => "dns.sync_updated",
        SseEventType::AccountSyncUpdated => "account.sync_updated",
        SseEventType::NotificationDeliveryUpdated => "notification.delivery_updated",
        SseEventType::BackupUpdated => "backup.updated",
        SseEventType::SessionRevoked => "session.revoked",
        SseEventType::ResyncRequired => "resync_required",
    }
}

/// Re-export canonical helpers for orchestration callers.
pub fn _check_orchestration_contract(_t: cp_core::OwnershipTransitionType) {
    let _ = canonical_event_channel_dedupe_key;
    let _ = subscription_matches_event;
}

#[cfg(test)]
mod tests {
    use super::*;
    use cp_core::{AuthIdentityType, Role};
    use std::sync::Mutex as StdMutex;

    #[derive(Debug)]
    struct TestSimClock(StdMutex<DateTime<Utc>>);
    impl TestSimClock {
        fn new(t: DateTime<Utc>) -> Self {
            Self(StdMutex::new(t))
        }
        fn set(&self, t: DateTime<Utc>) {
            *self.0.lock().unwrap() = t;
        }
    }
    impl Clock for TestSimClock {
        fn now_utc(&self) -> DateTime<Utc> {
            *self.0.lock().unwrap()
        }
    }

    fn make_principal(
        uid: UserId,
        role: Role,
        acc_grant: Option<AccountId>,
    ) -> PrincipalVisibilityContext {
        let principal = AuthPrincipal {
            user_id: uid,
            external_id: Uuid::new_v4(),
            username: format!("u-{}", uid.0),
            role,
            status: UserStatus::Active,
            token_version: 1,
            identity_type: AuthIdentityType::Session,
            session_id: Some(SessionId::new_v4()),
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: None,
        };
        let mut ctx = PrincipalVisibilityContext::from_principal(principal);
        if let Some(acc) = acc_grant {
            ctx = ctx.with_granted_accounts([acc]);
        }
        ctx
    }

    #[test]
    fn sse_tenant_and_shared_account_isolation_is_enforced() {
        let t0 = DateTime::parse_from_rfc3339("2026-12-31T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let clock = Arc::new(TestSimClock::new(t0));
        let publisher = SseEventPublisher::new(clock);

        let user_a = UserId::new_v4();
        let user_b = UserId::new_v4();
        let admin_id = UserId::new_v4();
        let shared_acc = AccountId::new_v4();

        let ctx_a = make_principal(user_a, Role::Member, Some(shared_acc));
        let ctx_b = make_principal(user_b, Role::Readonly, Some(shared_acc));
        let ctx_admin = make_principal(admin_id, Role::SuperAdmin, None);

        // User A's instance on shared account must NOT be visible to User B
        let inst_a = publisher.publish_instance_updated(
            Some(user_a),
            Some(shared_acc),
            Uuid::new_v4(),
            1,
            "running",
            Some("1.2.3.4"),
            &["destroy_protected"],
        );
        assert!(envelope_visible_to_principal(&inst_a, &ctx_a));
        assert!(!envelope_visible_to_principal(&inst_a, &ctx_b));
        assert!(envelope_visible_to_principal(&inst_a, &ctx_admin));

        // Account-level sync event IS visible to both granted users A and B
        let acct_sync =
            publisher.publish_account_sync_updated(shared_acc, Some("us-east-1"), "succeeded");
        assert!(envelope_visible_to_principal(&acct_sync, &ctx_a));
        assert!(envelope_visible_to_principal(&acct_sync, &ctx_b));
        assert!(envelope_visible_to_principal(&acct_sync, &ctx_admin));

        // Backup event is super_admin_only
        let backup = publisher.publish_backup_updated(Uuid::new_v4(), "succeeded");
        assert!(!envelope_visible_to_principal(&backup, &ctx_a));
        assert!(!envelope_visible_to_principal(&backup, &ctx_b));
        assert!(envelope_visible_to_principal(&backup, &ctx_admin));
    }

    #[test]
    fn sse_replay_window_and_resync_required_with_sim_clock() {
        let t0 = DateTime::parse_from_rfc3339("2026-12-31T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let clock = Arc::new(TestSimClock::new(t0));
        let publisher = SseEventPublisher::with_replay_config(
            Arc::clone(&clock) as Arc<dyn Clock>,
            16,
            ChronoDuration::seconds(60),
        );

        let user_a = UserId::new_v4();
        let ctx_a = make_principal(user_a, Role::Member, None);

        let ev1 = publisher.publish_job_updated(
            Some(user_a),
            None,
            Uuid::new_v4(),
            None,
            "create_instance",
            None,
            "queued",
            0,
            None,
        );
        let ev2 = publisher.publish_job_updated(
            Some(user_a),
            None,
            Uuid::new_v4(),
            None,
            "create_instance",
            None,
            "succeeded",
            1,
            None,
        );
        assert!(ev2.event_id > ev1.event_id);

        match publisher.replay_for_principal(&ctx_a, Some(ev1.event_id), false, &[]) {
            SseReplayOutcome::Events(list) => {
                assert_eq!(list.len(), 1);
                assert_eq!(list[0].event_id, ev2.envelope.event_id);
            }
            other => panic!("expected Events, got {other:?}"),
        }

        // Advance SimClock past replay window -> cursor_outside_replay_window
        clock.set(t0 + ChronoDuration::seconds(120));
        match publisher.replay_for_principal(&ctx_a, Some(ev1.event_id), false, &[]) {
            SseReplayOutcome::ResyncRequired { reason, .. } => {
                assert_eq!(reason, "cursor_outside_replay_window");
            }
            other => panic!("expected ResyncRequired, got {other:?}"),
        }
    }
}
