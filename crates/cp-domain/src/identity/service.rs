use super::crypto::{
    build_webauthn, check_totp_code, decrypt_totp_secret, derive_csrf_token,
    dummy_verify_password_argon2id_async, generate_encrypted_totp_secret, generate_prefixed_token,
    generate_recovery_codes, hash_password_argon2id_async, hash_recovery_code, random_bytes,
    sha256_bytes, sign_totp_setup_token, verify_password_argon2id_async, verify_totp_setup_token,
};
use super::types::*;
use chrono::{DateTime, Duration, Utc};
use cp_core::{
    AuthIdentityType, AuthPrincipal, Clock, CoreError, CoreResult, ErrorCode, PageRequest,
    PaginationMeta, SecretCipher, SessionId, UserId, UserStatus,
};
use cp_db::repos::c01::{
    ApiTokenAuthLookup, BootstrapAdminParams, C01Repo, CreateInviteParams, CreateSessionParams,
    CreateUserParams, ListUsersQuery, LoginAuditParams, SessionAuthLookup, UpdateUserParams,
    UserRecord,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn,
};
use zeroize::Zeroizing;

pub const DEFAULT_BOOTSTRAP_TTL_SECS: i64 = 15 * 60;
pub const DEFAULT_INVITE_TTL_HOURS: i64 = 24;
pub const DEFAULT_PASSWORD_RESET_TTL_SECS: i64 = 15 * 60;
pub const REAUTH_WINDOW_SECS: i64 = 300;
const MAX_CHALLENGE_ENTRIES: usize = 8192;
const MAX_LOCALE_CACHE_ENTRIES: usize = 10_000;

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

#[derive(Clone, Debug)]
pub struct SessionRevocationHub {
    tx: broadcast::Sender<SessionRevocationEvent>,
}

impl Default for SessionRevocationHub {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionRevocationHub {
    #[must_use]
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(1024);
        Self { tx }
    }

    pub fn publish(&self, event: SessionRevocationEvent) {
        let _ = self.tx.send(event);
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<SessionRevocationEvent> {
        self.tx.subscribe()
    }

    #[must_use]
    pub fn subscribe_session(
        &self,
        user_id: UserId,
        session_id: Option<SessionId>,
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
                                let matches_session = ev.revoke_all_sessions
                                    || session_id.is_some_and(|sid| ev.session_ids.contains(&sid));
                                if matches_user && matches_session {
                                    if let Some(sender) = tx.take() {
                                        let _ = sender.send(ev.reason);
                                    }
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Some(sender) = tx.take() {
                                    let _ = sender.send("session_revocation_stream_lagged".to_string());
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

struct ChallengeEntry<T> {
    value: T,
    expires_at: DateTime<Utc>,
    inserted_seq: u64,
}

struct ChallengeCache<T> {
    inner: Mutex<(u64, BTreeMap<String, ChallengeEntry<T>>)>,
}

impl<T> Default for ChallengeCache<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> ChallengeCache<T> {
    fn new() -> Self {
        Self {
            inner: Mutex::new((0, BTreeMap::new())),
        }
    }

    fn purge_expired(map: &mut BTreeMap<String, ChallengeEntry<T>>, now: DateTime<Utc>) {
        map.retain(|_, v| v.expires_at > now);
    }

    fn insert(&self, key: String, value: T, expires_at: DateTime<Utc>, now: DateTime<Utc>) {
        let mut guard = self.inner.lock().expect("challenge cache lock");
        Self::purge_expired(&mut guard.1, now);
        if guard.1.len() >= MAX_CHALLENGE_ENTRIES {
            if let Some(oldest_key) = guard
                .1
                .iter()
                .min_by_key(|(_, v)| v.inserted_seq)
                .map(|(k, _)| k.clone())
            {
                guard.1.remove(&oldest_key);
            }
        }
        guard.0 = guard.0.saturating_add(1);
        let seq = guard.0;
        guard.1.insert(
            key,
            ChallengeEntry {
                value,
                expires_at,
                inserted_seq: seq,
            },
        );
    }

    fn take(&self, key: &str, now: DateTime<Utc>) -> Option<T> {
        let mut guard = self.inner.lock().expect("challenge cache lock");
        Self::purge_expired(&mut guard.1, now);
        guard
            .1
            .remove(key)
            .filter(|e| e.expires_at > now)
            .map(|e| e.value)
    }

    fn get_and_update<F, R>(&self, key: &str, now: DateTime<Utc>, f: F) -> Option<R>
    where
        F: FnOnce(&mut T) -> (R, bool),
    {
        let mut guard = self.inner.lock().expect("challenge cache lock");
        Self::purge_expired(&mut guard.1, now);
        let entry = guard.1.get_mut(key)?;
        if entry.expires_at <= now {
            guard.1.remove(key);
            return None;
        }
        let (res, remove) = f(&mut entry.value);
        if remove {
            guard.1.remove(key);
        }
        Some(res)
    }
}

struct MfaChallengeEntry {
    user_id: UserId,
    attempts: u8,
}

struct PasskeyRegChallengeEntry {
    user_id: UserId,
    state: PasskeyRegistration,
}

struct PasskeyAuthChallengeEntry {
    mode: PasskeyAuthMode,
    state: PasskeyAuthentication,
    passkey_map: BTreeMap<Vec<u8>, (Uuid, UserId, Passkey)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PasskeyAuthMode {
    Login,
    Reauth(UserId),
}

pub struct BootstrapCliHelper;

impl BootstrapCliHelper {
    /// Generate and persist a single-use initial `super_admin` bootstrap token (default 15m TTL).
    ///
    /// Only the SHA-256 digest is stored in `setup_tokens`. The plaintext token is returned ONLY
    /// to the local CLI caller and is never written to logs or the database.
    pub async fn issue_bootstrap_token(
        repo: &C01Repo,
        clock: &dyn Clock,
        ttl_secs: Option<i64>,
    ) -> CoreResult<BootstrapTokenCliResult> {
        let ttl = ttl_secs.unwrap_or(DEFAULT_BOOTSTRAP_TTL_SECS).max(60);
        let now = clock.now_utc();
        let expires_at = now + Duration::seconds(ttl);
        let raw_token = generate_prefixed_token("cp_boot_")?;
        let token_hash = sha256_bytes(raw_token.as_bytes());
        let created = repo
            .create_setup_token(&token_hash, expires_at, now)
            .await?;
        Ok(BootstrapTokenCliResult {
            token_id: created.id,
            bootstrap_token: raw_token,
            expires_at: created.expires_at,
            ttl_seconds: ttl,
        })
    }
}

pub struct IdentityService {
    repo: C01Repo,
    cipher: Arc<dyn SecretCipher>,
    clock: Arc<dyn Clock>,
    webauthn: Webauthn,
    config: IdentityConfig,
    hmac_key: Zeroizing<Vec<u8>>,
    revocation_hub: SessionRevocationHub,
    mfa_challenges: ChallengeCache<MfaChallengeEntry>,
    passkey_reg_challenges: ChallengeCache<PasskeyRegChallengeEntry>,
    passkey_auth_challenges: ChallengeCache<PasskeyAuthChallengeEntry>,
    locales: Mutex<BTreeMap<UserId, String>>,
}

pub struct AuditActionParams<'a> {
    pub principal: Option<&'a AuthPrincipal>,
    pub actor_user_id: Option<UserId>,
    pub beneficiary_user_id: Option<UserId>,
    pub auth_identity_type: AuthIdentityType,
    pub meta: &'a RequestMeta,
    pub action: &'a str,
    pub after_state: Option<Value>,
    pub outcome: &'a str,
}

impl IdentityService {
    pub fn new(
        repo: C01Repo,
        cipher: Arc<dyn SecretCipher>,
        clock: Arc<dyn Clock>,
        config: IdentityConfig,
    ) -> CoreResult<Self> {
        let webauthn = build_webauthn(
            &config.webauthn_rp_id,
            &config.webauthn_rp_origin,
            &config.webauthn_rp_name,
        )?;
        let hmac_key = random_bytes(32)?;
        Ok(Self {
            repo,
            cipher,
            clock,
            webauthn,
            config,
            hmac_key,
            revocation_hub: SessionRevocationHub::new(),
            mfa_challenges: ChallengeCache::new(),
            passkey_reg_challenges: ChallengeCache::new(),
            passkey_auth_challenges: ChallengeCache::new(),
            locales: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn with_hmac_key(mut self, key: Vec<u8>) -> CoreResult<Self> {
        if key.len() < 32 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "HMAC key must be at least 32 bytes",
            ));
        }
        self.hmac_key = Zeroizing::new(key);
        Ok(self)
    }

    #[must_use]
    pub fn with_revocation_hub(mut self, hub: SessionRevocationHub) -> Self {
        self.revocation_hub = hub;
        self
    }

    #[must_use]
    pub fn repo(&self) -> &C01Repo {
        &self.repo
    }

    #[must_use]
    pub fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    #[must_use]
    pub fn config(&self) -> &IdentityConfig {
        &self.config
    }

    #[must_use]
    pub fn revocation_hub(&self) -> &SessionRevocationHub {
        &self.revocation_hub
    }

    fn user_locale(&self, user_id: UserId) -> String {
        self.locales
            .lock()
            .expect("locales mutex")
            .get(&user_id)
            .cloned()
            .unwrap_or_else(|| "zh-CN".to_string())
    }

    fn set_user_locale(&self, user_id: UserId, locale: String) {
        let mut guard = self.locales.lock().expect("locales mutex");
        if guard.len() >= MAX_LOCALE_CACHE_ENTRIES && !guard.contains_key(&user_id) {
            if let Some(first) = guard.keys().next().copied() {
                guard.remove(&first);
            }
        }
        guard.insert(user_id, locale);
    }

    fn build_profile(
        &self,
        user: &UserRecord,
        totp_enabled: bool,
        passkey_count: i64,
        last_reauth_at: Option<DateTime<Utc>>,
    ) -> UserProfileDto {
        let reauthenticated_until =
            last_reauth_at.map(|ts| ts + Duration::seconds(REAUTH_WINDOW_SECS));
        UserProfileDto::from_user_record(
            user,
            totp_enabled,
            passkey_count,
            self.user_locale(user.id),
            reauthenticated_until,
        )
    }

    fn rate_limit_buckets(ip: Option<IpAddr>, identifier: Option<&str>) -> Vec<String> {
        let mut keys = Vec::with_capacity(2);
        let ip_key = match ip {
            Some(addr) => format!("ip:{addr}"),
            None => "ip:unknown".to_string(),
        };
        keys.push(ip_key);
        if let Some(id) = identifier {
            let norm = id.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                keys.push(format!("id:{norm}"));
            }
        }
        keys
    }

    async fn enforce_rate_limit_check(&self, buckets: &[String]) -> CoreResult<()> {
        let now = self.clock.now_utc();
        if let Some(retry_secs) = self.repo.check_rate_limit(buckets, now).await? {
            return Err(CoreError::new(
                ErrorCode::RateLimited,
                format!("too many failed authentication attempts; retry after {retry_secs}s"),
            )
            .with_detail("retry_after_secs", retry_secs.to_string()));
        }
        Ok(())
    }

    async fn record_rate_limit_fail(&self, buckets: &[String]) -> CoreResult<Option<i64>> {
        let now = self.clock.now_utc();
        self.repo
            .record_rate_limit_failure(
                buckets,
                self.config.rate_limit_window_secs,
                self.config.rate_limit_max_failures,
                self.config.rate_limit_lockout_secs,
                now,
            )
            .await
    }

    async fn issue_session_for_user(
        &self,
        user: &UserRecord,
        meta: &RequestMeta,
        auth_method: &str,
        reauth_now: bool,
    ) -> CoreResult<IssuedSessionMaterial> {
        let now = self.clock.now_utc();
        let expires_at = now + Duration::seconds(self.config.session_ttl_secs);
        let session_id = SessionId::new_v4();
        let session_token = generate_prefixed_token("cp_sess_")?;
        let session_token_hash = sha256_bytes(session_token.as_bytes());
        let csrf_token = derive_csrf_token(&self.hmac_key, session_id, &session_token_hash)?;
        let csrf_secret_hash = sha256_bytes(csrf_token.as_bytes());
        let device_label = derive_device_label(&meta.user_agent);
        let last_reauth_at = if reauth_now { Some(now) } else { None };

        self.repo
            .create_session(
                CreateSessionParams {
                    session_id,
                    user_id: user.id,
                    session_token_hash: &session_token_hash,
                    csrf_secret_hash: &csrf_secret_hash,
                    token_version: user.token_version,
                    device_label: &device_label,
                    user_agent: &meta.user_agent,
                    ip_address: meta.source_ip,
                    last_reauth_at,
                    expires_at,
                    now,
                },
                auth_method,
            )
            .await?;

        Ok(IssuedSessionMaterial {
            session_id,
            session_token,
            csrf_token,
            expires_at,
        })
    }

    pub async fn authenticate_session_token(
        &self,
        session_token: &str,
        _meta: &RequestMeta,
    ) -> CoreResult<(AuthPrincipal, String)> {
        let now = self.clock.now_utc();
        let token_hash = sha256_bytes(session_token.as_bytes());
        let auth_row = match self.repo.authenticate_session(&token_hash, now).await? {
            SessionAuthLookup::Valid(row) => *row,
            SessionAuthLookup::UserExpired(user_id) => {
                let _ = self.enforce_user_expiry_if_due(user_id).await;
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "user account has expired",
                ));
            }
            SessionAuthLookup::Invalid => {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "invalid, expired, or revoked session",
                ));
            }
        };

        let expected_csrf = derive_csrf_token(
            &self.hmac_key,
            auth_row.session.id,
            &auth_row.session.session_token_hash,
        )?;
        let expected_csrf_hash = sha256_bytes(expected_csrf.as_bytes());
        if expected_csrf_hash != auth_row.session.csrf_secret_hash {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "session CSRF secret mismatch",
            ));
        }

        let mfa_verified = !(auth_row.user.mfa_required && !auth_row.user.mfa_enrolled);
        let principal = AuthPrincipal {
            user_id: auth_row.user.id,
            external_id: auth_row.user.external_id,
            username: auth_row.user.username,
            role: auth_row.user.role,
            status: auth_row.user.status,
            token_version: auth_row.user.token_version,
            identity_type: AuthIdentityType::Session,
            session_id: Some(auth_row.session.id),
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: auth_row.user.iana_timezone,
            mfa_verified,
            last_reauth_at: auth_row.session.last_reauth_at,
        };

        Ok((principal, expected_csrf.to_string()))
    }

    pub async fn authenticate_api_token(
        &self,
        raw_token: &str,
        meta: &RequestMeta,
    ) -> CoreResult<AuthPrincipal> {
        let now = self.clock.now_utc();
        let token_hash = sha256_bytes(raw_token.as_bytes());
        let row = match self
            .repo
            .authenticate_api_token(&token_hash, meta.source_ip, now)
            .await?
        {
            ApiTokenAuthLookup::Valid(r) => *r,
            ApiTokenAuthLookup::UserExpired(user_id) => {
                let _ = self.enforce_user_expiry_if_due(user_id).await;
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "user account has expired",
                ));
            }
            ApiTokenAuthLookup::Invalid => {
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "invalid, expired, or revoked API token",
                ));
            }
        };

        Ok(AuthPrincipal {
            user_id: row.user.id,
            external_id: row.user.external_id,
            username: row.user.username,
            role: row.user.role,
            status: row.user.status,
            token_version: row.user.token_version,
            identity_type: AuthIdentityType::ApiToken,
            session_id: None,
            api_token_id: Some(cp_core::ApiTokenId(row.api_token_id)),
            scopes: row.scopes,
            iana_timezone: row.user.iana_timezone,
            mfa_verified: true,
            last_reauth_at: None,
        })
    }

    pub async fn enforce_user_expiry_if_due(&self, user_id: UserId) -> CoreResult<bool> {
        let now = self.clock.now_utc();
        if let Some(outcome) = self
            .repo
            .expire_user_now(user_id, "user_expired", now)
            .await?
        {
            self.revocation_hub.publish(SessionRevocationEvent {
                user_id,
                session_ids: Vec::new(),
                revoke_all_sessions: true,
                revoked_api_tokens: true,
                reason: "user_expired".to_string(),
                occurred_at: now,
            });
            tracing::info!(
                user_id = %user_id,
                revoked_sessions = outcome.revoked_sessions_count,
                revoked_api_tokens = outcome.revoked_api_tokens_count,
                cancelled_jobs = outcome.cancelled_jobs_count,
                "enforced user expiry and revocation cascade"
            );
            return Ok(true);
        }
        Ok(false)
    }

    pub async fn get_bootstrap_status(&self) -> CoreResult<BootstrapStatusDto> {
        let now = self.clock.now_utc();
        let row = self.repo.get_bootstrap_status(now).await?;
        Ok(BootstrapStatusDto {
            bootstrapped: row.is_initialized,
            registration_open: row.public_registration,
            bootstrap_expires_at: row.bootstrap_expires_at,
        })
    }

    pub async fn set_public_registration(
        &self,
        principal: &AuthPrincipal,
        enabled: bool,
    ) -> CoreResult<BootstrapStatusDto> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let now = self.clock.now_utc();
        let row = self
            .repo
            .set_public_registration(principal, enabled, now)
            .await?;
        Ok(BootstrapStatusDto {
            bootstrapped: row.is_initialized,
            registration_open: row.public_registration,
            bootstrap_expires_at: row.bootstrap_expires_at,
        })
    }

    pub async fn bootstrap_first_admin(
        &self,
        req: &BootstrapRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<BootstrapResponseDto> {
        let buckets = Self::rate_limit_buckets(meta.source_ip, Some("bootstrap"));
        self.enforce_rate_limit_check(&buckets).await?;

        let token = req.bootstrap_token.trim();
        if token.len() < 16 {
            let _ = self.record_rate_limit_fail(&buckets).await;
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "bootstrap_token must be at least 16 characters",
            ));
        }
        let username = validate_username(&req.username)?;
        let email = validate_email(&req.email)?;
        validate_password(&req.password, "password")?;
        let display_name = validate_display_name(req.display_name.as_deref())?;
        let iana_timezone = validate_timezone(req.timezone.as_deref())?;

        let token_hash = sha256_bytes(token.as_bytes());
        let password_hash = hash_password_argon2id_async(req.password.clone()).await?;
        let now = self.clock.now_utc();

        let res = self
            .repo
            .bootstrap_first_admin(BootstrapAdminParams {
                token_hash: &token_hash,
                username: &username,
                email: &email,
                display_name: &display_name,
                password_hash: &password_hash,
                iana_timezone: &iana_timezone,
                source_ip: meta.source_ip,
                user_agent: &meta.user_agent,
                request_id: meta.request_id.as_deref(),
                now,
            })
            .await;

        match res {
            Ok(user) => {
                let _ = self.repo.clear_rate_limit_buckets(&buckets).await;
                tracing::info!(user_id = %user.id, username = %user.username, "first super_admin bootstrapped");
                Ok(BootstrapResponseDto {
                    user: self.build_profile(&user, false, 0, None),
                    requires_mfa_setup: true,
                    csrf_token: None,
                })
            }
            Err(err) => {
                if err.code == ErrorCode::Forbidden {
                    let _ = self.record_rate_limit_fail(&buckets).await;
                }
                Err(err)
            }
        }
    }

    pub async fn bootstrap_first_admin_with_session(
        &self,
        req: &BootstrapRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<BootstrapFlowOutcome> {
        let mut resp = self.bootstrap_first_admin(req, meta).await?;
        let user = self
            .repo
            .find_user_by_id_auth(UserId(Uuid::parse_str(&resp.user.id).map_err(|_| {
                CoreError::new(ErrorCode::InternalError, "invalid bootstrapped user id")
            })?))
            .await?
            .ok_or_else(|| {
                CoreError::new(ErrorCode::InternalError, "bootstrapped user not found")
            })?;
        let issued = self
            .issue_session_for_user(&user, meta, "bootstrap", true)
            .await?;
        resp.csrf_token = Some(issued.csrf_token.to_string());
        Ok(BootstrapFlowOutcome {
            response: resp,
            issued_session: Some(issued),
        })
    }

    pub async fn login(
        &self,
        req: &LoginRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<LoginFlowOutcome> {
        let identifier = req.identifier.trim();
        if identifier.is_empty() || req.password.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "identifier and password are required",
            ));
        }

        let buckets = Self::rate_limit_buckets(meta.source_ip, Some(identifier));
        let now = self.clock.now_utc();
        if let Some(retry_secs) = self.repo.check_rate_limit(&buckets, now).await? {
            let _ = self
                .repo
                .insert_login_audit(LoginAuditParams {
                    user_id: None,
                    username_attempted: identifier,
                    source_ip: meta.source_ip,
                    user_agent: &meta.user_agent,
                    auth_method: "password",
                    outcome: "rate_limited",
                    failure_reason: Some("rate_limit_locked"),
                    now,
                })
                .await;
            return Err(CoreError::new(
                ErrorCode::RateLimited,
                format!("too many failed login attempts; retry after {retry_secs}s"),
            )
            .with_detail("retry_after_secs", retry_secs.to_string()));
        }

        let user_opt = self.repo.find_user_by_identifier(identifier).await?;
        let Some(user) = user_opt else {
            dummy_verify_password_argon2id_async(req.password.clone()).await;
            let retry_opt = self.record_rate_limit_fail(&buckets).await?;
            let _ = self
                .repo
                .insert_login_audit(LoginAuditParams {
                    user_id: None,
                    username_attempted: identifier,
                    source_ip: meta.source_ip,
                    user_agent: &meta.user_agent,
                    auth_method: "password",
                    outcome: "failed",
                    failure_reason: Some("invalid_credentials"),
                    now,
                })
                .await;
            if let Some(retry_secs) = retry_opt {
                return Err(CoreError::new(
                    ErrorCode::RateLimited,
                    format!("too many failed login attempts; retry after {retry_secs}s"),
                )
                .with_detail("retry_after_secs", retry_secs.to_string()));
            }
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "invalid username/email or password",
            ));
        };

        if !verify_password_argon2id_async(req.password.clone(), user.password_hash.clone()).await?
        {
            let retry_opt = self.record_rate_limit_fail(&buckets).await?;
            let _ = self
                .repo
                .insert_login_audit(LoginAuditParams {
                    user_id: Some(user.id),
                    username_attempted: identifier,
                    source_ip: meta.source_ip,
                    user_agent: &meta.user_agent,
                    auth_method: "password",
                    outcome: "failed",
                    failure_reason: Some("invalid_password"),
                    now,
                })
                .await;
            if let Some(retry_secs) = retry_opt {
                return Err(CoreError::new(
                    ErrorCode::RateLimited,
                    format!("too many failed login attempts; retry after {retry_secs}s"),
                )
                .with_detail("retry_after_secs", retry_secs.to_string()));
            }
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "invalid username/email or password",
            ));
        }

        if user.is_expired_at(now) {
            let _ = self.enforce_user_expiry_if_due(user.id).await;
            let _ = self
                .repo
                .insert_login_audit(LoginAuditParams {
                    user_id: Some(user.id),
                    username_attempted: identifier,
                    source_ip: meta.source_ip,
                    user_agent: &meta.user_agent,
                    auth_method: "password",
                    outcome: "failed",
                    failure_reason: Some("account_expired"),
                    now,
                })
                .await;
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account has expired",
            ));
        }

        if user.status != UserStatus::Active {
            let _ = self
                .repo
                .insert_login_audit(LoginAuditParams {
                    user_id: Some(user.id),
                    username_attempted: identifier,
                    source_ip: meta.source_ip,
                    user_agent: &meta.user_agent,
                    auth_method: "password",
                    outcome: "failed",
                    failure_reason: Some("account_disabled"),
                    now,
                })
                .await;
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account is disabled",
            ));
        }

        let _ = self.repo.clear_rate_limit_buckets(&buckets).await;

        let with_mfa = self
            .repo
            .get_user_with_mfa_auth(user.id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "user not found"))?;

        if with_mfa.totp_enabled || with_mfa.passkey_count > 0 {
            let mut methods = Vec::new();
            if with_mfa.totp_enabled {
                methods.push(MfaMethod::Totp);
            }
            if with_mfa.passkey_count > 0 {
                methods.push(MfaMethod::Passkey);
            }
            methods.push(MfaMethod::RecoveryCode);

            let challenge_token = generate_prefixed_token("cp_mfa_")?;
            let expires_at = now + Duration::seconds(self.config.mfa_challenge_ttl_secs);
            self.mfa_challenges.insert(
                challenge_token.as_str().to_string(),
                MfaChallengeEntry {
                    user_id: user.id,
                    attempts: 0,
                },
                expires_at,
                now,
            );

            let _ = self
                .repo
                .insert_login_audit(LoginAuditParams {
                    user_id: Some(user.id),
                    username_attempted: identifier,
                    source_ip: meta.source_ip,
                    user_agent: &meta.user_agent,
                    auth_method: "password",
                    outcome: "mfa_required",
                    failure_reason: None,
                    now,
                })
                .await;

            return Ok(LoginFlowOutcome {
                response: LoginResponseDto {
                    status: LoginStatus::MfaRequired,
                    mfa_challenge_token: Some(challenge_token.to_string()),
                    allowed_mfa_methods: methods,
                    csrf_token: None,
                    user: None,
                },
                issued_session: None,
            });
        }

        let issued = self
            .issue_session_for_user(&with_mfa.user, meta, "password", true)
            .await?;
        let status = if with_mfa.user.mfa_required && !with_mfa.user.mfa_enrolled {
            LoginStatus::MfaEnrollmentRequired
        } else {
            LoginStatus::Authenticated
        };
        let profile = self.build_profile(
            &with_mfa.user,
            with_mfa.totp_enabled,
            with_mfa.passkey_count,
            Some(now),
        );

        Ok(LoginFlowOutcome {
            response: LoginResponseDto {
                status,
                mfa_challenge_token: None,
                allowed_mfa_methods: Vec::new(),
                csrf_token: Some(issued.csrf_token.to_string()),
                user: Some(profile),
            },
            issued_session: Some(issued),
        })
    }

    pub async fn verify_mfa_login(
        &self,
        req: &MfaVerifyRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<LoginFlowOutcome> {
        let buckets = Self::rate_limit_buckets(meta.source_ip, Some("mfa"));
        self.enforce_rate_limit_check(&buckets).await?;

        let now = self.clock.now_utc();
        let user_id = self
            .mfa_challenges
            .get_and_update(&req.mfa_challenge_token, now, |entry| {
                entry.attempts = entry.attempts.saturating_add(1);
                (entry.user_id, entry.attempts >= 5)
            })
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::Unauthorized,
                    "MFA challenge token is invalid or expired",
                )
            })?;

        let with_mfa = self
            .repo
            .get_user_with_mfa_auth(user_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "user not found"))?;

        if !with_mfa.user.is_login_capable_at(now) {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account is disabled or expired",
            ));
        }

        let auth_method = match req.method {
            MfaVerifyMethod::Totp => {
                let ok = self.verify_user_totp_code(user_id, &req.code, now).await?;
                if !ok {
                    let _ = self.record_rate_limit_fail(&buckets).await;
                    let _ = self
                        .repo
                        .insert_login_audit(LoginAuditParams {
                            user_id: Some(user_id),
                            username_attempted: &with_mfa.user.username,
                            source_ip: meta.source_ip,
                            user_agent: &meta.user_agent,
                            auth_method: "totp",
                            outcome: "failed",
                            failure_reason: Some("invalid_or_replayed_totp"),
                            now,
                        })
                        .await;
                    return Err(CoreError::new(
                        ErrorCode::Unauthorized,
                        "invalid or already-used TOTP code",
                    ));
                }
                "totp"
            }
            MfaVerifyMethod::RecoveryCode => {
                let code_hash = hash_recovery_code(user_id, &req.code);
                let consumed = self
                    .repo
                    .consume_recovery_code(user_id, &code_hash, now)
                    .await?;
                if !consumed {
                    let _ = self.record_rate_limit_fail(&buckets).await;
                    let _ = self
                        .repo
                        .insert_login_audit(LoginAuditParams {
                            user_id: Some(user_id),
                            username_attempted: &with_mfa.user.username,
                            source_ip: meta.source_ip,
                            user_agent: &meta.user_agent,
                            auth_method: "recovery_code",
                            outcome: "failed",
                            failure_reason: Some("invalid_or_used_recovery_code"),
                            now,
                        })
                        .await;
                    return Err(CoreError::new(
                        ErrorCode::Unauthorized,
                        "invalid or already-used recovery code",
                    ));
                }
                "recovery_code"
            }
        };

        // Consume challenge on success so it cannot be replayed.
        let _ = self.mfa_challenges.take(&req.mfa_challenge_token, now);
        let _ = self.repo.clear_rate_limit_buckets(&buckets).await;

        let issued = self
            .issue_session_for_user(&with_mfa.user, meta, auth_method, true)
            .await?;
        let profile = self.build_profile(
            &with_mfa.user,
            with_mfa.totp_enabled,
            with_mfa.passkey_count,
            Some(now),
        );

        Ok(LoginFlowOutcome {
            response: LoginResponseDto {
                status: LoginStatus::Authenticated,
                mfa_challenge_token: None,
                allowed_mfa_methods: Vec::new(),
                csrf_token: Some(issued.csrf_token.to_string()),
                user: Some(profile),
            },
            issued_session: Some(issued),
        })
    }

    async fn verify_user_totp_code(
        &self,
        user_id: UserId,
        code: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<bool> {
        let Some(totp_row) = self.repo.get_totp(user_id).await? else {
            return Ok(false);
        };
        if totp_row.verified_at.is_none() {
            return Ok(false);
        }
        let secret = decrypt_totp_secret(
            self.cipher.as_ref(),
            user_id,
            totp_row.key_version,
            &totp_row.nonce,
            &totp_row.encrypted_secret,
        )?;
        let unix_secs = u64::try_from(now.timestamp().max(0)).unwrap_or(0);
        let Some(step) = check_totp_code(secret.as_slice(), code, unix_secs)? else {
            return Ok(false);
        };
        self.repo
            .verify_and_advance_totp_step(user_id, step as i64, now)
            .await
    }

    pub async fn passkey_login_options(
        &self,
        identifier: Option<&str>,
    ) -> CoreResult<PasskeyOptionsResponseDto> {
        let now = self.clock.now_utc();
        let all = self.repo.list_all_active_passkeys(now).await?;
        let filtered: Vec<_> = match identifier.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => all
                .into_iter()
                .filter(|r| {
                    r.user.username.eq_ignore_ascii_case(id)
                        || r.user.email.eq_ignore_ascii_case(id)
                })
                .collect(),
            None => all,
        };

        let mut passkeys = Vec::with_capacity(filtered.len());
        let mut passkey_map = BTreeMap::new();
        for item in filtered {
            if let Ok(pk) = serde_json::from_slice::<Passkey>(&item.passkey.public_key_cose) {
                passkey_map.insert(
                    item.passkey.credential_id.clone(),
                    (item.passkey.id, item.user.id, pk.clone()),
                );
                passkeys.push(pk);
            }
        }

        let (rcr, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|err| {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!("failed to start passkey authentication: {err}"),
                )
            })?;

        let challenge_id = generate_prefixed_token("cp_pkauth_")?;
        let expires_at = now + Duration::seconds(self.config.mfa_challenge_ttl_secs);
        self.passkey_auth_challenges.insert(
            challenge_id.as_str().to_string(),
            PasskeyAuthChallengeEntry {
                mode: PasskeyAuthMode::Login,
                state,
                passkey_map,
            },
            expires_at,
            now,
        );

        let options_json = serde_json::to_value(&rcr).map_err(|err| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize WebAuthn options: {err}"),
            )
        })?;

        Ok(PasskeyOptionsResponseDto {
            challenge_id: challenge_id.to_string(),
            public_key_options: options_json,
        })
    }

    pub async fn passkey_login_verify(
        &self,
        req: &PasskeyVerifyRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<LoginFlowOutcome> {
        let buckets = Self::rate_limit_buckets(meta.source_ip, Some("passkey"));
        self.enforce_rate_limit_check(&buckets).await?;

        let now = self.clock.now_utc();
        let entry = self
            .passkey_auth_challenges
            .take(&req.challenge_id, now)
            .filter(|e| e.mode == PasskeyAuthMode::Login)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::Unauthorized,
                    "passkey challenge is invalid or expired",
                )
            })?;

        let cred: PublicKeyCredential =
            serde_json::from_value(req.credential.clone()).map_err(|err| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid WebAuthn credential payload: {err}"),
                )
            })?;

        let auth_result = match self
            .webauthn
            .finish_passkey_authentication(&cred, &entry.state)
        {
            Ok(res) => res,
            Err(_) => {
                let _ = self.record_rate_limit_fail(&buckets).await;
                let _ = self
                    .repo
                    .insert_login_audit(LoginAuditParams {
                        user_id: None,
                        username_attempted: "passkey",
                        source_ip: meta.source_ip,
                        user_agent: &meta.user_agent,
                        auth_method: "passkey",
                        outcome: "failed",
                        failure_reason: Some("passkey_verification_failed"),
                        now,
                    })
                    .await;
                return Err(CoreError::new(
                    ErrorCode::Unauthorized,
                    "passkey verification failed",
                ));
            }
        };

        let cred_id_bytes: &[u8] = auth_result.cred_id();
        let Some((pk_db_id, user_id, mut stored_passkey)) =
            entry.passkey_map.get(cred_id_bytes).cloned()
        else {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "passkey credential not recognized",
            ));
        };

        if stored_passkey.update_credential(&auth_result) == Some(true) {
            if let Ok(serialized) = serde_json::to_vec(&stored_passkey) {
                let _ = self
                    .repo
                    .update_passkey_after_auth(
                        pk_db_id,
                        &serialized,
                        i64::from(auth_result.counter()),
                        now,
                    )
                    .await;
            }
        } else {
            let _ = self
                .repo
                .update_passkey_after_auth(
                    pk_db_id,
                    &serde_json::to_vec(&stored_passkey).unwrap_or_default(),
                    i64::from(auth_result.counter()),
                    now,
                )
                .await;
        }

        let with_mfa = self
            .repo
            .get_user_with_mfa_auth(user_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "user not found"))?;
        if !with_mfa.user.is_login_capable_at(now) {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "user account is disabled or expired",
            ));
        }

        let _ = self.repo.clear_rate_limit_buckets(&buckets).await;
        let issued = self
            .issue_session_for_user(&with_mfa.user, meta, "passkey", true)
            .await?;
        let profile = self.build_profile(
            &with_mfa.user,
            with_mfa.totp_enabled,
            with_mfa.passkey_count,
            Some(now),
        );

        Ok(LoginFlowOutcome {
            response: LoginResponseDto {
                status: LoginStatus::Authenticated,
                mfa_challenge_token: None,
                allowed_mfa_methods: Vec::new(),
                csrf_token: Some(issued.csrf_token.to_string()),
                user: Some(profile),
            },
            issued_session: Some(issued),
        })
    }

    pub async fn logout(&self, principal: &AuthPrincipal) -> CoreResult<()> {
        let now = self.clock.now_utc();
        if let Some(session_id) = principal.session_id {
            self.repo
                .revoke_session(principal.user_id, session_id, "user_logout", now)
                .await?;
            self.revocation_hub.publish(SessionRevocationEvent {
                user_id: principal.user_id,
                session_ids: vec![session_id],
                revoke_all_sessions: false,
                revoked_api_tokens: false,
                reason: "user_logout".to_string(),
                occurred_at: now,
            });
        }
        Ok(())
    }

    pub async fn request_password_reset(
        &self,
        req: &PasswordResetRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<Option<IssuedPasswordResetDto>> {
        let email = validate_email(&req.email)?;
        let buckets = Self::rate_limit_buckets(meta.source_ip, Some(&format!("reset:{email}")));
        self.enforce_rate_limit_check(&buckets).await?;

        let now = self.clock.now_utc();
        let Some(user) = self.repo.find_user_by_email(&email).await? else {
            let _ = self.record_rate_limit_fail(&buckets).await;
            return Ok(None);
        };
        if !user.is_login_capable_at(now) {
            return Ok(None);
        }

        let raw_token = generate_prefixed_token("cp_rst_")?;
        let token_hash = sha256_bytes(raw_token.as_bytes());
        let expires_at = now + Duration::seconds(self.config.password_reset_ttl_secs);
        self.repo
            .create_password_reset(None, user.id, &token_hash, meta.source_ip, expires_at, now)
            .await?;

        tracing::info!(user_id = %user.id, "password reset token issued");
        Ok(Some(IssuedPasswordResetDto {
            reset_token: raw_token.to_string(),
            expires_at,
        }))
    }

    pub async fn confirm_password_reset(
        &self,
        req: &PasswordResetConfirmDto,
        meta: &RequestMeta,
    ) -> CoreResult<()> {
        let token = req.token.trim();
        if token.len() < 16 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "token must be at least 16 characters",
            ));
        }
        validate_password(&req.new_password, "new_password")?;
        let token_hash = sha256_bytes(token.as_bytes());
        let new_hash = hash_password_argon2id_async(req.new_password.clone()).await?;
        let now = self.clock.now_utc();

        let outcome = self
            .repo
            .consume_password_reset(&token_hash, &new_hash, meta.source_ip, now)
            .await?;

        self.revocation_hub.publish(SessionRevocationEvent {
            user_id: outcome.user_id,
            session_ids: Vec::new(),
            revoke_all_sessions: true,
            revoked_api_tokens: true,
            reason: "password_reset".to_string(),
            occurred_at: now,
        });

        tracing::info!(
            user_id = %outcome.user_id,
            revoked_sessions = outcome.revoked_sessions_count,
            revoked_api_tokens = outcome.revoked_api_tokens_count,
            "password reset confirmed and all sessions/tokens revoked"
        );
        Ok(())
    }

    pub async fn get_current_user(&self, principal: &AuthPrincipal) -> CoreResult<UserProfileDto> {
        let with_mfa = self
            .repo
            .get_user_with_mfa_auth(principal.user_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "user not found"))?;
        Ok(self.build_profile(
            &with_mfa.user,
            with_mfa.totp_enabled,
            with_mfa.passkey_count,
            principal.last_reauth_at,
        ))
    }

    pub async fn update_my_preferences(
        &self,
        principal: &AuthPrincipal,
        req: &UserPreferencesPatchDto,
    ) -> CoreResult<UserProfileDto> {
        let display_name = match req.display_name {
            Some(ref d) => Some(validate_display_name(Some(d))?),
            None => None,
        };
        let timezone = match req.timezone {
            Some(ref tz) => Some(validate_timezone(Some(tz))?),
            None => None,
        };
        if let Some(ref loc) = req.locale {
            let validated = validate_locale(loc)?;
            self.set_user_locale(principal.user_id, validated);
        }

        let now = self.clock.now_utc();
        let updated = self
            .repo
            .update_own_preferences(
                principal.user_id,
                display_name.as_deref(),
                timezone.as_deref(),
                now,
            )
            .await?;
        Ok(self.build_profile(
            &updated.user,
            updated.totp_enabled,
            updated.passkey_count,
            principal.last_reauth_at,
        ))
    }

    pub async fn change_my_password(
        &self,
        principal: &AuthPrincipal,
        req: &ChangePasswordRequestDto,
    ) -> CoreResult<()> {
        validate_password(&req.new_password, "new_password")?;
        let user = self
            .repo
            .find_user_by_id_auth(principal.user_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "user not found"))?;

        if !verify_password_argon2id_async(req.current_password.clone(), user.password_hash.clone())
            .await?
        {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "current password is incorrect",
            ));
        }

        let new_hash = hash_password_argon2id_async(req.new_password.clone()).await?;
        let now = self.clock.now_utc();
        let (revoked_other_sessions, revoked_api_tokens) = self
            .repo
            .change_own_password(principal.user_id, &new_hash, principal.session_id, now)
            .await?;

        self.revocation_hub.publish(SessionRevocationEvent {
            user_id: principal.user_id,
            session_ids: Vec::new(),
            revoke_all_sessions: principal.session_id.is_none(),
            revoked_api_tokens: true,
            reason: "password_changed".to_string(),
            occurred_at: now,
        });

        tracing::info!(
            user_id = %principal.user_id,
            revoked_other_sessions,
            revoked_api_tokens,
            "user password changed and prior credentials revoked"
        );
        Ok(())
    }

    pub async fn reauthenticate(
        &self,
        principal: &AuthPrincipal,
        req: &ReauthRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<ReauthResponseDto> {
        let now = self.clock.now_utc();
        let user = self
            .repo
            .find_user_by_id_auth(principal.user_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "user not found"))?;

        let verified = match req.method {
            ReauthMethod::Password => {
                let Some(ref pw) = req.password else {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "password is required for password re-authentication",
                    ));
                };
                verify_password_argon2id_async(pw.clone(), user.password_hash.clone()).await?
            }
            ReauthMethod::Totp => {
                let Some(ref code) = req.totp_code else {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "totp_code is required for TOTP re-authentication",
                    ));
                };
                self.verify_user_totp_code(principal.user_id, code, now)
                    .await?
            }
            ReauthMethod::Passkey => {
                let (Some(ref ch_id), Some(ref cred_val)) =
                    (&req.passkey_challenge_id, &req.passkey_credential)
                else {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "passkey_challenge_id and passkey_credential are required",
                    ));
                };
                let entry = self
                    .passkey_auth_challenges
                    .take(ch_id, now)
                    .filter(|e| e.mode == PasskeyAuthMode::Reauth(principal.user_id))
                    .ok_or_else(|| {
                        CoreError::new(
                            ErrorCode::Unauthorized,
                            "passkey reauth challenge is invalid or expired",
                        )
                    })?;
                let cred: PublicKeyCredential =
                    serde_json::from_value(cred_val.clone()).map_err(|_| {
                        CoreError::new(
                            ErrorCode::ValidationError,
                            "invalid WebAuthn credential payload",
                        )
                    })?;
                self.webauthn
                    .finish_passkey_authentication(&cred, &entry.state)
                    .is_ok()
            }
        };

        if !verified {
            let _ = self
                .repo
                .insert_login_audit(LoginAuditParams {
                    user_id: Some(principal.user_id),
                    username_attempted: &principal.username,
                    source_ip: meta.source_ip,
                    user_agent: &meta.user_agent,
                    auth_method: match req.method {
                        ReauthMethod::Password => "password",
                        ReauthMethod::Totp => "totp",
                        ReauthMethod::Passkey => "passkey",
                    },
                    outcome: "failed",
                    failure_reason: Some("reauth_failed"),
                    now,
                })
                .await;
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "re-authentication verification failed",
            ));
        }

        if let Some(session_id) = principal.session_id {
            self.repo
                .touch_session_reauth(principal.user_id, session_id, now)
                .await?;
        }

        Ok(ReauthResponseDto {
            reauthenticated_until: now + Duration::seconds(REAUTH_WINDOW_SECS),
        })
    }

    pub async fn setup_totp(&self, principal: &AuthPrincipal) -> CoreResult<TotpSetupResponseDto> {
        let now = self.clock.now_utc();
        let user = self
            .repo
            .find_user_by_id_auth(principal.user_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::Unauthorized, "user not found"))?;
        let (encrypted, base32_secret, otpauth_uri) = generate_encrypted_totp_secret(
            self.cipher.as_ref(),
            principal.user_id,
            &user.email,
            &self.config.totp_issuer,
        )?;
        let row_id = self
            .repo
            .upsert_pending_totp(
                principal.user_id,
                &encrypted.ciphertext,
                encrypted.key_version,
                &encrypted.nonce,
                now,
            )
            .await?;

        let setup_expires = now + Duration::seconds(self.config.totp_setup_ttl_secs);
        let setup_token =
            sign_totp_setup_token(&self.hmac_key, principal.user_id, row_id, setup_expires)?;

        Ok(TotpSetupResponseDto {
            secret: base32_secret.to_string(),
            otpauth_uri,
            setup_token,
        })
    }

    pub async fn confirm_totp(
        &self,
        principal: &AuthPrincipal,
        req: &TotpConfirmRequestDto,
    ) -> CoreResult<()> {
        let now = self.clock.now_utc();
        let totp_row = self
            .repo
            .get_totp(principal.user_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "no pending TOTP setup found"))?;
        if totp_row.verified_at.is_some() {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "TOTP is already active",
            ));
        }

        verify_totp_setup_token(
            &self.hmac_key,
            &req.setup_token,
            principal.user_id,
            totp_row.id,
            now,
        )?;

        let secret = decrypt_totp_secret(
            self.cipher.as_ref(),
            principal.user_id,
            totp_row.key_version,
            &totp_row.nonce,
            &totp_row.encrypted_secret,
        )?;
        let unix_secs = u64::try_from(now.timestamp().max(0)).unwrap_or(0);
        let Some(step) = check_totp_code(secret.as_slice(), &req.code, unix_secs)? else {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "invalid TOTP verification code",
            ));
        };

        self.repo
            .confirm_totp(principal.user_id, step as i64, now)
            .await?;
        tracing::info!(user_id = %principal.user_id, "TOTP MFA confirmed and enabled");
        Ok(())
    }

    pub async fn disable_totp(&self, principal: &AuthPrincipal) -> CoreResult<()> {
        let now = self.clock.now_utc();
        self.repo.disable_totp(principal.user_id, now).await?;
        tracing::info!(user_id = %principal.user_id, "TOTP MFA disabled");
        Ok(())
    }

    pub async fn regenerate_recovery_codes(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<RecoveryCodesResponseDto> {
        let now = self.clock.now_utc();
        let codes = generate_recovery_codes(10)?;
        let hashes: Vec<Vec<u8>> = codes
            .iter()
            .map(|c| hash_recovery_code(principal.user_id, c))
            .collect();
        self.repo
            .replace_recovery_codes(principal.user_id, &hashes, now)
            .await?;
        tracing::info!(user_id = %principal.user_id, count = codes.len(), "recovery codes regenerated");
        Ok(RecoveryCodesResponseDto {
            codes,
            generated_at: now,
        })
    }

    pub async fn list_passkeys(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<Vec<PasskeyItemDto>> {
        let rows = self.repo.list_passkeys(principal.user_id).await?;
        Ok(rows.into_iter().map(PasskeyItemDto::from).collect())
    }

    pub async fn passkey_register_options(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<PasskeyOptionsResponseDto> {
        let now = self.clock.now_utc();
        let user = self
            .repo
            .find_user_by_id_auth(principal.user_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "user not found"))?;
        let existing = self.repo.list_passkeys(principal.user_id).await?;
        let exclude: Vec<_> = existing
            .iter()
            .filter_map(|r| serde_json::from_slice::<Passkey>(&r.public_key_cose).ok())
            .map(|pk| pk.cred_id().clone())
            .collect();

        let display = if user.display_name.is_empty() {
            user.username.as_str()
        } else {
            user.display_name.as_str()
        };

        let (ccr, reg_state) = self
            .webauthn
            .start_passkey_registration(
                user.id.0,
                &user.username,
                display,
                if exclude.is_empty() {
                    None
                } else {
                    Some(exclude)
                },
            )
            .map_err(|err| {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!("failed to start passkey registration: {err}"),
                )
            })?;

        let challenge_id = generate_prefixed_token("cp_pkreg_")?;
        let expires_at = now + Duration::seconds(self.config.mfa_challenge_ttl_secs);
        self.passkey_reg_challenges.insert(
            challenge_id.as_str().to_string(),
            PasskeyRegChallengeEntry {
                user_id: principal.user_id,
                state: reg_state,
            },
            expires_at,
            now,
        );

        let options_json = serde_json::to_value(&ccr).map_err(|err| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize WebAuthn registration options: {err}"),
            )
        })?;

        Ok(PasskeyOptionsResponseDto {
            challenge_id: challenge_id.to_string(),
            public_key_options: options_json,
        })
    }

    pub async fn passkey_register_verify(
        &self,
        principal: &AuthPrincipal,
        req: &PasskeyVerifyRequestDto,
    ) -> CoreResult<PasskeyItemDto> {
        let now = self.clock.now_utc();
        let entry = self
            .passkey_reg_challenges
            .take(&req.challenge_id, now)
            .filter(|e| e.user_id == principal.user_id)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::Unauthorized,
                    "passkey registration challenge is invalid or expired",
                )
            })?;

        let reg: RegisterPublicKeyCredential = serde_json::from_value(req.credential.clone())
            .map_err(|err| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid WebAuthn registration payload: {err}"),
                )
            })?;

        let passkey = self
            .webauthn
            .finish_passkey_registration(&reg, &entry.state)
            .map_err(|err| {
                CoreError::new(
                    ErrorCode::Unauthorized,
                    format!("passkey registration verification failed: {err}"),
                )
            })?;

        let label = req
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Passkey");
        if label.len() > 128 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "passkey label must not exceed 128 characters",
            ));
        }

        let cred_id = passkey.cred_id().to_vec();
        let serialized_pk = serde_json::to_vec(&passkey).map_err(|err| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize passkey: {err}"),
            )
        })?;

        let inserted = self
            .repo
            .insert_passkey(
                principal.user_id,
                &cred_id,
                &serialized_pk,
                0,
                label,
                &[],
                now,
            )
            .await?;

        tracing::info!(user_id = %principal.user_id, passkey_id = %inserted.id, "passkey registered");
        Ok(PasskeyItemDto::from(inserted))
    }

    pub async fn passkey_reauth_options(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<PasskeyOptionsResponseDto> {
        let now = self.clock.now_utc();
        let existing = self.repo.list_passkeys(principal.user_id).await?;
        let mut passkeys = Vec::with_capacity(existing.len());
        let mut passkey_map = BTreeMap::new();
        for item in existing {
            if let Ok(pk) = serde_json::from_slice::<Passkey>(&item.public_key_cose) {
                passkey_map.insert(
                    item.credential_id.clone(),
                    (item.id, item.user_id, pk.clone()),
                );
                passkeys.push(pk);
            }
        }
        let (rcr, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|err| {
                CoreError::new(
                    ErrorCode::InternalError,
                    format!("failed to start passkey reauth: {err}"),
                )
            })?;
        let challenge_id = generate_prefixed_token("cp_pkreauth_")?;
        let expires_at = now + Duration::seconds(self.config.mfa_challenge_ttl_secs);
        self.passkey_auth_challenges.insert(
            challenge_id.as_str().to_string(),
            PasskeyAuthChallengeEntry {
                mode: PasskeyAuthMode::Reauth(principal.user_id),
                state,
                passkey_map,
            },
            expires_at,
            now,
        );
        let options_json = serde_json::to_value(&rcr).map_err(|err| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to serialize WebAuthn options: {err}"),
            )
        })?;
        Ok(PasskeyOptionsResponseDto {
            challenge_id: challenge_id.to_string(),
            public_key_options: options_json,
        })
    }

    pub async fn delete_passkey(
        &self,
        principal: &AuthPrincipal,
        passkey_id: Uuid,
    ) -> CoreResult<()> {
        let now = self.clock.now_utc();
        self.repo
            .delete_passkey(principal.user_id, passkey_id, now)
            .await?;
        tracing::info!(user_id = %principal.user_id, %passkey_id, "passkey deleted");
        Ok(())
    }

    pub async fn list_my_sessions(
        &self,
        principal: &AuthPrincipal,
    ) -> CoreResult<Vec<SessionItemDto>> {
        let now = self.clock.now_utc();
        let rows = self.repo.list_user_sessions(principal.user_id, now).await?;
        Ok(rows
            .into_iter()
            .map(|r| SessionItemDto::from_record(r, principal.session_id))
            .collect())
    }

    pub async fn revoke_my_session(
        &self,
        principal: &AuthPrincipal,
        session_id: SessionId,
    ) -> CoreResult<()> {
        let now = self.clock.now_utc();
        let revoked = self
            .repo
            .revoke_session(principal.user_id, session_id, "user_revoked_device", now)
            .await?;
        if !revoked {
            return Err(CoreError::new(ErrorCode::NotFound, "session not found"));
        }
        self.revocation_hub.publish(SessionRevocationEvent {
            user_id: principal.user_id,
            session_ids: vec![session_id],
            revoke_all_sessions: false,
            revoked_api_tokens: false,
            reason: "user_revoked_device".to_string(),
            occurred_at: now,
        });
        Ok(())
    }

    pub async fn revoke_all_other_sessions(&self, principal: &AuthPrincipal) -> CoreResult<i64> {
        let now = self.clock.now_utc();
        let count = self
            .repo
            .revoke_other_sessions(
                principal.user_id,
                principal.session_id,
                "user_revoked_other_sessions",
                now,
            )
            .await?;
        let remaining = self.repo.list_user_sessions(principal.user_id, now).await?;
        let _ = remaining;
        if count > 0 {
            self.revocation_hub.publish(SessionRevocationEvent {
                user_id: principal.user_id,
                session_ids: Vec::new(),
                revoke_all_sessions: principal.session_id.is_none(),
                revoked_api_tokens: false,
                reason: "user_revoked_other_sessions".to_string(),
                occurred_at: now,
            });
        }
        Ok(count)
    }

    pub async fn list_users(
        &self,
        principal: &AuthPrincipal,
        query: ListUsersQuery,
    ) -> CoreResult<(Vec<UserProfileDto>, PaginationMeta)> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let (rows, meta) = self.repo.list_users(principal, query).await?;
        let items = rows
            .iter()
            .map(|r| self.build_profile(&r.user, r.totp_enabled, r.passkey_count, None))
            .collect();
        Ok((items, meta))
    }

    pub async fn create_user(
        &self,
        principal: &AuthPrincipal,
        req: &CreateUserRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<UserProfileDto> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let username = validate_username(&req.username)?;
        let email = validate_email(&req.email)?;
        validate_password(&req.password, "password")?;
        let display_name = validate_display_name(req.display_name.as_deref())?;
        let iana_timezone = validate_timezone(req.timezone.as_deref())?;

        let now = self.clock.now_utc();
        if let Some(exp) = req.expires_at {
            if exp <= now {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "expires_at must be in the future",
                ));
            }
        }

        let password_hash = hash_password_argon2id_async(req.password.clone()).await?;
        let entry_point = match principal.identity_type {
            AuthIdentityType::ApiToken => "api_token",
            AuthIdentityType::Cli => "cli",
            _ => "ui",
        };
        let auth_id_type = match principal.identity_type {
            AuthIdentityType::ApiToken => "api_token",
            AuthIdentityType::Cli => "cli",
            AuthIdentityType::Scheduler => "scheduler",
            AuthIdentityType::System => "system",
            AuthIdentityType::Session => "session",
        };

        let created = self
            .repo
            .create_user(
                principal,
                CreateUserParams {
                    username: &username,
                    email: &email,
                    display_name: &display_name,
                    role: req.role,
                    password_hash: &password_hash,
                    iana_timezone: &iana_timezone,
                    expires_at: req.expires_at,
                    request_id: meta.request_id.as_deref(),
                    source_ip: meta.source_ip,
                    entry_point,
                    auth_identity_type: auth_id_type,
                },
                now,
            )
            .await?;

        Ok(self.build_profile(&created, false, 0, None))
    }

    pub async fn get_user(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
    ) -> CoreResult<UserProfileDto> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let row = self
            .repo
            .get_user_with_mfa_admin(principal, target_user_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "user not found"))?;
        Ok(self.build_profile(&row.user, row.totp_enabled, row.passkey_count, None))
    }

    pub async fn update_user(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        req: &UpdateUserRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<UserProfileDto> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let display_name = match req.display_name {
            Some(ref d) => Some(validate_display_name(Some(d))?),
            None => None,
        };
        let now = self.clock.now_utc();
        let outcome = self
            .repo
            .update_user(
                principal,
                target_user_id,
                UpdateUserParams {
                    display_name,
                    role: req.role,
                    expires_at: req.expires_at,
                },
                meta.request_id.as_deref(),
                meta.source_ip,
                now,
            )
            .await?;

        if outcome.triggers_revocation {
            let reason = outcome
                .revocation_reason
                .unwrap_or_else(|| "user_updated".to_string());
            self.revocation_hub.publish(SessionRevocationEvent {
                user_id: target_user_id,
                session_ids: Vec::new(),
                revoke_all_sessions: true,
                revoked_api_tokens: true,
                reason,
                occurred_at: now,
            });
        }

        Ok(self.build_profile(
            &outcome.user.user,
            outcome.user.totp_enabled,
            outcome.user.passkey_count,
            None,
        ))
    }

    pub async fn disable_user(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        reason: &str,
        meta: &RequestMeta,
    ) -> CoreResult<DisableUserOutcomeDto> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let now = self.clock.now_utc();
        let outcome = self
            .repo
            .disable_user(
                principal,
                target_user_id,
                reason,
                meta.request_id.as_deref(),
                meta.source_ip,
                now,
            )
            .await?;

        self.revocation_hub.publish(SessionRevocationEvent {
            user_id: target_user_id,
            session_ids: Vec::new(),
            revoke_all_sessions: true,
            revoked_api_tokens: true,
            reason: "user_disabled".to_string(),
            occurred_at: now,
        });

        let billing_notice = if outcome.active_instances_count > 0 {
            Some(format!(
                "User has {} active cloud resource(s) preserved under admin security policies; cloud billing remains active until admin disposition.",
                outcome.active_instances_count
            ))
        } else {
            None
        };

        Ok(DisableUserOutcomeDto {
            user: self.build_profile(
                &outcome.user.user,
                outcome.user.totp_enabled,
                outcome.user.passkey_count,
                None,
            ),
            revoked_sessions: outcome.revoked_sessions_count,
            revoked_api_tokens: outcome.revoked_api_tokens_count,
            cancelled_jobs: outcome.cancelled_jobs_count,
            active_instances_notice: outcome.active_instances_count,
            billing_notice,
        })
    }

    pub async fn enable_user(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        meta: &RequestMeta,
    ) -> CoreResult<UserProfileDto> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let now = self.clock.now_utc();
        let row = self
            .repo
            .enable_user(
                principal,
                target_user_id,
                meta.request_id.as_deref(),
                meta.source_ip,
                now,
            )
            .await?;
        Ok(self.build_profile(&row.user, row.totp_enabled, row.passkey_count, None))
    }

    pub async fn force_logout_user(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        meta: &RequestMeta,
    ) -> CoreResult<i64> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let now = self.clock.now_utc();
        let outcome = self
            .repo
            .force_logout_user(
                principal,
                target_user_id,
                "admin_force_logout",
                meta.request_id.as_deref(),
                meta.source_ip,
                now,
            )
            .await?;
        self.revocation_hub.publish(SessionRevocationEvent {
            user_id: target_user_id,
            session_ids: Vec::new(),
            revoke_all_sessions: true,
            revoked_api_tokens: true,
            reason: "admin_force_logout".to_string(),
            occurred_at: now,
        });
        Ok(outcome.revoked_sessions_count)
    }

    pub async fn admin_issue_password_reset(
        &self,
        principal: &AuthPrincipal,
        target_user_id: UserId,
        meta: &RequestMeta,
    ) -> CoreResult<IssuedPasswordResetDto> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let now = self.clock.now_utc();
        let raw_token = generate_prefixed_token("cp_rst_")?;
        let token_hash = sha256_bytes(raw_token.as_bytes());
        let expires_at = now + Duration::seconds(self.config.password_reset_ttl_secs);
        self.repo
            .create_password_reset(
                Some(principal),
                target_user_id,
                &token_hash,
                meta.source_ip,
                expires_at,
                now,
            )
            .await?;
        Ok(IssuedPasswordResetDto {
            reset_token: raw_token.to_string(),
            expires_at,
        })
    }

    pub async fn list_invitations(
        &self,
        principal: &AuthPrincipal,
        page: &PageRequest,
    ) -> CoreResult<(Vec<InvitationItemDto>, PaginationMeta)> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let now = self.clock.now_utc();
        let (rows, meta) = self.repo.list_invites(principal, page).await?;
        let items = rows
            .into_iter()
            .map(|r| InvitationItemDto::from_record(r, now))
            .collect();
        Ok((items, meta))
    }

    pub async fn create_invitation(
        &self,
        principal: &AuthPrincipal,
        req: &CreateInvitationRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<CreateInvitationResponseDto> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let email = validate_email(&req.email)?;
        let ttl_hours = req.ttl_hours.unwrap_or(self.config.invite_ttl_hours);
        if !(1..=168).contains(&ttl_hours) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "ttl_hours must be between 1 and 168",
            ));
        }
        let now = self.clock.now_utc();
        let expires_at = now + Duration::hours(ttl_hours);
        let raw_token = generate_prefixed_token("cp_inv_")?;
        let token_hash = sha256_bytes(raw_token.as_bytes());

        let record = self
            .repo
            .create_invite(
                principal,
                CreateInviteParams {
                    token_hash: &token_hash,
                    email: &email,
                    role: req.role,
                    iana_timezone: "UTC",
                    user_expires_at: req.user_expires_at,
                    expires_at,
                    request_id: meta.request_id.as_deref(),
                    source_ip: meta.source_ip,
                },
                now,
            )
            .await?;

        Ok(CreateInvitationResponseDto {
            invitation: InvitationItemDto::from_record(record, now),
            invite_token: raw_token.to_string(),
        })
    }

    pub async fn revoke_invitation(
        &self,
        principal: &AuthPrincipal,
        invite_id: Uuid,
    ) -> CoreResult<InvitationItemDto> {
        if !principal.role.is_super_admin() {
            return Err(CoreError::new(
                ErrorCode::Forbidden,
                "super_admin role required",
            ));
        }
        let now = self.clock.now_utc();
        let record = self.repo.revoke_invite(principal, invite_id, now).await?;
        Ok(InvitationItemDto::from_record(record, now))
    }

    pub async fn accept_invitation(
        &self,
        req: &AcceptInvitationRequestDto,
        meta: &RequestMeta,
    ) -> CoreResult<UserProfileDto> {
        let token = req.invite_token.trim();
        if token.len() < 16 {
            return Err(CoreError::new(
                ErrorCode::Unauthorized,
                "invalid invitation token",
            ));
        }
        let username = validate_username(&req.username)?;
        validate_password(&req.password, "password")?;
        let display_name = validate_display_name(req.display_name.as_deref())?;
        let tz = match req.timezone {
            Some(ref t) => Some(validate_timezone(Some(t))?),
            None => None,
        };

        let token_hash = sha256_bytes(token.as_bytes());
        let password_hash = hash_password_argon2id_async(req.password.clone()).await?;
        let now = self.clock.now_utc();

        let user = self
            .repo
            .accept_invite(
                &token_hash,
                &username,
                &display_name,
                &password_hash,
                tz.as_deref(),
                meta.source_ip,
                &meta.user_agent,
                now,
            )
            .await?;

        tracing::info!(user_id = %user.id, username = %user.username, "user registered via single-use invitation");
        Ok(self.build_profile(&user, false, 0, None))
    }

    pub async fn public_register(
        &self,
        username: &str,
        email: &str,
        password: &str,
        display_name: Option<&str>,
        timezone: Option<&str>,
    ) -> CoreResult<UserProfileDto> {
        let username = validate_username(username)?;
        let email = validate_email(email)?;
        validate_password(password, "password")?;
        let display_name = validate_display_name(display_name)?;
        let iana_timezone = validate_timezone(timezone)?;
        let password_hash = hash_password_argon2id_async(password.to_string()).await?;
        let now = self.clock.now_utc();

        let user = self
            .repo
            .public_register(
                &username,
                &email,
                &display_name,
                &password_hash,
                &iana_timezone,
                now,
            )
            .await?;
        Ok(self.build_profile(&user, false, 0, None))
    }

    pub async fn consume_confirmation_for_user_action(
        &self,
        principal: &AuthPrincipal,
        raw_confirmation_token: &str,
        action_type: &str,
        target_scope_digest: &[u8],
        params_digest: &[u8],
    ) -> CoreResult<()> {
        let token_hash = sha256_bytes(raw_confirmation_token.trim().as_bytes());
        let now = self.clock.now_utc();
        self.repo
            .consume_reauth_confirmation(
                principal,
                &token_hash,
                action_type,
                target_scope_digest,
                params_digest,
                now,
            )
            .await
    }

    pub async fn audit_action(&self, params: AuditActionParams<'_>) -> CoreResult<()> {
        let entry_point = match params.auth_identity_type {
            AuthIdentityType::ApiToken => "api_token",
            AuthIdentityType::Cli => "cli",
            AuthIdentityType::Scheduler => "scheduler",
            AuthIdentityType::System => "worker",
            AuthIdentityType::Session => "ui",
        };
        self.repo
            .insert_audit(
                params.principal,
                self.clock.now_utc(),
                params.actor_user_id,
                params.beneficiary_user_id,
                params.auth_identity_type,
                params.meta.source_ip,
                entry_point,
                params.action,
                params.after_state,
                params.meta.request_id.as_deref(),
                params.outcome,
            )
            .await
    }
}

fn derive_device_label(user_agent: &str) -> String {
    let trimmed = user_agent.trim();
    if trimmed.is_empty() {
        return "Unknown device".to_string();
    }
    trimmed.chars().take(64).collect()
}
