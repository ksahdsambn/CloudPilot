//! Single-flight coalesced in-memory STS session cache with proactive pre-expiry refresh,
//! exponential backoff, fail-closed revocation purge, and strict no-fallback policy (`AWS-01.2`, `AWS-01.3`).

use super::{
    CredentialAlert, CredentialAlertKind, CredentialAlertSink, TracingCredentialAlertSink,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{
    AccountId, AssumedRoleSession, AwsAccountId, Clock, CloudCallContext, CoreError, CoreResult,
    CredentialId, ErrorCode, StsClient,
};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// Default proactive pre-expiry refresh lead time (5 minutes before STS expiration).
pub const DEFAULT_PRE_EXPIRY_REFRESH_LEAD: Duration = Duration::from_secs(300);
/// Default base backoff after an STS `AssumeRole` failure.
pub const DEFAULT_BASE_BACKOFF: Duration = Duration::from_secs(2);
/// Default maximum backoff cap after consecutive STS `AssumeRole` failures.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Wall-clock implementation of [`cp_core::Clock`].
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Isolation key for cached temporary STS sessions (`AWS-01.2`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct StsSessionCacheKey {
    pub credential_id: CredentialId,
    pub credential_version: i64,
    pub role_arn: String,
    pub external_id: Option<String>,
}

impl StsSessionCacheKey {
    #[must_use]
    pub fn new(
        credential_id: CredentialId,
        credential_version: i64,
        role_arn: impl Into<String>,
        external_id: Option<String>,
    ) -> Self {
        Self {
            credential_id,
            credential_version,
            role_arn: role_arn.into(),
            external_id,
        }
    }
}

impl fmt::Debug for StsSessionCacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StsSessionCacheKey")
            .field("credential_id", &self.credential_id)
            .field("credential_version", &self.credential_version)
            .field("role_arn", &self.role_arn)
            .field(
                "external_id",
                &self.external_id.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Parameters required to request a fresh STS session via `AssumeRole`.
#[derive(Clone)]
pub struct AssumeRoleRequestSpec {
    pub account_id: AccountId,
    pub aws_account_id: AwsAccountId,
    pub credential_id: CredentialId,
    pub credential_version: i64,
    pub role_arn: String,
    pub external_id: Option<String>,
    pub session_name: String,
    pub duration_seconds: i32,
    pub inline_policy: Option<String>,
}

impl AssumeRoleRequestSpec {
    #[must_use]
    pub fn cache_key(&self) -> StsSessionCacheKey {
        StsSessionCacheKey::new(
            self.credential_id,
            self.credential_version,
            self.role_arn.clone(),
            self.external_id.clone(),
        )
    }
}

impl fmt::Debug for AssumeRoleRequestSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssumeRoleRequestSpec")
            .field("account_id", &self.account_id)
            .field("aws_account_id", &self.aws_account_id)
            .field("credential_id", &self.credential_id)
            .field("credential_version", &self.credential_version)
            .field("role_arn", &self.role_arn)
            .field(
                "external_id",
                &self.external_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field("session_name", &self.session_name)
            .field("duration_seconds", &self.duration_seconds)
            .field("has_inline_policy", &self.inline_policy.is_some())
            .finish()
    }
}

#[derive(Clone)]
struct CachedStsEntry {
    session: Option<AssumedRoleSession>,
    failure_streak: u32,
    backoff_until: Option<DateTime<Utc>>,
    last_error: Option<CoreError>,
}

struct InFlightRefresh {
    notify: Notify,
    result: Mutex<Option<CoreResult<AssumedRoleSession>>>,
}

impl InFlightRefresh {
    fn new() -> Self {
        Self {
            notify: Notify::new(),
            result: Mutex::new(None),
        }
    }

    fn complete(&self, res: CoreResult<AssumedRoleSession>) {
        if let Ok(mut guard) = self.result.lock() {
            *guard = Some(res);
        }
        self.notify.notify_waiters();
    }

    async fn wait(&self) -> CoreResult<AssumedRoleSession> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Ok(guard) = self.result.lock() {
                if let Some(res) = guard.as_ref() {
                    return res.clone();
                }
            }
            notified.await;
        }
    }
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<StsSessionCacheKey, CachedStsEntry>,
    in_flight: HashMap<StsSessionCacheKey, Arc<InFlightRefresh>>,
    revoked_credentials: HashSet<CredentialId>,
}

/// Strictly in-memory single-flight STS session cache (`AWS-01.2`, `AWS-01.3`).
///
/// Temporary STS credentials (`access_key_id`, `secret_access_key`, `session_token`)
/// are NEVER persisted to PostgreSQL or disk and are purged immediately on revocation.
pub struct StsSessionCache {
    state: Mutex<CacheState>,
    clock: Arc<dyn Clock>,
    alert_sink: Arc<dyn CredentialAlertSink>,
    pre_expiry_lead: Duration,
    base_backoff: Duration,
    max_backoff: Duration,
}

impl fmt::Debug for StsSessionCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.state.lock().map(|s| s.entries.len()).unwrap_or(0);
        f.debug_struct("StsSessionCache")
            .field("cached_entries", &count)
            .field("pre_expiry_lead_secs", &self.pre_expiry_lead.as_secs())
            .finish()
    }
}

impl Default for StsSessionCache {
    fn default() -> Self {
        Self::new(
            Arc::new(SystemClock),
            Arc::new(TracingCredentialAlertSink),
            DEFAULT_PRE_EXPIRY_REFRESH_LEAD,
        )
    }
}

impl StsSessionCache {
    #[must_use]
    pub fn new(
        clock: Arc<dyn Clock>,
        alert_sink: Arc<dyn CredentialAlertSink>,
        pre_expiry_lead: Duration,
    ) -> Self {
        Self {
            state: Mutex::new(CacheState::default()),
            clock,
            alert_sink,
            pre_expiry_lead,
            base_backoff: DEFAULT_BASE_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
        }
    }

    #[must_use]
    pub fn with_backoff(mut self, base_backoff: Duration, max_backoff: Duration) -> Self {
        self.base_backoff = base_backoff;
        self.max_backoff = max_backoff;
        self
    }

    /// Check whether a credential has been marked revoked/disabled in memory.
    #[must_use]
    pub fn is_revoked(&self, cred_id: CredentialId) -> bool {
        self.state
            .lock()
            .map(|st| st.revoked_credentials.contains(&cred_id))
            .unwrap_or(true)
    }

    /// Number of currently cached active STS sessions (for diagnostics/tests; never exposes secrets).
    #[must_use]
    pub fn cached_session_count(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.entries.values().filter(|e| e.session.is_some()).count())
            .unwrap_or(0)
    }

    /// Immediately purge all cached STS sessions for `cred_id`, mark it revoked, and fail any
    /// in-flight refresh waiters (`AWS-01.3`, `CR-02`).
    pub fn revoke_credential(&self, cred_id: CredentialId) {
        let orphaned_waiters: Vec<Arc<InFlightRefresh>> = {
            let mut st = self.state.lock().expect("sts cache mutex poisoned");
            st.revoked_credentials.insert(cred_id);
            st.entries.retain(|k, _| k.credential_id != cred_id);
            let matching_keys: Vec<StsSessionCacheKey> = st
                .in_flight
                .keys()
                .filter(|k| k.credential_id == cred_id)
                .cloned()
                .collect();
            matching_keys
                .into_iter()
                .filter_map(|k| st.in_flight.remove(&k))
                .collect()
        };

        for waiter in orphaned_waiters {
            waiter.complete(Err(CoreError::new(
                ErrorCode::ProviderAccessDenied,
                "credential was disabled/revoked during STS session refresh",
            )));
        }
    }

    /// Clear revocation flag when a credential is rotated or re-enabled, and purge old versions.
    pub fn purge_and_allow_credential(&self, cred_id: CredentialId) {
        let mut st = self.state.lock().expect("sts cache mutex poisoned");
        st.revoked_credentials.remove(&cred_id);
        st.entries.retain(|k, _| k.credential_id != cred_id);
    }

    /// Purge all cached entries for a specific credential without marking it permanently revoked
    /// (e.g., on credential version rotation `CR-01`).
    pub fn purge_credential_versions(&self, cred_id: CredentialId) {
        let mut st = self.state.lock().expect("sts cache mutex poisoned");
        st.entries.retain(|k, _| k.credential_id != cred_id);
    }

    /// Acquire a valid temporary STS session for `spec`, coalescing concurrent cold/near-expiry
    /// refreshes into a single `sts:AssumeRole` call and **never** falling back to source credentials.
    pub async fn get_or_assume_role(
        &self,
        sts: &dyn StsClient,
        ctx: &CloudCallContext,
        spec: &AssumeRoleRequestSpec,
    ) -> CoreResult<AssumedRoleSession> {
        let key = spec.cache_key();
        let now = self.clock.now_utc();
        let lead = ChronoDuration::from_std(self.pre_expiry_lead)
            .unwrap_or_else(|_| ChronoDuration::seconds(300));

        enum Action {
            ReturnCached(AssumedRoleSession),
            FailBackoff(CoreError),
            Follow(Arc<InFlightRefresh>),
            Lead(Arc<InFlightRefresh>),
        }

        let action = {
            let mut st = self.state.lock().expect("sts cache mutex poisoned");
            if st.revoked_credentials.contains(&spec.credential_id) {
                return Err(CoreError::new(
                    ErrorCode::ProviderAccessDenied,
                    "credential is disabled or revoked; refusing STS session issuance",
                ));
            }

            if let Some(entry) = st.entries.get(&key) {
                if let Some(session) = &entry.session {
                    if now + lead < session.expiration {
                        Action::ReturnCached(session.clone())
                    } else if entry.backoff_until.is_some_and(|until| now < until)
                        && now < session.expiration
                    {
                        // Refresh failed transiently recently, but existing STS session is still unexpired.
                        Action::ReturnCached(session.clone())
                    } else if let Some(waiter) = st.in_flight.get(&key) {
                        Action::Follow(Arc::clone(waiter))
                    } else if entry.backoff_until.is_some_and(|until| now < until)
                        && now >= session.expiration
                    {
                        Action::FailBackoff(entry.last_error.clone().unwrap_or_else(|| {
                            CoreError::new(
                                ErrorCode::ProviderThrottled,
                                "STS AssumeRole is in failure backoff",
                            )
                        }))
                    } else {
                        let flight = Arc::new(InFlightRefresh::new());
                        st.in_flight.insert(key.clone(), Arc::clone(&flight));
                        Action::Lead(flight)
                    }
                } else if entry.backoff_until.is_some_and(|until| now < until) {
                    Action::FailBackoff(entry.last_error.clone().unwrap_or_else(|| {
                        CoreError::new(
                            ErrorCode::ProviderThrottled,
                            "STS AssumeRole is in failure backoff",
                        )
                    }))
                } else if let Some(waiter) = st.in_flight.get(&key) {
                    Action::Follow(Arc::clone(waiter))
                } else {
                    let flight = Arc::new(InFlightRefresh::new());
                    st.in_flight.insert(key.clone(), Arc::clone(&flight));
                    Action::Lead(flight)
                }
            } else if let Some(waiter) = st.in_flight.get(&key) {
                Action::Follow(Arc::clone(waiter))
            } else {
                let flight = Arc::new(InFlightRefresh::new());
                st.in_flight.insert(key.clone(), Arc::clone(&flight));
                Action::Lead(flight)
            }
        };

        match action {
            Action::ReturnCached(session) => Ok(session),
            Action::FailBackoff(err) => Err(err),
            Action::Follow(waiter) => waiter.wait().await,
            Action::Lead(flight) => {
                struct LeadFlightGuard<'a> {
                    state: &'a Mutex<CacheState>,
                    key: Option<StsSessionCacheKey>,
                    flight: Arc<InFlightRefresh>,
                    armed: bool,
                }
                impl Drop for LeadFlightGuard<'_> {
                    fn drop(&mut self) {
                        if !self.armed {
                            return;
                        }
                        if let Some(ref key) = self.key {
                            if let Ok(mut st) = self.state.lock() {
                                if st
                                    .in_flight
                                    .get(key)
                                    .is_some_and(|cur| Arc::ptr_eq(cur, &self.flight))
                                {
                                    st.in_flight.remove(key);
                                }
                            }
                        }
                        self.flight.complete(Err(CoreError::new(
                            ErrorCode::ProviderTimeout,
                            "STS AssumeRole leader future cancelled before completion",
                        )));
                    }
                }

                // Ensure a cancellation/panic cannot leave a stale in-flight waiter forever.
                let mut lead_guard = LeadFlightGuard {
                    state: &self.state,
                    key: Some(key.clone()),
                    flight: Arc::clone(&flight),
                    armed: true,
                };
                let res = sts
                    .assume_role(
                        ctx,
                        &spec.role_arn,
                        spec.external_id.as_deref(),
                        &spec.session_name,
                        spec.duration_seconds,
                        spec.inline_policy.as_deref(),
                    )
                    .await;

                lead_guard.armed = false;
                let finish_now = self.clock.now_utc();
                match res {
                    Ok(session) => {
                        let mut st = self.state.lock().expect("sts cache mutex poisoned");
                        st.in_flight.remove(&key);
                        if st.revoked_credentials.contains(&spec.credential_id) {
                            drop(st);
                            let err = CoreError::new(
                                ErrorCode::ProviderAccessDenied,
                                "credential was disabled while STS AssumeRole was in flight",
                            );
                            flight.complete(Err(err.clone()));
                            return Err(err);
                        }
                        st.entries.insert(
                            key,
                            CachedStsEntry {
                                session: Some(session.clone()),
                                failure_streak: 0,
                                backoff_until: None,
                                last_error: None,
                            },
                        );
                        drop(st);
                        flight.complete(Ok(session.clone()));
                        Ok(session)
                    }
                    Err(err) => {
                        let (streak, backoff_secs) = {
                            let mut st = self.state.lock().expect("sts cache mutex poisoned");
                            st.in_flight.remove(&key);
                            let prev_streak =
                                st.entries.get(&key).map(|e| e.failure_streak).unwrap_or(0);
                            let next_streak = prev_streak.saturating_add(1);
                            let shift = (next_streak - 1).min(6);
                            let raw_secs = self
                                .base_backoff
                                .as_secs()
                                .saturating_mul(1u64 << shift)
                                .min(self.max_backoff.as_secs().max(1));
                            let backoff_until =
                                finish_now + ChronoDuration::seconds(raw_secs as i64);

                            // If permanent auth failure (AccessDenied / ExternalId mismatch), purge any existing session immediately.
                            let existing_valid_session =
                                if err.code == ErrorCode::ProviderAccessDenied {
                                    None
                                } else {
                                    st.entries
                                        .get(&key)
                                        .and_then(|e| e.session.clone())
                                        .filter(|s| finish_now < s.expiration)
                                };

                            st.entries.insert(
                                key,
                                CachedStsEntry {
                                    session: existing_valid_session,
                                    failure_streak: next_streak,
                                    backoff_until: Some(backoff_until),
                                    last_error: Some(err.clone()),
                                },
                            );
                            (next_streak, raw_secs)
                        };

                        self.alert_sink.record_alert(&CredentialAlert {
                            kind: CredentialAlertKind::StsAssumeRoleFailed,
                            cloud_account_id: spec.account_id,
                            aws_account_id: spec.aws_account_id.clone(),
                            credential_id: spec.credential_id,
                            message: format!(
                                "STS AssumeRole failed for {} (attempt streak={}, backoff={}s, no fallback): {}",
                                spec.role_arn, streak, backoff_secs, err.message
                            ),
                            parked_jobs_count: 0,
                            cancelled_jobs_count: 0,
                            active_billing_resources_count: 0,
                        });

                        flight.complete(Err(err.clone()));
                        Err(err)
                    }
                }
            }
        }
    }
}
