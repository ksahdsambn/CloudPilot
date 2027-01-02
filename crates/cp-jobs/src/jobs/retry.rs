use chrono::{DateTime, Duration as ChronoDuration, Utc};
use cp_core::{CoreError, ErrorCode};
use std::time::Duration;

/// Unified retry, timeout, and backoff policy (`JOB-01`, `job_states.md` §3.1).
#[derive(Clone, Debug)]
pub struct RetryPolicy {
    /// Single read-only AWS API call timeout (default `15s`).
    pub read_only_timeout: Duration,
    /// Maximum attempts for read-only reconciliation/discovery (default `4`).
    pub read_only_max_attempts: i32,
    /// Single mutating AWS API call timeout (default `30s`; SDK implicit retry = 0).
    pub mutation_timeout: Duration,
    /// Default max attempts for pre-intent transient failures (default `4`).
    pub default_max_attempts: i32,
    /// Base backoff for exponential retry schedule (default `2s`).
    pub base_backoff: Duration,
    /// Maximum backoff cap (default `60s`).
    pub max_backoff: Duration,
    /// Default overall job deadline when none supplied (default `300s`).
    pub default_total_deadline: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            read_only_timeout: Duration::from_secs(15),
            read_only_max_attempts: 4,
            mutation_timeout: Duration::from_secs(30),
            default_max_attempts: 4,
            base_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(60),
            default_total_deadline: Duration::from_secs(300),
        }
    }
}

/// Disposition of an execution error (`JOB-01`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorDisposition {
    /// Deterministic permanent error (e.g., IAM AccessDenied, ValidationError, NotFound) — fail immediately.
    PermanentFail,
    /// Transient pre-intent error (e.g., 429 Throttled, temporary DB/rate-limit) — schedule jittered backoff retry.
    TransientRetry,
    /// Network timeout or ambiguous error when mutation may have committed — NEVER fail or replay blindly; enter verification.
    TimeoutOrAmbiguous,
}

/// Classify a [`CoreError`] according to `JOB-01` & `job_states.md`.
///
/// Network timeouts (`ProviderTimeout`) are NEVER treated as definitive failures.
#[must_use]
pub fn classify_error(err: &CoreError, action_intent_written: bool) -> ErrorDisposition {
    match err.code {
        ErrorCode::ProviderAccessDenied
        | ErrorCode::Forbidden
        | ErrorCode::Unauthorized
        | ErrorCode::ReauthRequired
        | ErrorCode::MfaRequired
        | ErrorCode::ValidationError
        | ErrorCode::NotFound
        | ErrorCode::ProtectionLocked
        | ErrorCode::BreakerLocked
        | ErrorCode::ConfirmationRequired
        | ErrorCode::ConfirmationMismatch
        | ErrorCode::ConfirmationExpired
        | ErrorCode::IdempotencyKeyConflict
        | ErrorCode::EgressBlocked
        | ErrorCode::EncryptionError => {
            if action_intent_written && matches!(err.code, ErrorCode::ProviderAccessDenied) {
                // Credentials revoked mid-flight after action intent -> escalate via verification/unknown_outcome
                ErrorDisposition::TimeoutOrAmbiguous
            } else {
                ErrorDisposition::PermanentFail
            }
        }
        ErrorCode::ProviderTimeout | ErrorCode::UnknownOutcome => {
            ErrorDisposition::TimeoutOrAmbiguous
        }
        ErrorCode::ProviderThrottled
        | ErrorCode::RateLimited
        | ErrorCode::DatabaseError
        | ErrorCode::MaintenanceMode => {
            if action_intent_written {
                ErrorDisposition::TimeoutOrAmbiguous
            } else {
                ErrorDisposition::TransientRetry
            }
        }
        ErrorCode::ResourceConflict | ErrorCode::QuotaExceeded | ErrorCode::NotBootstrapped => {
            ErrorDisposition::PermanentFail
        }
        ErrorCode::InternalError => {
            if action_intent_written {
                ErrorDisposition::TimeoutOrAmbiguous
            } else if err.retryable {
                ErrorDisposition::TransientRetry
            } else {
                ErrorDisposition::PermanentFail
            }
        }
    }
}

/// Compute exponential backoff with deterministic/mixed jitter (`[cap/2, cap]`) capped at `max_backoff`.
#[must_use]
pub fn compute_backoff_with_jitter(
    attempt_count: i32,
    base: Duration,
    max: Duration,
    jitter_seed: u64,
) -> Duration {
    let exp = u32::try_from((attempt_count - 1).clamp(0, 16)).unwrap_or(0);
    let factor = 1u32.checked_shl(exp).unwrap_or(u32::MAX);
    let raw = base.saturating_mul(factor);
    let capped = raw.min(max);
    let capped_ms = u64::try_from(capped.as_millis()).unwrap_or(u64::MAX);
    if capped_ms <= 1 {
        return capped;
    }
    let half = capped_ms / 2;
    // Mix seed via splitmix64 step for uniform jitter across [half, capped_ms].
    let mut x = jitter_seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    let span = (capped_ms - half).max(1);
    let jittered_ms = half + (x % span);
    Duration::from_millis(jittered_ms)
}

/// Compute the next retry timestamp respecting `max_attempts` and `deadline_at`.
/// Returns `None` if retry budget or total deadline is exhausted.
#[must_use]
pub fn compute_next_retry_at(
    now: DateTime<Utc>,
    attempt_count: i32,
    max_attempts: i32,
    deadline_at: Option<DateTime<Utc>>,
    policy: &RetryPolicy,
    jitter_seed: u64,
) -> Option<DateTime<Utc>> {
    if attempt_count >= max_attempts {
        return None;
    }
    if let Some(deadline) = deadline_at {
        if now >= deadline {
            return None;
        }
    }

    let backoff = compute_backoff_with_jitter(
        attempt_count,
        policy.base_backoff,
        policy.max_backoff,
        jitter_seed,
    );
    let backoff_chrono =
        ChronoDuration::from_std(backoff).unwrap_or_else(|_| ChronoDuration::seconds(60));
    let candidate = now + backoff_chrono;

    if let Some(deadline) = deadline_at {
        if candidate >= deadline {
            return None;
        }
    }
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_error_treats_resource_conflict_as_permanent_fail_even_after_intent() {
        let conflict = CoreError::new(
            ErrorCode::ResourceConflict,
            "You cannot start an instance that is currently stopping.",
        );
        assert_eq!(
            classify_error(&conflict, false),
            ErrorDisposition::PermanentFail
        );
        assert_eq!(
            classify_error(&conflict, true),
            ErrorDisposition::PermanentFail
        );

        let quota = CoreError::new(ErrorCode::QuotaExceeded, "quota exceeded");
        assert_eq!(
            classify_error(&quota, true),
            ErrorDisposition::PermanentFail
        );

        let timeout = CoreError::new(ErrorCode::ProviderTimeout, "timed out");
        assert_eq!(
            classify_error(&timeout, true),
            ErrorDisposition::TimeoutOrAmbiguous
        );

        let internal = CoreError::new(ErrorCode::InternalError, "unexpected failure");
        assert_eq!(
            classify_error(&internal, true),
            ErrorDisposition::TimeoutOrAmbiguous
        );
    }
}
