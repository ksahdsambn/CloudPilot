//! Deterministic fault injection, outage windows, and ordered call sequence recording.

use chrono::{DateTime, Utc};
use cp_core::{CoreError, ErrorCode};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Legacy recorded call shape preserved for `SimHarness` compatibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedCall {
    pub service: String,
    pub operation: String,
    pub target: String,
    pub timestamp: DateTime<Utc>,
}

/// Fault classes supported by `SimHarness` and `SimAwsSuite`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimFault {
    Throttle,
    TimeoutUnknownOutcome,
    AccessDenied,
    /// Mutates cloud state first, then returns `ProviderTimeout` to simulate lost response after cloud commit.
    TimeoutAfterCloudCommit,
    RegionSetupInProgress,
    Transient5xx(String),
}

impl SimFault {
    #[must_use]
    pub fn to_core_error(&self, operation: &str) -> CoreError {
        match self {
            Self::Throttle => CoreError::new(
                ErrorCode::ProviderThrottled,
                format!("simulated ThrottlingException on {operation}"),
            ),
            Self::TimeoutUnknownOutcome => CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("simulated pre-commit/unknown-outcome timeout on {operation}"),
            ),
            Self::TimeoutAfterCloudCommit => CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("simulated timeout after cloud commit on {operation}"),
            ),
            Self::AccessDenied => CoreError::new(
                ErrorCode::ProviderAccessDenied,
                format!("simulated AccessDenied on {operation}"),
            ),
            Self::RegionSetupInProgress => CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("simulated RegionSetupInProgressException on {operation}"),
            ),
            Self::Transient5xx(msg) => CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("simulated transient 5xx on {operation}: {msg}"),
            ),
        }
    }

    #[must_use]
    pub fn is_post_commit(&self) -> bool {
        matches!(self, Self::TimeoutAfterCloudCommit)
    }

    #[must_use]
    pub fn outcome(&self) -> RecordedCallOutcome {
        match self {
            Self::Throttle => RecordedCallOutcome::Throttled,
            Self::TimeoutUnknownOutcome => RecordedCallOutcome::Timeout,
            Self::TimeoutAfterCloudCommit => RecordedCallOutcome::TimeoutAfterCloudCommit,
            Self::AccessDenied => RecordedCallOutcome::AccessDenied,
            Self::RegionSetupInProgress => RecordedCallOutcome::RegionSetupInProgress,
            Self::Transient5xx(_) => RecordedCallOutcome::Error,
        }
    }
}

/// Outcome recorded for every simulated cloud SDK call.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedCallOutcome {
    Succeeded,
    Throttled,
    AccessDenied,
    Timeout,
    TimeoutAfterCloudCommit,
    Outage,
    RegionSetupInProgress,
    Error,
}

/// Rich ordered call log item for `SimAwsSuite` assertions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedCloudCall {
    pub seq: u64,
    pub service: String,
    pub operation: String,
    pub aws_account_id: String,
    pub region: String,
    pub target: String,
    pub page: Option<u32>,
    pub timestamp: DateTime<Utc>,
    pub outcome: RecordedCallOutcome,
}

/// Scoped selector for scripted fault injection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultTarget {
    pub operation: String,
    pub region: Option<String>,
    pub aws_account_id: Option<String>,
    pub target_resource: Option<String>,
    pub page: Option<u32>,
}

impl FaultTarget {
    #[must_use]
    pub fn operation(operation: impl Into<String>) -> Self {
        Self {
            operation: operation.into(),
            region: None,
            aws_account_id: None,
            target_resource: None,
            page: None,
        }
    }

    #[must_use]
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = Some(region.into());
        self
    }

    #[must_use]
    pub fn with_account(mut self, aws_account_id: impl Into<String>) -> Self {
        self.aws_account_id = Some(aws_account_id.into());
        self
    }

    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target_resource = Some(target.into());
        self
    }

    #[must_use]
    pub fn with_page(mut self, page: u32) -> Self {
        self.page = Some(page);
        self
    }

    #[must_use]
    pub fn matches(
        &self,
        operation: &str,
        region: &str,
        aws_account_id: &str,
        target: &str,
        page: Option<u32>,
    ) -> bool {
        if self.operation != "*" && self.operation != operation {
            return false;
        }
        if let Some(ref r) = self.region {
            if r != region {
                return false;
            }
        }
        if let Some(ref a) = self.aws_account_id {
            if a != aws_account_id {
                return false;
            }
        }
        if let Some(ref t) = self.target_resource {
            if t != target {
                return false;
            }
        }
        if let Some(p) = self.page {
            if page != Some(p) {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct ScriptedFault {
    pub target: FaultTarget,
    pub fault: SimFault,
}

#[derive(Clone, Debug)]
pub struct OutageWindow {
    pub service: Option<String>,
    pub region: Option<String>,
    pub until: DateTime<Utc>,
}

impl OutageWindow {
    #[must_use]
    pub fn is_active(&self, now: DateTime<Utc>, service: &str, region: &str) -> bool {
        if now >= self.until {
            return false;
        }
        if let Some(ref s) = self.service {
            if s != service {
                return false;
            }
        }
        if let Some(ref r) = self.region {
            if r != region {
                return false;
            }
        }
        true
    }
}

#[derive(Default, Debug)]
pub struct FaultQueue {
    pub queue: VecDeque<ScriptedFault>,
    pub outages: Vec<OutageWindow>,
}

impl FaultQueue {
    pub fn push(&mut self, target: FaultTarget, fault: SimFault) {
        self.queue.push_back(ScriptedFault { target, fault });
    }

    pub fn pop_pre_commit(
        &mut self,
        operation: &str,
        region: &str,
        aws_account_id: &str,
        target: &str,
        page: Option<u32>,
    ) -> Option<SimFault> {
        let idx = self.queue.iter().position(|item| {
            !item.fault.is_post_commit()
                && item
                    .target
                    .matches(operation, region, aws_account_id, target, page)
        })?;
        self.queue.remove(idx).map(|s| s.fault)
    }

    pub fn pop_post_commit(
        &mut self,
        operation: &str,
        region: &str,
        aws_account_id: &str,
        target: &str,
        page: Option<u32>,
    ) -> Option<SimFault> {
        let idx = self.queue.iter().position(|item| {
            item.fault.is_post_commit()
                && item
                    .target
                    .matches(operation, region, aws_account_id, target, page)
        })?;
        self.queue.remove(idx).map(|s| s.fault)
    }

    pub fn active_outage(&mut self, now: DateTime<Utc>, service: &str, region: &str) -> bool {
        self.outages.retain(|o| now < o.until);
        self.outages
            .iter()
            .any(|o| o.is_active(now, service, region))
    }
}
