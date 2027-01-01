use super::config::ConcurrencyBudgetConfig;
use cp_core::{AccountId, CoreError, ErrorCode, JobPriorityLane};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::oneshot;

const MAX_SCOPED_BUCKETS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkLane {
    ProtectionPriority = 0,
    Interactive = 1,
    BackgroundCollection = 2,
}

impl WorkLane {
    pub const ALL: [Self; 3] = [
        Self::ProtectionPriority,
        Self::Interactive,
        Self::BackgroundCollection,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectionPriority => "protection_priority",
            Self::Interactive => "interactive",
            Self::BackgroundCollection => "background_collection",
        }
    }
}

impl From<JobPriorityLane> for WorkLane {
    fn from(lane: JobPriorityLane) -> Self {
        match lane {
            JobPriorityLane::ProtectionCritical => Self::ProtectionPriority,
            JobPriorityLane::Interactive | JobPriorityLane::Scheduled => Self::Interactive,
            JobPriorityLane::BackgroundCollect => Self::BackgroundCollection,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetScope<'a> {
    pub account_id: Option<&'a str>,
    pub region: Option<&'a str>,
}

impl<'a> BudgetScope<'a> {
    #[must_use]
    pub const fn global() -> Self {
        Self {
            account_id: None,
            region: None,
        }
    }

    #[must_use]
    pub const fn account(account_id: &'a str) -> Self {
        Self {
            account_id: Some(account_id),
            region: None,
        }
    }

    #[must_use]
    pub const fn account_region(account_id: &'a str, region: &'a str) -> Self {
        Self {
            account_id: Some(account_id),
            region: Some(region),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BudgetError {
    Overloaded { scope: &'static str, lane: WorkLane },
    Timeout { scope: &'static str, lane: WorkLane },
    InvalidScope(&'static str),
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overloaded { scope, lane } => {
                write!(
                    f,
                    "concurrency budget overloaded at scope '{scope}' for lane '{}'",
                    lane.as_str()
                )
            }
            Self::Timeout { scope, lane } => {
                write!(
                    f,
                    "timed out waiting for concurrency budget at scope '{scope}' for lane '{}'",
                    lane.as_str()
                )
            }
            Self::InvalidScope(msg) => write!(f, "invalid budget scope: {msg}"),
        }
    }
}

impl std::error::Error for BudgetError {}

impl From<BudgetError> for CoreError {
    fn from(err: BudgetError) -> Self {
        match err {
            BudgetError::Overloaded { .. } | BudgetError::Timeout { .. } => {
                CoreError::new(ErrorCode::RateLimited, err.to_string())
            }
            BudgetError::InvalidScope(_) => {
                CoreError::new(ErrorCode::ValidationError, err.to_string())
            }
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct LaneBudgetStats {
    pub active: usize,
    pub queued: usize,
    pub acquired_total: u64,
    pub rejected_total: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct BudgetSnapshot {
    pub protection_priority: LaneBudgetStats,
    pub interactive: LaneBudgetStats,
    pub background_collection: LaneBudgetStats,
    pub protection_preemptions_total: u64,
    pub tracked_accounts: usize,
    pub tracked_account_regions: usize,
}

impl BudgetSnapshot {
    #[must_use]
    pub fn lane_stats(&self, lane: WorkLane) -> &LaneBudgetStats {
        match lane {
            WorkLane::ProtectionPriority => &self.protection_priority,
            WorkLane::Interactive => &self.interactive,
            WorkLane::BackgroundCollection => &self.background_collection,
        }
    }
}

#[derive(Debug)]
struct PrioritySemInner {
    available: usize,
    max_permits: usize,
    max_waiters: usize,
    high: VecDeque<oneshot::Sender<()>>,
    medium: VecDeque<oneshot::Sender<()>>,
    low: VecDeque<oneshot::Sender<()>>,
}

impl PrioritySemInner {
    fn purge_closed(&mut self) {
        self.high.retain(|tx| !tx.is_closed());
        self.medium.retain(|tx| !tx.is_closed());
        self.low.retain(|tx| !tx.is_closed());
    }

    fn total_waiters(&self) -> usize {
        self.high.len() + self.medium.len() + self.low.len()
    }

    fn has_higher_priority_waiters(&self, lane: WorkLane) -> bool {
        match lane {
            WorkLane::ProtectionPriority => !self.high.is_empty(),
            WorkLane::Interactive => !self.high.is_empty() || !self.medium.is_empty(),
            WorkLane::BackgroundCollection => {
                !self.high.is_empty() || !self.medium.is_empty() || !self.low.is_empty()
            }
        }
    }
}

#[derive(Debug)]
pub struct PrioritySemaphore {
    scope_name: &'static str,
    inner: Mutex<PrioritySemInner>,
    in_use: AtomicUsize,
    preemptions_total: AtomicU64,
}

impl PrioritySemaphore {
    #[must_use]
    pub fn new(scope_name: &'static str, max_permits: usize, max_waiters: usize) -> Arc<Self> {
        Arc::new(Self {
            scope_name,
            inner: Mutex::new(PrioritySemInner {
                available: max_permits,
                max_permits,
                max_waiters,
                high: VecDeque::new(),
                medium: VecDeque::new(),
                low: VecDeque::new(),
            }),
            in_use: AtomicUsize::new(0),
            preemptions_total: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn in_use(&self) -> usize {
        self.in_use.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn queued(&self) -> usize {
        let mut guard = self
            .inner
            .lock()
            .expect("priority semaphore mutex poisoned");
        guard.purge_closed();
        guard.total_waiters()
    }

    #[must_use]
    pub fn max_permits(&self) -> usize {
        self.inner
            .lock()
            .expect("priority semaphore mutex poisoned")
            .max_permits
    }

    #[must_use]
    pub fn preemptions_total(&self) -> u64 {
        self.preemptions_total.load(Ordering::Relaxed)
    }

    pub fn try_acquire(self: &Arc<Self>, lane: WorkLane) -> Result<PriorityPermit, BudgetError> {
        let mut guard = self
            .inner
            .lock()
            .expect("priority semaphore mutex poisoned");
        guard.purge_closed();
        if guard.available > 0 && !guard.has_higher_priority_waiters(lane) {
            guard.available -= 1;
            self.in_use.fetch_add(1, Ordering::Relaxed);
            Ok(PriorityPermit {
                sem: Arc::clone(self),
            })
        } else {
            Err(BudgetError::Overloaded {
                scope: self.scope_name,
                lane,
            })
        }
    }

    pub async fn acquire_timeout(
        self: &Arc<Self>,
        lane: WorkLane,
        timeout: Duration,
    ) -> Result<PriorityPermit, BudgetError> {
        let rx = {
            let mut guard = self
                .inner
                .lock()
                .expect("priority semaphore mutex poisoned");
            guard.purge_closed();
            if guard.available > 0 && !guard.has_higher_priority_waiters(lane) {
                guard.available -= 1;
                self.in_use.fetch_add(1, Ordering::Relaxed);
                return Ok(PriorityPermit {
                    sem: Arc::clone(self),
                });
            }
            if guard.total_waiters() >= guard.max_waiters {
                return Err(BudgetError::Overloaded {
                    scope: self.scope_name,
                    lane,
                });
            }
            let (tx, rx) = oneshot::channel();
            match lane {
                WorkLane::ProtectionPriority => guard.high.push_back(tx),
                WorkLane::Interactive => guard.medium.push_back(tx),
                WorkLane::BackgroundCollection => guard.low.push_back(tx),
            }
            rx
        };

        let mut acquire_guard = AcquireGuard {
            sem: self,
            rx: Some(rx),
            acquired: false,
        };

        let fut = acquire_guard
            .rx
            .as_mut()
            .expect("receiver present before await");

        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(())) => {
                acquire_guard.acquired = true;
                Ok(PriorityPermit {
                    sem: Arc::clone(self),
                })
            }
            Ok(Err(_)) | Err(_) => Err(BudgetError::Timeout {
                scope: self.scope_name,
                lane,
            }),
        }
    }

    fn release_permit(&self) {
        let mut guard = self
            .inner
            .lock()
            .expect("priority semaphore mutex poisoned");
        loop {
            if let Some(tx) = guard.high.pop_front() {
                let preempted = !guard.medium.is_empty() || !guard.low.is_empty();
                if tx.send(()).is_ok() {
                    if preempted {
                        self.preemptions_total.fetch_add(1, Ordering::Relaxed);
                    }
                    return;
                }
                continue;
            }
            if let Some(tx) = guard.medium.pop_front() {
                if tx.send(()).is_ok() {
                    return;
                }
                continue;
            }
            if let Some(tx) = guard.low.pop_front() {
                if tx.send(()).is_ok() {
                    return;
                }
                continue;
            }
            guard.available = (guard.available + 1).min(guard.max_permits);
            self.in_use.fetch_sub(1, Ordering::Relaxed);
            return;
        }
    }
}

struct AcquireGuard<'a> {
    sem: &'a PrioritySemaphore,
    rx: Option<oneshot::Receiver<()>>,
    acquired: bool,
}

impl Drop for AcquireGuard<'_> {
    fn drop(&mut self) {
        if !self.acquired {
            if let Some(mut rx) = self.rx.take() {
                rx.close();
                if rx.try_recv().is_ok() {
                    self.sem.release_permit();
                }
            }
        }
    }
}

#[derive(Debug)]
pub struct PriorityPermit {
    sem: Arc<PrioritySemaphore>,
}

impl Drop for PriorityPermit {
    fn drop(&mut self) {
        self.sem.release_permit();
    }
}

#[derive(Debug, Default)]
struct LaneMetrics {
    active: AtomicUsize,
    queued: AtomicUsize,
    acquired_total: AtomicU64,
    rejected_total: AtomicU64,
}

impl LaneMetrics {
    fn snapshot(&self) -> LaneBudgetStats {
        LaneBudgetStats {
            active: self.active.load(Ordering::Relaxed),
            queued: self.queued.load(Ordering::Relaxed),
            acquired_total: self.acquired_total.load(Ordering::Relaxed),
            rejected_total: self.rejected_total.load(Ordering::Relaxed),
        }
    }
}

struct QueuedGuard<'a>(&'a AtomicUsize);

impl<'a> QueuedGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for QueuedGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub struct BudgetPermit {
    lane: WorkLane,
    _global_permit: PriorityPermit,
    _account_permit: Option<PriorityPermit>,
    _region_permit: Option<PriorityPermit>,
    budgets: Arc<ConcurrencyBudgets>,
}

impl BudgetPermit {
    #[must_use]
    pub const fn lane(&self) -> WorkLane {
        self.lane
    }
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        self.budgets
            .lane_metrics(self.lane)
            .active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub struct ConcurrencyBudgets {
    config: ConcurrencyBudgetConfig,
    protection_global: Arc<PrioritySemaphore>,
    interactive_global: Arc<PrioritySemaphore>,
    background_global: Arc<PrioritySemaphore>,
    per_account: RwLock<HashMap<String, Arc<PrioritySemaphore>>>,
    per_account_region: RwLock<HashMap<(String, String), Arc<PrioritySemaphore>>>,
    lane_metrics: [LaneMetrics; 3],
}

impl ConcurrencyBudgets {
    #[must_use]
    pub fn new(config: ConcurrencyBudgetConfig) -> Arc<Self> {
        let protection_global = PrioritySemaphore::new(
            "global_protection",
            config.protection_priority_limit,
            config.max_waiters_per_lane,
        );
        let interactive_global = PrioritySemaphore::new(
            "global_interactive",
            config.interactive_limit,
            config.max_waiters_per_lane,
        );
        let background_global = PrioritySemaphore::new(
            "global_background",
            config.background_collection_limit,
            config.max_waiters_per_lane,
        );
        Arc::new(Self {
            config,
            protection_global,
            interactive_global,
            background_global,
            per_account: RwLock::new(HashMap::new()),
            per_account_region: RwLock::new(HashMap::new()),
            lane_metrics: [
                LaneMetrics::default(),
                LaneMetrics::default(),
                LaneMetrics::default(),
            ],
        })
    }

    #[must_use]
    pub fn config(&self) -> &ConcurrencyBudgetConfig {
        &self.config
    }

    fn global_sem(&self, lane: WorkLane) -> &Arc<PrioritySemaphore> {
        match lane {
            WorkLane::ProtectionPriority => &self.protection_global,
            WorkLane::Interactive => &self.interactive_global,
            WorkLane::BackgroundCollection => &self.background_global,
        }
    }

    fn lane_metrics(&self, lane: WorkLane) -> &LaneMetrics {
        &self.lane_metrics[lane as usize]
    }

    fn get_or_create_account_sem(&self, account_id: &str) -> Arc<PrioritySemaphore> {
        {
            let map = self
                .per_account
                .read()
                .expect("per_account rwlock poisoned");
            if let Some(existing) = map.get(account_id) {
                return Arc::clone(existing);
            }
        }
        let mut map = self
            .per_account
            .write()
            .expect("per_account rwlock poisoned");
        if let Some(existing) = map.get(account_id) {
            return Arc::clone(existing);
        }
        if map.len() >= MAX_SCOPED_BUCKETS {
            map.retain(|_, sem| {
                !(sem.in_use() == 0 && sem.queued() == 0 && Arc::strong_count(sem) == 1)
            });
        }
        let created = PrioritySemaphore::new(
            "per_account",
            self.config.per_account_limit,
            self.config.max_waiters_per_lane,
        );
        map.insert(account_id.to_string(), Arc::clone(&created));
        created
    }

    fn get_or_create_region_sem(&self, account_id: &str, region: &str) -> Arc<PrioritySemaphore> {
        let key = (account_id.to_string(), region.to_string());
        {
            let map = self
                .per_account_region
                .read()
                .expect("per_account_region rwlock poisoned");
            if let Some(existing) = map.get(&key) {
                return Arc::clone(existing);
            }
        }
        let mut map = self
            .per_account_region
            .write()
            .expect("per_account_region rwlock poisoned");
        if let Some(existing) = map.get(&key) {
            return Arc::clone(existing);
        }
        if map.len() >= MAX_SCOPED_BUCKETS {
            map.retain(|_, sem| {
                !(sem.in_use() == 0 && sem.queued() == 0 && Arc::strong_count(sem) == 1)
            });
        }
        let created = PrioritySemaphore::new(
            "per_account_region",
            self.config.per_account_region_limit,
            self.config.max_waiters_per_lane,
        );
        map.insert(key, Arc::clone(&created));
        created
    }

    pub fn try_acquire(
        self: &Arc<Self>,
        lane: WorkLane,
        scope: BudgetScope<'_>,
    ) -> Result<BudgetPermit, BudgetError> {
        if scope.region.is_some() && scope.account_id.is_none() {
            self.lane_metrics(lane)
                .rejected_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(BudgetError::InvalidScope(
                "region scope requires account_id",
            ));
        }

        let global_permit = match self.global_sem(lane).try_acquire(lane) {
            Ok(p) => p,
            Err(e) => {
                self.lane_metrics(lane)
                    .rejected_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };

        let account_permit = if let Some(account_id) = scope.account_id {
            let sem = self.get_or_create_account_sem(account_id);
            match sem.try_acquire(lane) {
                Ok(p) => Some(p),
                Err(e) => {
                    self.lane_metrics(lane)
                        .rejected_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(e);
                }
            }
        } else {
            None
        };

        let region_permit =
            if let (Some(account_id), Some(region)) = (scope.account_id, scope.region) {
                let sem = self.get_or_create_region_sem(account_id, region);
                match sem.try_acquire(lane) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        self.lane_metrics(lane)
                            .rejected_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(e);
                    }
                }
            } else {
                None
            };

        let lm = self.lane_metrics(lane);
        lm.active.fetch_add(1, Ordering::Relaxed);
        lm.acquired_total.fetch_add(1, Ordering::Relaxed);

        Ok(BudgetPermit {
            lane,
            _global_permit: global_permit,
            _account_permit: account_permit,
            _region_permit: region_permit,
            budgets: Arc::clone(self),
        })
    }

    pub async fn acquire(
        self: &Arc<Self>,
        lane: WorkLane,
        scope: BudgetScope<'_>,
    ) -> Result<BudgetPermit, BudgetError> {
        self.acquire_with_timeout(lane, scope, self.config.acquire_timeout)
            .await
    }

    pub async fn acquire_for_job_lane(
        self: &Arc<Self>,
        job_lane: JobPriorityLane,
        account_id: Option<&AccountId>,
        region: Option<&str>,
    ) -> Result<BudgetPermit, BudgetError> {
        let account_str = account_id.map(ToString::to_string);
        let scope = BudgetScope {
            account_id: account_str.as_deref(),
            region,
        };
        self.acquire(WorkLane::from(job_lane), scope).await
    }

    pub async fn acquire_with_timeout(
        self: &Arc<Self>,
        lane: WorkLane,
        scope: BudgetScope<'_>,
        timeout: Duration,
    ) -> Result<BudgetPermit, BudgetError> {
        if scope.region.is_some() && scope.account_id.is_none() {
            self.lane_metrics(lane)
                .rejected_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(BudgetError::InvalidScope(
                "region scope requires account_id",
            ));
        }

        let lm = self.lane_metrics(lane);
        let _queued_guard = QueuedGuard::enter(&lm.queued);
        let deadline = tokio::time::Instant::now() + timeout;

        let global_permit = match self.global_sem(lane).acquire_timeout(lane, timeout).await {
            Ok(p) => p,
            Err(e) => {
                lm.rejected_total.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };

        let account_permit = if let Some(account_id) = scope.account_id {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                lm.rejected_total.fetch_add(1, Ordering::Relaxed);
                return Err(BudgetError::Timeout {
                    scope: "per_account",
                    lane,
                });
            }
            let sem = self.get_or_create_account_sem(account_id);
            match sem.acquire_timeout(lane, remaining).await {
                Ok(p) => Some(p),
                Err(e) => {
                    lm.rejected_total.fetch_add(1, Ordering::Relaxed);
                    return Err(e);
                }
            }
        } else {
            None
        };

        let region_permit =
            if let (Some(account_id), Some(region)) = (scope.account_id, scope.region) {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    lm.rejected_total.fetch_add(1, Ordering::Relaxed);
                    return Err(BudgetError::Timeout {
                        scope: "per_account_region",
                        lane,
                    });
                }
                let sem = self.get_or_create_region_sem(account_id, region);
                match sem.acquire_timeout(lane, remaining).await {
                    Ok(p) => Some(p),
                    Err(e) => {
                        lm.rejected_total.fetch_add(1, Ordering::Relaxed);
                        return Err(e);
                    }
                }
            } else {
                None
            };

        drop(_queued_guard);
        lm.active.fetch_add(1, Ordering::Relaxed);
        lm.acquired_total.fetch_add(1, Ordering::Relaxed);

        Ok(BudgetPermit {
            lane,
            _global_permit: global_permit,
            _account_permit: account_permit,
            _region_permit: region_permit,
            budgets: Arc::clone(self),
        })
    }

    #[must_use]
    pub fn snapshot(&self) -> BudgetSnapshot {
        let mut preemptions = self.protection_global.preemptions_total()
            + self.interactive_global.preemptions_total()
            + self.background_global.preemptions_total();

        let tracked_accounts = {
            let map = self
                .per_account
                .read()
                .expect("per_account rwlock poisoned");
            for sem in map.values() {
                preemptions = preemptions.saturating_add(sem.preemptions_total());
            }
            map.len()
        };

        let tracked_account_regions = {
            let map = self
                .per_account_region
                .read()
                .expect("per_account_region rwlock poisoned");
            for sem in map.values() {
                preemptions = preemptions.saturating_add(sem.preemptions_total());
            }
            map.len()
        };

        BudgetSnapshot {
            protection_priority: self.lane_metrics(WorkLane::ProtectionPriority).snapshot(),
            interactive: self.lane_metrics(WorkLane::Interactive).snapshot(),
            background_collection: self.lane_metrics(WorkLane::BackgroundCollection).snapshot(),
            protection_preemptions_total: preemptions,
            tracked_accounts,
            tracked_account_regions,
        }
    }
}
