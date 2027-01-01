use super::budgets::{BudgetSnapshot, WorkLane};
use axum::http::{Method, StatusCode};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

const LATENCY_BUCKET_BOUNDS_MS: [u64; 7] = [5, 25, 100, 250, 500, 1000, 5000];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodClass {
    Get = 0,
    Post = 1,
    Put = 2,
    Patch = 3,
    Delete = 4,
    Other = 5,
}

impl MethodClass {
    #[must_use]
    pub fn from_method(method: &Method) -> Self {
        match *method {
            Method::GET | Method::HEAD => Self::Get,
            Method::POST => Self::Post,
            Method::PUT => Self::Put,
            Method::PATCH => Self::Patch,
            Method::DELETE => Self::Delete,
            _ => Self::Other,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Other => "OTHER",
        }
    }

    const ALL: [Self; 6] = [
        Self::Get,
        Self::Post,
        Self::Put,
        Self::Patch,
        Self::Delete,
        Self::Other,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusClass {
    S2xx = 0,
    S3xx = 1,
    S4xx = 2,
    S5xx = 3,
}

impl StatusClass {
    #[must_use]
    pub fn from_status(status: StatusCode) -> Self {
        let code = status.as_u16();
        if code < 300 {
            Self::S2xx
        } else if code < 400 {
            Self::S3xx
        } else if code < 500 {
            Self::S4xx
        } else {
            Self::S5xx
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S2xx => "2xx",
            Self::S3xx => "3xx",
            Self::S4xx => "4xx",
            Self::S5xx => "5xx",
        }
    }

    const ALL: [Self; 4] = [Self::S2xx, Self::S3xx, Self::S4xx, Self::S5xx];
}

#[derive(Clone, Debug)]
pub struct MetricsSnapshotContext {
    pub bootstrapped: bool,
    pub maintenance_mode: bool,
    pub uptime_seconds: u64,
    pub tasks_in_flight: usize,
    pub db_pool_size: u32,
    pub db_pool_idle: u32,
    pub budgets: BudgetSnapshot,
}

#[derive(Debug, Default)]
pub struct RuntimeMetrics {
    http_requests: [[AtomicU64; 4]; 6],
    http_in_flight: AtomicI64,
    http_errors_total: AtomicU64,
    http_duration_ms_sum: AtomicU64,
    http_duration_ms_count: AtomicU64,
    http_duration_buckets: [AtomicU64; 8],
    db_pool_acquire_wait_ms_total: AtomicU64,
    db_health_checks_total: AtomicU64,
    db_health_check_failures_total: AtomicU64,
    queue_depth: AtomicU64,
    oldest_job_age_seconds: AtomicU64,
    collector_coverage_ratio_bps: AtomicU64,
    cloud_throttled_total: AtomicU64,
    breaker_trips_total: AtomicU64,
    notification_failures_total: AtomicU64,
    last_backup_timestamp_seconds: AtomicI64,
}

impl RuntimeMetrics {
    #[must_use]
    pub fn new() -> Self {
        Self {
            collector_coverage_ratio_bps: AtomicU64::new(10_000),
            ..Self::default()
        }
    }

    pub fn inc_http_in_flight(&self) {
        self.http_in_flight.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_http_in_flight(&self) {
        self.http_in_flight.fetch_sub(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn http_in_flight(&self) -> i64 {
        self.http_in_flight.load(Ordering::Relaxed)
    }

    pub fn record_http_request(&self, method: &Method, status: StatusCode, duration: Duration) {
        let m = MethodClass::from_method(method);
        let s = StatusClass::from_status(status);
        self.http_requests[m as usize][s as usize].fetch_add(1, Ordering::Relaxed);
        if status.is_server_error() {
            self.http_errors_total.fetch_add(1, Ordering::Relaxed);
        }
        let ms = duration.as_millis().min(u128::from(u64::MAX)) as u64;
        self.http_duration_ms_sum.fetch_add(ms, Ordering::Relaxed);
        self.http_duration_ms_count.fetch_add(1, Ordering::Relaxed);
        for (idx, bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            if ms <= *bound {
                self.http_duration_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.http_duration_buckets[7].fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_db_health_check(&self, elapsed: Duration, ok: bool) {
        self.db_health_checks_total.fetch_add(1, Ordering::Relaxed);
        let ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        self.db_pool_acquire_wait_ms_total
            .fetch_add(ms, Ordering::Relaxed);
        if !ok {
            self.db_health_check_failures_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn set_queue_depth(&self, depth: u64) {
        self.queue_depth.store(depth, Ordering::Relaxed);
    }

    pub fn set_oldest_job_age_seconds(&self, age_seconds: u64) {
        self.oldest_job_age_seconds
            .store(age_seconds, Ordering::Relaxed);
    }

    pub fn set_collector_coverage_ratio(&self, ratio: f64) {
        let clamped = ratio.clamp(0.0, 1.0);
        let bps = (clamped * 10_000.0).round() as u64;
        self.collector_coverage_ratio_bps
            .store(bps, Ordering::Relaxed);
    }

    pub fn inc_cloud_throttled(&self) {
        self.cloud_throttled_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_breaker_trips(&self) {
        self.breaker_trips_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_notification_failures(&self) {
        self.notification_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_last_backup_timestamp_seconds(&self, ts: i64) {
        self.last_backup_timestamp_seconds
            .store(ts, Ordering::Relaxed);
    }

    #[must_use]
    pub fn render_prometheus(&self, ctx: &MetricsSnapshotContext) -> String {
        let mut out = String::with_capacity(4096);
        let rss_bytes = read_process_rss_bytes();
        let cpu_seconds = read_process_cpu_seconds();
        let db_active = ctx.db_pool_size.saturating_sub(ctx.db_pool_idle);

        let _ = writeln!(
            out,
            "# HELP cloudpilot_up Whether the CloudPilot runtime is up."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_up gauge");
        let _ = writeln!(out, "cloudpilot_up 1");

        let _ = writeln!(
            out,
            "# HELP cloudpilot_bootstrapped Whether initial admin bootstrap has completed."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_bootstrapped gauge");
        let _ = writeln!(
            out,
            "cloudpilot_bootstrapped {}",
            if ctx.bootstrapped { 1 } else { 0 }
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_maintenance_mode Whether maintenance mode is active."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_maintenance_mode gauge");
        let _ = writeln!(
            out,
            "cloudpilot_maintenance_mode {}",
            if ctx.maintenance_mode { 1 } else { 0 }
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_uptime_seconds Runtime uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_uptime_seconds gauge");
        let _ = writeln!(out, "cloudpilot_uptime_seconds {}", ctx.uptime_seconds);

        let _ = writeln!(
            out,
            "# HELP cloudpilot_process_rss_bytes Resident set size in bytes."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_process_rss_bytes gauge");
        let _ = writeln!(out, "cloudpilot_process_rss_bytes {rss_bytes}");

        let _ = writeln!(
            out,
            "# HELP cloudpilot_process_cpu_seconds_total Total user+system CPU time in seconds."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_process_cpu_seconds_total counter");
        let _ = writeln!(out, "cloudpilot_process_cpu_seconds_total {cpu_seconds:.6}");

        let _ = writeln!(
            out,
            "# HELP cloudpilot_http_requests_in_flight Currently executing HTTP requests."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_http_requests_in_flight gauge");
        let _ = writeln!(
            out,
            "cloudpilot_http_requests_in_flight {}",
            self.http_in_flight.load(Ordering::Relaxed).max(0)
        );

        let _ = writeln!(out, "# HELP cloudpilot_http_requests_total Bounded HTTP request counts by method and status class.");
        let _ = writeln!(out, "# TYPE cloudpilot_http_requests_total counter");
        for m in MethodClass::ALL {
            for s in StatusClass::ALL {
                let val = self.http_requests[m as usize][s as usize].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "cloudpilot_http_requests_total{{method=\"{}\",status_class=\"{}\"}} {}",
                    m.as_str(),
                    s.as_str(),
                    val
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP cloudpilot_http_request_errors_total Total HTTP 5xx error responses."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_http_request_errors_total counter");
        let _ = writeln!(
            out,
            "cloudpilot_http_request_errors_total {}",
            self.http_errors_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(out, "# HELP cloudpilot_http_request_duration_ms HTTP request latency histogram in milliseconds.");
        let _ = writeln!(out, "# TYPE cloudpilot_http_request_duration_ms histogram");
        for (idx, bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            let _ = writeln!(
                out,
                "cloudpilot_http_request_duration_ms_bucket{{le=\"{bound}\"}} {}",
                self.http_duration_buckets[idx].load(Ordering::Relaxed)
            );
        }
        let _ = writeln!(
            out,
            "cloudpilot_http_request_duration_ms_bucket{{le=\"+Inf\"}} {}",
            self.http_duration_buckets[7].load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "cloudpilot_http_request_duration_ms_sum {}",
            self.http_duration_ms_sum.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "cloudpilot_http_request_duration_ms_count {}",
            self.http_duration_ms_count.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_db_pool_connections_size Current DB pool size."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_db_pool_connections_size gauge");
        let _ = writeln!(
            out,
            "cloudpilot_db_pool_connections_size {}",
            ctx.db_pool_size
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_db_pool_connections_idle Idle DB pool connections."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_db_pool_connections_idle gauge");
        let _ = writeln!(
            out,
            "cloudpilot_db_pool_connections_idle {}",
            ctx.db_pool_idle
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_db_pool_connections_active Active DB pool connections."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_db_pool_connections_active gauge");
        let _ = writeln!(out, "cloudpilot_db_pool_connections_active {db_active}");

        let _ = writeln!(out, "# HELP cloudpilot_db_pool_acquire_wait_ms_total Cumulative DB health/acquire wait time in ms.");
        let _ = writeln!(
            out,
            "# TYPE cloudpilot_db_pool_acquire_wait_ms_total counter"
        );
        let _ = writeln!(
            out,
            "cloudpilot_db_pool_acquire_wait_ms_total {}",
            self.db_pool_acquire_wait_ms_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_db_health_check_failures_total DB readiness check failures."
        );
        let _ = writeln!(
            out,
            "# TYPE cloudpilot_db_health_check_failures_total counter"
        );
        let _ = writeln!(
            out,
            "cloudpilot_db_health_check_failures_total {}",
            self.db_health_check_failures_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_tasks_in_flight In-flight tracked background tasks."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_tasks_in_flight gauge");
        let _ = writeln!(out, "cloudpilot_tasks_in_flight {}", ctx.tasks_in_flight);

        let _ = writeln!(
            out,
            "# HELP cloudpilot_budget_active Active concurrency budget permits by lane."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_budget_active gauge");
        let _ = writeln!(
            out,
            "# HELP cloudpilot_budget_queued Queued concurrency budget waiters by lane."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_budget_queued gauge");
        let _ = writeln!(
            out,
            "# HELP cloudpilot_budget_acquired_total Acquired concurrency budget permits by lane."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_budget_acquired_total counter");
        let _ = writeln!(out, "# HELP cloudpilot_budget_rejected_total Rejected concurrency budget acquisitions by lane.");
        let _ = writeln!(out, "# TYPE cloudpilot_budget_rejected_total counter");

        for lane in WorkLane::ALL {
            let stats = ctx.budgets.lane_stats(lane);
            let label = lane.as_str();
            let _ = writeln!(
                out,
                "cloudpilot_budget_active{{lane=\"{label}\"}} {}",
                stats.active
            );
            let _ = writeln!(
                out,
                "cloudpilot_budget_queued{{lane=\"{label}\"}} {}",
                stats.queued
            );
            let _ = writeln!(
                out,
                "cloudpilot_budget_acquired_total{{lane=\"{label}\"}} {}",
                stats.acquired_total
            );
            let _ = writeln!(
                out,
                "cloudpilot_budget_rejected_total{{lane=\"{label}\"}} {}",
                stats.rejected_total
            );
        }

        let _ = writeln!(out, "# HELP cloudpilot_budget_protection_preemptions_total Protection lane preemptions over lower-priority waiters.");
        let _ = writeln!(
            out,
            "# TYPE cloudpilot_budget_protection_preemptions_total counter"
        );
        let _ = writeln!(
            out,
            "cloudpilot_budget_protection_preemptions_total {}",
            ctx.budgets.protection_preemptions_total
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_queue_depth Current pending job queue depth."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_queue_depth gauge");
        let _ = writeln!(
            out,
            "cloudpilot_queue_depth {}",
            self.queue_depth.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_oldest_job_age_seconds Age of oldest pending job in seconds."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_oldest_job_age_seconds gauge");
        let _ = writeln!(
            out,
            "cloudpilot_oldest_job_age_seconds {}",
            self.oldest_job_age_seconds.load(Ordering::Relaxed)
        );

        let coverage =
            f64::from(self.collector_coverage_ratio_bps.load(Ordering::Relaxed) as u32) / 10_000.0;
        let _ = writeln!(
            out,
            "# HELP cloudpilot_collector_coverage_ratio Metric collector coverage ratio [0,1]."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_collector_coverage_ratio gauge");
        let _ = writeln!(out, "cloudpilot_collector_coverage_ratio {coverage:.4}");

        let _ = writeln!(
            out,
            "# HELP cloudpilot_cloud_throttled_total Cloud API throttling events."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_cloud_throttled_total counter");
        let _ = writeln!(
            out,
            "cloudpilot_cloud_throttled_total {}",
            self.cloud_throttled_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_breaker_trips_total Traffic breaker trip count."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_breaker_trips_total counter");
        let _ = writeln!(
            out,
            "cloudpilot_breaker_trips_total {}",
            self.breaker_trips_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_notification_failures_total Failed notification deliveries."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_notification_failures_total counter");
        let _ = writeln!(
            out,
            "cloudpilot_notification_failures_total {}",
            self.notification_failures_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(out, "# HELP cloudpilot_last_backup_timestamp_seconds Unix timestamp of last successful backup.");
        let _ = writeln!(out, "# TYPE cloudpilot_last_backup_timestamp_seconds gauge");
        let _ = writeln!(
            out,
            "cloudpilot_last_backup_timestamp_seconds {}",
            self.last_backup_timestamp_seconds.load(Ordering::Relaxed)
        );

        out
    }

    #[must_use]
    pub fn render_json(&self, ctx: &MetricsSnapshotContext) -> Value {
        let rss_bytes = read_process_rss_bytes();
        let cpu_seconds = read_process_cpu_seconds();
        let db_active = ctx.db_pool_size.saturating_sub(ctx.db_pool_idle);
        let req_count = self.http_duration_ms_count.load(Ordering::Relaxed);
        let req_sum = self.http_duration_ms_sum.load(Ordering::Relaxed);
        let err_count = self.http_errors_total.load(Ordering::Relaxed);
        let coverage =
            f64::from(self.collector_coverage_ratio_bps.load(Ordering::Relaxed) as u32) / 10_000.0;

        let mut by_status = serde_json::Map::new();
        for s in StatusClass::ALL {
            let total: u64 = MethodClass::ALL
                .iter()
                .map(|m| self.http_requests[*m as usize][s as usize].load(Ordering::Relaxed))
                .sum();
            by_status.insert(s.as_str().to_string(), json!(total));
        }

        json!({
            "up": true,
            "bootstrapped": ctx.bootstrapped,
            "maintenance_mode": ctx.maintenance_mode,
            "uptime_seconds": ctx.uptime_seconds,
            "process": {
                "rss_bytes": rss_bytes,
                "cpu_seconds_total": cpu_seconds,
            },
            "http": {
                "in_flight": self.http_in_flight.load(Ordering::Relaxed).max(0),
                "requests_total": req_count,
                "errors_total": err_count,
                "duration_ms_sum": req_sum,
                "by_status_class": by_status,
            },
            "db_pool": {
                "size": ctx.db_pool_size,
                "idle": ctx.db_pool_idle,
                "active": db_active,
                "acquire_wait_ms_total": self.db_pool_acquire_wait_ms_total.load(Ordering::Relaxed),
                "health_checks_total": self.db_health_checks_total.load(Ordering::Relaxed),
                "health_check_failures_total": self.db_health_check_failures_total.load(Ordering::Relaxed),
            },
            "tasks": {
                "in_flight": ctx.tasks_in_flight,
                "queue_depth": self.queue_depth.load(Ordering::Relaxed),
                "oldest_job_age_seconds": self.oldest_job_age_seconds.load(Ordering::Relaxed),
            },
            "budgets": {
                "interactive": ctx.budgets.lane_stats(WorkLane::Interactive),
                "background_collection": ctx.budgets.lane_stats(WorkLane::BackgroundCollection),
                "protection_priority": ctx.budgets.lane_stats(WorkLane::ProtectionPriority),
                "protection_preemptions_total": ctx.budgets.protection_preemptions_total,
                "tracked_accounts": ctx.budgets.tracked_accounts,
                "tracked_account_regions": ctx.budgets.tracked_account_regions,
            },
            "operations": {
                "collector_coverage_ratio": coverage,
                "cloud_throttled_total": self.cloud_throttled_total.load(Ordering::Relaxed),
                "breaker_trips_total": self.breaker_trips_total.load(Ordering::Relaxed),
                "notification_failures_total": self.notification_failures_total.load(Ordering::Relaxed),
                "last_backup_timestamp_seconds": self.last_backup_timestamp_seconds.load(Ordering::Relaxed),
            }
        })
    }
}

#[cfg(target_os = "linux")]
fn read_process_rss_bytes() -> u64 {
    let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let Some(resident_pages) = statm
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return 0;
    };
    resident_pages.saturating_mul(4096)
}

#[cfg(not(target_os = "linux"))]
fn read_process_rss_bytes() -> u64 {
    0
}

#[cfg(target_os = "linux")]
fn read_process_cpu_seconds() -> f64 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0.0;
    };
    let Some(rparen) = stat.rfind(')') else {
        return 0.0;
    };
    let rest = &stat[rparen + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After ')': field[0] is state (field #3), utime is #14 (index 11), stime is #15 (index 12)
    let utime = fields
        .get(11)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    // Standard Linux USER_HZ = 100
    (utime.saturating_add(stime)) as f64 / 100.0
}

#[cfg(not(target_os = "linux"))]
fn read_process_cpu_seconds() -> f64 {
    0.0
}
