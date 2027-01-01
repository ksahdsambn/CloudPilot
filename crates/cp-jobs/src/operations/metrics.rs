//! Task C09 (`OPS-02`, `PERF-01`): Bounded operational metrics registry,
//! PostgreSQL operational gauge sampling, and Prometheus/JSON exporters.

use cp_core::{AuthPrincipal, CoreResult};
use cp_db::repos::c09::{C09Repo, DbOperationalGauges};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

const LATENCY_BUCKET_BOUNDS_MS: [u64; 7] = [10, 50, 100, 250, 500, 1000, 5000];

/// Snapshot context supplied by HTTP/runtime caller when rendering metrics.
#[derive(Clone, Debug, Default)]
pub struct OpsMetricsContext {
    pub bootstrapped: bool,
    pub maintenance_mode: bool,
    pub uptime_seconds: u64,
    pub db_pool_size: u32,
    pub db_pool_idle: u32,
}

/// Bounded, lock-free operational metrics registry (`OPS-02`).
/// Zero unbounded label cardinality (`user_id`, `instance_id`, `request_id` are never used as metric labels).
#[derive(Debug)]
pub struct OperationalMetrics {
    http_requests_2xx: AtomicU64,
    http_requests_4xx: AtomicU64,
    http_requests_5xx: AtomicU64,
    http_errors_total: AtomicU64,
    http_duration_ms_count: AtomicU64,
    http_duration_ms_sum: AtomicU64,
    http_latency_buckets: [AtomicU64; 8],
    db_pool_acquire_wait_ms_total: AtomicU64,
    queue_depth: AtomicI64,
    oldest_job_age_seconds: AtomicI64,
    collector_coverage_bps: AtomicU64,
    cloud_throttled_total: AtomicU64,
    breaker_trips_total: AtomicU64,
    notification_failures_total: AtomicU64,
    last_backup_timestamp_seconds: AtomicI64,
}

impl Default for OperationalMetrics {
    fn default() -> Self {
        Self {
            http_requests_2xx: AtomicU64::new(0),
            http_requests_4xx: AtomicU64::new(0),
            http_requests_5xx: AtomicU64::new(0),
            http_errors_total: AtomicU64::new(0),
            http_duration_ms_count: AtomicU64::new(0),
            http_duration_ms_sum: AtomicU64::new(0),
            http_latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            db_pool_acquire_wait_ms_total: AtomicU64::new(0),
            queue_depth: AtomicI64::new(0),
            oldest_job_age_seconds: AtomicI64::new(0),
            collector_coverage_bps: AtomicU64::new(10_000),
            cloud_throttled_total: AtomicU64::new(0),
            breaker_trips_total: AtomicU64::new(0),
            notification_failures_total: AtomicU64::new(0),
            last_backup_timestamp_seconds: AtomicI64::new(0),
        }
    }
}

impl OperationalMetrics {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_http_request(&self, status_code: u16, elapsed: Duration) {
        if status_code >= 500 {
            self.http_requests_5xx.fetch_add(1, Ordering::Relaxed);
            self.http_errors_total.fetch_add(1, Ordering::Relaxed);
        } else if status_code >= 400 {
            self.http_requests_4xx.fetch_add(1, Ordering::Relaxed);
        } else {
            self.http_requests_2xx.fetch_add(1, Ordering::Relaxed);
        }

        let ms = elapsed.as_millis() as u64;
        self.http_duration_ms_count.fetch_add(1, Ordering::Relaxed);
        self.http_duration_ms_sum.fetch_add(ms, Ordering::Relaxed);

        for (idx, &bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            if ms <= bound {
                self.http_latency_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.http_latency_buckets[7].fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_db_pool_acquire_wait(&self, elapsed: Duration) {
        self.db_pool_acquire_wait_ms_total
            .fetch_add(elapsed.as_millis() as u64, Ordering::Relaxed);
    }

    pub fn inc_cloud_throttled(&self) {
        self.cloud_throttled_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_breaker_trip(&self) {
        self.breaker_trips_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_notification_failure(&self) {
        self.notification_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_last_backup_timestamp(&self, ts_seconds: i64) {
        self.last_backup_timestamp_seconds
            .store(ts_seconds.max(0), Ordering::Relaxed);
    }

    pub fn apply_db_gauges(&self, gauges: &DbOperationalGauges) {
        self.queue_depth
            .store(gauges.queue_depth.max(0), Ordering::Relaxed);
        self.oldest_job_age_seconds
            .store(gauges.oldest_job_age_seconds.max(0), Ordering::Relaxed);
        let bps = (gauges.collector_coverage_ratio.clamp(0.0, 1.0) * 10_000.0).round() as u64;
        self.collector_coverage_bps.store(bps, Ordering::Relaxed);

        // Use max with live counters so monotonically sampled DB counts and in-process increments stay consistent.
        fetch_max_u64(
            &self.cloud_throttled_total,
            gauges.cloud_throttled_total.max(0) as u64,
        );
        fetch_max_u64(
            &self.breaker_trips_total,
            gauges.breaker_trips_total.max(0) as u64,
        );
        fetch_max_u64(
            &self.notification_failures_total,
            gauges.notification_failures_total.max(0) as u64,
        );
        if gauges.last_backup_timestamp_seconds > 0 {
            self.last_backup_timestamp_seconds
                .store(gauges.last_backup_timestamp_seconds, Ordering::Relaxed);
        }
    }

    pub async fn sample_from_repo(
        &self,
        repo: &C09Repo,
        principal: Option<&AuthPrincipal>,
    ) -> CoreResult<DbOperationalGauges> {
        let gauges = repo.sample_operational_gauges(principal).await?;
        self.apply_db_gauges(&gauges);
        Ok(gauges)
    }

    #[must_use]
    pub fn render_prometheus(&self, ctx: &OpsMetricsContext) -> String {
        let mut out = String::with_capacity(2048);
        let rss_bytes = read_process_rss_bytes();
        let cpu_seconds = read_process_cpu_seconds();
        let db_active = ctx.db_pool_size.saturating_sub(ctx.db_pool_idle);
        let coverage =
            f64::from(self.collector_coverage_bps.load(Ordering::Relaxed) as u32) / 10_000.0;

        let _ = writeln!(
            out,
            "# HELP cloudpilot_uptime_seconds Process uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_uptime_seconds gauge");
        let _ = writeln!(out, "cloudpilot_uptime_seconds {}", ctx.uptime_seconds);

        let _ = writeln!(
            out,
            "# HELP cloudpilot_maintenance_mode Whether maintenance mode is active."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_maintenance_mode gauge");
        let _ = writeln!(
            out,
            "cloudpilot_maintenance_mode {}",
            u8::from(ctx.maintenance_mode)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_process_resident_memory_bytes Process RSS in bytes."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_process_resident_memory_bytes gauge");
        let _ = writeln!(out, "cloudpilot_process_resident_memory_bytes {rss_bytes}");

        let _ = writeln!(
            out,
            "# HELP cloudpilot_process_cpu_seconds_total Total user+system CPU seconds."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_process_cpu_seconds_total counter");
        let _ = writeln!(out, "cloudpilot_process_cpu_seconds_total {cpu_seconds:.6}");

        let _ = writeln!(
            out,
            "# HELP cloudpilot_http_requests_total Bounded HTTP request counts by status class."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_http_requests_total counter");
        let _ = writeln!(
            out,
            "cloudpilot_http_requests_total{{status_class=\"2xx\"}} {}",
            self.http_requests_2xx.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "cloudpilot_http_requests_total{{status_class=\"4xx\"}} {}",
            self.http_requests_4xx.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "cloudpilot_http_requests_total{{status_class=\"5xx\"}} {}",
            self.http_requests_5xx.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_http_errors_total Total 5xx HTTP errors."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_http_errors_total counter");
        let _ = writeln!(
            out,
            "cloudpilot_http_errors_total {}",
            self.http_errors_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_http_request_duration_ms Bounded HTTP latency histogram in milliseconds."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_http_request_duration_ms histogram");
        for (idx, bound) in LATENCY_BUCKET_BOUNDS_MS.iter().enumerate() {
            let _ = writeln!(
                out,
                "cloudpilot_http_request_duration_ms_bucket{{le=\"{bound}\"}} {}",
                self.http_latency_buckets[idx].load(Ordering::Relaxed)
            );
        }
        let _ = writeln!(
            out,
            "cloudpilot_http_request_duration_ms_bucket{{le=\"+Inf\"}} {}",
            self.http_latency_buckets[7].load(Ordering::Relaxed)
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
            "# HELP cloudpilot_db_pool_connections PostgreSQL pool connection counts."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_db_pool_connections gauge");
        let _ = writeln!(
            out,
            "cloudpilot_db_pool_connections{{state=\"size\"}} {}",
            ctx.db_pool_size
        );
        let _ = writeln!(
            out,
            "cloudpilot_db_pool_connections{{state=\"idle\"}} {}",
            ctx.db_pool_idle
        );
        let _ = writeln!(
            out,
            "cloudpilot_db_pool_connections{{state=\"active\"}} {db_active}"
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_db_pool_acquire_wait_ms_total Cumulative DB pool wait time in ms."
        );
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
            "# HELP cloudpilot_job_queue_depth Number of queued or retrying jobs."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_job_queue_depth gauge");
        let _ = writeln!(
            out,
            "cloudpilot_job_queue_depth {}",
            self.queue_depth.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_job_oldest_age_seconds Age in seconds of oldest pending job."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_job_oldest_age_seconds gauge");
        let _ = writeln!(
            out,
            "cloudpilot_job_oldest_age_seconds {}",
            self.oldest_job_age_seconds.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_collector_coverage_ratio Fraction of active instances with fresh traffic buckets."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_collector_coverage_ratio gauge");
        let _ = writeln!(out, "cloudpilot_collector_coverage_ratio {coverage:.4}");

        let _ = writeln!(
            out,
            "# HELP cloudpilot_cloud_throttled_total Total throttled AWS API calls."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_cloud_throttled_total counter");
        let _ = writeln!(
            out,
            "cloudpilot_cloud_throttled_total {}",
            self.cloud_throttled_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_breaker_trips_total Total active/recorded circuit breaker trips."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_breaker_trips_total counter");
        let _ = writeln!(
            out,
            "cloudpilot_breaker_trips_total {}",
            self.breaker_trips_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_notification_failures_total Total failed notification deliveries."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_notification_failures_total counter");
        let _ = writeln!(
            out,
            "cloudpilot_notification_failures_total {}",
            self.notification_failures_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP cloudpilot_last_backup_timestamp_seconds Unix epoch seconds of last successful backup."
        );
        let _ = writeln!(out, "# TYPE cloudpilot_last_backup_timestamp_seconds gauge");
        let _ = writeln!(
            out,
            "cloudpilot_last_backup_timestamp_seconds {}",
            self.last_backup_timestamp_seconds.load(Ordering::Relaxed)
        );

        out
    }

    #[must_use]
    pub fn render_json(&self, ctx: &OpsMetricsContext) -> Value {
        let rss_bytes = read_process_rss_bytes();
        let cpu_seconds = read_process_cpu_seconds();
        let db_active = ctx.db_pool_size.saturating_sub(ctx.db_pool_idle);
        let coverage =
            f64::from(self.collector_coverage_bps.load(Ordering::Relaxed) as u32) / 10_000.0;
        let c2 = self.http_requests_2xx.load(Ordering::Relaxed);
        let c4 = self.http_requests_4xx.load(Ordering::Relaxed);
        let c5 = self.http_requests_5xx.load(Ordering::Relaxed);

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
                "requests_total": c2 + c4 + c5,
                "errors_total": self.http_errors_total.load(Ordering::Relaxed),
                "duration_ms_count": self.http_duration_ms_count.load(Ordering::Relaxed),
                "duration_ms_sum": self.http_duration_ms_sum.load(Ordering::Relaxed),
                "by_status_class": {
                    "2xx": c2,
                    "4xx": c4,
                    "5xx": c5,
                },
            },
            "db_pool": {
                "size": ctx.db_pool_size,
                "idle": ctx.db_pool_idle,
                "active": db_active,
                "acquire_wait_ms_total": self.db_pool_acquire_wait_ms_total.load(Ordering::Relaxed),
            },
            "tasks": {
                "queue_depth": self.queue_depth.load(Ordering::Relaxed),
                "oldest_job_age_seconds": self.oldest_job_age_seconds.load(Ordering::Relaxed),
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

/// Compute raw 32-byte SHA-256 digest (used by HTTP route handlers for confirmation/idempotency digests).
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

fn fetch_max_u64(target: &AtomicU64, candidate: u64) {
    let mut current = target.load(Ordering::Relaxed);
    while candidate > current {
        match target.compare_exchange_weak(current, candidate, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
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
    let utime = fields
        .get(11)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    (utime.saturating_add(stime)) as f64 / 100.0
}

#[cfg(not(target_os = "linux"))]
fn read_process_cpu_seconds() -> f64 {
    0.0
}
