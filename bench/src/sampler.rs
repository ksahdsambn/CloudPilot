//! 5-second resource, PostgreSQL pool, and job queue sampler with periodic
//! `soak_heartbeat.jsonl` & `samples_5s.jsonl` persistence for 24h daemon resilience.

use crate::core::{
    compute_median, compute_rss_growth_24h_vs_2h, HeartbeatCheckpoint, RssGrowthReport,
    SampleRecord,
};
use crate::proc_metrics::{
    compute_normalized_cpu_pct, find_pid_by_comm, read_process_tree_cpu_jiffies,
    read_process_tree_rss_bytes, CpuStatSnapshot,
};
use anyhow::{Context, Result};
use chrono::Utc;
use cp_db::db::{connect_pool_with_hygiene, DbPoolConfig};
use reqwest::Client;
use sqlx::{PgPool, Row};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Shared atomic workload counters updated by the load generator and read every 5s by the sampler.
#[derive(Default, Debug)]
pub struct WorkloadLiveCounters {
    pub total_requests: AtomicU64,
    pub total_errors: AtomicU64,
    pub total_reads: AtomicU64,
    pub total_actions: AtomicU64,
}

impl WorkloadLiveCounters {
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.total_requests.load(Ordering::Relaxed),
            self.total_errors.load(Ordering::Relaxed),
            self.total_reads.load(Ordering::Relaxed),
            self.total_actions.load(Ordering::Relaxed),
        )
    }
}

#[derive(Clone, Debug)]
pub struct SamplerConfig {
    pub run_id: String,
    pub artifacts_dir: PathBuf,
    pub sample_interval_secs: u64,
    pub heartbeat_every_samples: usize,
    pub target_pid: Option<u32>,
    pub target_process_name: Option<String>,
    pub postgres_pid: Option<u32>,
    pub database_url: Option<String>,
    pub base_url: Option<String>,
    pub admin_bearer_token: Option<String>,
    pub duration_secs: Option<u64>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SamplerSummary {
    pub sample_count: u64,
    pub duration_secs: f64,
    pub first_rss_mib: Option<f64>,
    pub peak_rss_mib: f64,
    pub avg_host_cpu_pct: f64,
    pub max_queue_depth: u64,
    pub max_oldest_queued_age_secs: f64,
    pub max_lease_lag_secs: f64,
    pub rss_growth_24h: Option<RssGrowthReport>,
    pub samples_path: PathBuf,
    pub heartbeat_path: PathBuf,
}

#[derive(Default, Debug)]
struct DbQueueMetrics {
    pg_pool_active: Option<u32>,
    pg_pool_idle: Option<u32>,
    pg_pool_wait_ms: Option<f64>,
    queue_depth: Option<u64>,
    oldest_queued_age_secs: Option<f64>,
    lease_lag_secs: Option<f64>,
}

async fn query_db_queue_metrics(pool: &PgPool) -> Result<DbQueueMetrics> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.system_scope', 'worker', true)")
        .execute(&mut *tx)
        .await?;

    let job_row = sqlx::query(
        "SELECT \
            count(*) FILTER (WHERE status IN ('queued', 'retrying'))::bigint AS q_depth, \
            COALESCE(EXTRACT(EPOCH FROM (now() - min(created_at) FILTER (WHERE status IN ('queued', 'retrying')))), 0.0)::double precision AS oldest_age, \
            COALESCE(EXTRACT(EPOCH FROM (now() - min(lease_expires_at) FILTER (WHERE status IN ('running', 'waiting_cloud') AND lease_expires_at < now()))), 0.0)::double precision AS lease_lag \
         FROM jobs",
    )
    .fetch_one(&mut *tx)
    .await?;

    let q_depth: i64 = job_row.try_get("q_depth")?;
    let oldest_age: f64 = job_row.try_get("oldest_age")?;
    let lease_lag: f64 = job_row.try_get("lease_lag")?;

    let act_row = sqlx::query(
        "SELECT \
            count(*) FILTER (WHERE state = 'active')::int AS active_conns, \
            count(*) FILTER (WHERE state = 'idle')::int AS idle_conns \
         FROM pg_stat_activity \
         WHERE datname = current_database()",
    )
    .fetch_one(&mut *tx)
    .await?;

    let active_conns: i32 = act_row.try_get("active_conns")?;
    let idle_conns: i32 = act_row.try_get("idle_conns")?;
    tx.commit().await?;

    Ok(DbQueueMetrics {
        pg_pool_active: u32::try_from(active_conns).ok(),
        pg_pool_idle: u32::try_from(idle_conns).ok(),
        pg_pool_wait_ms: None,
        queue_depth: u64::try_from(q_depth).ok(),
        oldest_queued_age_secs: Some(oldest_age.max(0.0)),
        lease_lag_secs: Some(lease_lag.max(0.0)),
    })
}

async fn scrape_http_system_metrics(
    client: &Client,
    base_url: &str,
    token: &str,
    out: &mut DbQueueMetrics,
) {
    let url = format!("{}/api/v1/system/metrics", base_url.trim_end_matches('/'));
    let Ok(resp) = client
        .get(&url)
        .bearer_auth(token)
        .timeout(Duration::from_secs(3))
        .send()
        .await
    else {
        return;
    };
    if !resp.status().is_success() {
        return;
    }
    let Ok(body) = resp.text().await else {
        return;
    };

    // Support both JSON and Prometheus exposition format cleanly
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
        if let Some(v) = json.get("pg_pool_wait_ms").and_then(|v| v.as_f64()) {
            out.pg_pool_wait_ms = Some(v);
        }
        if let Some(v) = json.get("pg_pool_active").and_then(|v| v.as_u64()) {
            out.pg_pool_active = u32::try_from(v).ok();
        }
        if let Some(v) = json.get("pg_pool_idle").and_then(|v| v.as_u64()) {
            out.pg_pool_idle = u32::try_from(v).ok();
        }
        if out.queue_depth.is_none() {
            out.queue_depth = json.get("queue_depth").and_then(|v| v.as_u64());
        }
        if out.oldest_queued_age_secs.is_none() {
            out.oldest_queued_age_secs =
                json.get("oldest_queued_age_secs").and_then(|v| v.as_f64());
        }
    } else {
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(metric_name) = parts.next() else {
                continue;
            };
            let Some(val) = parts.next().and_then(|s| s.parse::<f64>().ok()) else {
                continue;
            };
            if metric_name.starts_with("cp_pg_pool_wait_ms") {
                out.pg_pool_wait_ms = Some(val);
            } else if metric_name.starts_with("cp_queue_depth") && out.queue_depth.is_none() {
                out.queue_depth = Some(val.max(0.0) as u64);
            } else if metric_name.starts_with("cp_oldest_queued_age_secs")
                && out.oldest_queued_age_secs.is_none()
            {
                out.oldest_queued_age_secs = Some(val.max(0.0));
            }
        }
    }
}

pub async fn run_sampler_loop(
    cfg: SamplerConfig,
    counters: Arc<WorkloadLiveCounters>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<SamplerSummary> {
    std::fs::create_dir_all(&cfg.artifacts_dir)
        .with_context(|| format!("create artifacts dir {}", cfg.artifacts_dir.display()))?;
    let samples_path = cfg.artifacts_dir.join("samples_5s.jsonl");
    let heartbeat_path = cfg.artifacts_dir.join("soak_heartbeat.jsonl");

    let samples_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&samples_path)
        .with_context(|| format!("open {}", samples_path.display()))?;
    let mut samples_writer = BufWriter::new(samples_file);

    let heartbeat_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&heartbeat_path)
        .with_context(|| format!("open {}", heartbeat_path.display()))?;
    let mut heartbeat_writer = BufWriter::new(heartbeat_file);

    let pool: Option<PgPool> = if let Some(url) = &cfg.database_url {
        Some(
            connect_pool_with_hygiene(&DbPoolConfig {
                database_url: url.clone(),
                max_connections: 2,
                min_connections: 1,
                acquire_timeout: Duration::from_secs(3),
                idle_timeout: Duration::from_secs(60),
                ..DbPoolConfig::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("sampler DB pool connect failed: {e}"))?,
        )
    } else {
        None
    };

    let http_client = Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
        .context("build sampler reqwest client")?;

    let interval_secs = cfg.sample_interval_secs.max(1);
    let heartbeat_every = cfg.heartbeat_every_samples.max(1);
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let start = Instant::now();
    let mut prev_host_cpu = CpuStatSnapshot::read_system().ok();
    let mut resolved_pid = cfg.target_pid.or_else(|| {
        cfg.target_process_name
            .as_deref()
            .and_then(find_pid_by_comm)
    });
    let mut prev_proc_jiffies = resolved_pid.and_then(read_process_tree_cpu_jiffies);
    let mut prev_counters = counters.snapshot();
    let mut prev_tick_instant = start;

    let mut sample_count = 0u64;
    let mut first_rss_mib: Option<f64> = None;
    let mut peak_rss_mib = 0.0_f64;
    let mut cpu_sum = 0.0_f64;
    let mut max_queue_depth = 0u64;
    let mut max_oldest_age = 0.0_f64;
    let mut max_lease_lag = 0.0_f64;

    // Bounded sample retention: store lightweight SampleRecord copies only up to 25h (18,000 samples)
    // to compute exact 24h vs 2h medians without unbounded memory growth.
    const MAX_RETAINED_SAMPLES: usize = 18_000;
    let mut retained_samples: Vec<SampleRecord> = Vec::with_capacity(1_024);

    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
        }

        if *stop_rx.borrow() {
            break;
        }
        let elapsed_secs = start.elapsed().as_secs_f64();
        if let Some(max_dur) = cfg.duration_secs {
            if elapsed_secs > max_dur as f64 {
                break;
            }
        }

        if resolved_pid.is_none() {
            if let Some(name) = cfg.target_process_name.as_deref() {
                resolved_pid = find_pid_by_comm(name);
            }
        }

        let app_rss_bytes = resolved_pid.map(read_process_tree_rss_bytes).unwrap_or(0);
        let app_rss_mib = app_rss_bytes as f64 / (1024.0 * 1024.0);
        let pg_rss_bytes = cfg.postgres_pid.map(read_process_tree_rss_bytes);
        let pg_rss_mib = pg_rss_bytes.map(|b| b as f64 / (1024.0 * 1024.0));

        let curr_host_cpu = CpuStatSnapshot::read_system().ok();
        let host_cpu_pct = match (prev_host_cpu, curr_host_cpu) {
            (Some(p), Some(c)) => compute_normalized_cpu_pct(p, c),
            _ => 0.0,
        };
        let curr_proc_jiffies = resolved_pid.and_then(read_process_tree_cpu_jiffies);
        let process_cpu_pct = match (
            prev_host_cpu,
            curr_host_cpu,
            prev_proc_jiffies,
            curr_proc_jiffies,
        ) {
            (Some(hp), Some(hc), Some(pp), Some(pc)) => {
                let total_host = hc.total_jiffies().saturating_sub(hp.total_jiffies());
                if total_host == 0 {
                    Some(0.0)
                } else {
                    let proc_d = pc.saturating_sub(pp);
                    Some(((proc_d as f64 / total_host as f64) * 100.0).clamp(0.0, 100.0))
                }
            }
            _ => None,
        };
        prev_host_cpu = curr_host_cpu;
        prev_proc_jiffies = curr_proc_jiffies;

        let mut dbm = if let Some(p) = &pool {
            query_db_queue_metrics(p).await.unwrap_or_default()
        } else {
            DbQueueMetrics::default()
        };
        if let (Some(base), Some(tok)) = (&cfg.base_url, &cfg.admin_bearer_token) {
            scrape_http_system_metrics(&http_client, base, tok, &mut dbm).await;
        }

        let now_tick = Instant::now();
        let dt = now_tick
            .duration_since(prev_tick_instant)
            .as_secs_f64()
            .max(0.001);
        let curr_counters = counters.snapshot();
        let d_req = curr_counters.0.saturating_sub(prev_counters.0);
        let d_err = curr_counters.1.saturating_sub(prev_counters.1);
        let d_read = curr_counters.2.saturating_sub(prev_counters.2);
        let d_act = curr_counters.3.saturating_sub(prev_counters.3);
        prev_counters = curr_counters;
        prev_tick_instant = now_tick;

        let read_rps_instant = Some(d_read as f64 / dt);
        let action_rps_instant = Some(d_act as f64 / dt);
        let err_rate_instant = if d_req > 0 {
            Some((d_err as f64 / d_req as f64) * 100.0)
        } else {
            Some(0.0)
        };

        let sample = SampleRecord {
            timestamp_utc: Utc::now(),
            elapsed_secs,
            app_rss_bytes,
            app_rss_mib,
            postgres_rss_bytes: pg_rss_bytes,
            postgres_rss_mib: pg_rss_mib,
            host_cpu_pct,
            process_cpu_pct,
            pg_pool_active: dbm.pg_pool_active,
            pg_pool_idle: dbm.pg_pool_idle,
            pg_pool_wait_ms: dbm.pg_pool_wait_ms,
            queue_depth: dbm.queue_depth,
            oldest_queued_age_secs: dbm.oldest_queued_age_secs,
            lease_lag_secs: dbm.lease_lag_secs,
            read_rps_instant,
            action_rps_instant,
            error_rate_pct_instant: err_rate_instant,
        };

        serde_json::to_writer(&mut samples_writer, &sample)?;
        samples_writer.write_all(b"\n")?;
        samples_writer.flush()?;

        sample_count += 1;
        if first_rss_mib.is_none() {
            first_rss_mib = Some(app_rss_mib);
        }
        if app_rss_mib > peak_rss_mib {
            peak_rss_mib = app_rss_mib;
        }
        cpu_sum += host_cpu_pct;
        if let Some(qd) = dbm.queue_depth {
            max_queue_depth = max_queue_depth.max(qd);
        }
        if let Some(oa) = dbm.oldest_queued_age_secs {
            max_oldest_age = max_oldest_age.max(oa);
        }
        if let Some(ll) = dbm.lease_lag_secs {
            max_lease_lag = max_lease_lag.max(ll);
        }

        if retained_samples.len() >= MAX_RETAINED_SAMPLES {
            retained_samples.remove(0);
        }
        retained_samples.push(sample.clone());

        if (sample_count as usize).is_multiple_of(heartbeat_every) {
            write_heartbeat(
                &mut heartbeat_writer,
                &cfg.run_id,
                sample_count,
                elapsed_secs,
                app_rss_mib,
                peak_rss_mib,
                cpu_sum / sample_count as f64,
                &retained_samples,
                dbm.queue_depth,
                dbm.oldest_queued_age_secs,
                curr_counters.0,
                curr_counters.1,
            )?;
        }
    }

    // Final heartbeat flush
    let elapsed_secs = start.elapsed().as_secs_f64();
    if sample_count > 0 {
        let last_rss = retained_samples
            .last()
            .map(|s| s.app_rss_mib)
            .unwrap_or(0.0);
        let last_qd = retained_samples.last().and_then(|s| s.queue_depth);
        let last_age = retained_samples
            .last()
            .and_then(|s| s.oldest_queued_age_secs);
        let (tot_req, tot_err, _, _) = counters.snapshot();
        write_heartbeat(
            &mut heartbeat_writer,
            &cfg.run_id,
            sample_count,
            elapsed_secs,
            last_rss,
            peak_rss_mib,
            cpu_sum / sample_count as f64,
            &retained_samples,
            last_qd,
            last_age,
            tot_req,
            tot_err,
        )?;
    }

    if let Some(p) = pool {
        p.close().await;
    }

    let rss_growth_24h = if elapsed_secs >= 7200.0 {
        compute_rss_growth_24h_vs_2h(&retained_samples, Some(elapsed_secs)).ok()
    } else {
        None
    };

    Ok(SamplerSummary {
        sample_count,
        duration_secs: elapsed_secs,
        first_rss_mib,
        peak_rss_mib,
        avg_host_cpu_pct: if sample_count > 0 {
            cpu_sum / sample_count as f64
        } else {
            0.0
        },
        max_queue_depth,
        max_oldest_queued_age_secs: max_oldest_age,
        max_lease_lag_secs: max_lease_lag,
        rss_growth_24h,
        samples_path,
        heartbeat_path,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_heartbeat(
    writer: &mut BufWriter<File>,
    run_id: &str,
    sample_count: u64,
    elapsed_secs: f64,
    current_rss_mib: f64,
    peak_rss_mib: f64,
    avg_host_cpu_pct: f64,
    retained: &[SampleRecord],
    queue_depth: Option<u64>,
    oldest_queued_age_secs: Option<f64>,
    total_requests: u64,
    total_errors: u64,
) -> Result<()> {
    let h2_vals: Vec<f64> = retained
        .iter()
        .filter(|s| s.elapsed_secs >= 3600.0 && s.elapsed_secs < 7200.0)
        .map(|s| s.app_rss_mib)
        .collect();
    let latest_start = (elapsed_secs - 3600.0).max(0.0);
    let latest_vals: Vec<f64> = retained
        .iter()
        .filter(|s| s.elapsed_secs >= latest_start)
        .map(|s| s.app_rss_mib)
        .collect();

    let hour2_median = compute_median(&h2_vals);
    let latest_median = compute_median(&latest_vals);
    let growth_pct = match (hour2_median, latest_median) {
        (Some(h2), Some(lh)) if h2 > 0.0 && elapsed_secs >= 7200.0 => {
            Some(((lh - h2) / h2) * 100.0)
        }
        _ => None,
    };

    let err_rate = if total_requests > 0 {
        (total_errors as f64 / total_requests as f64) * 100.0
    } else {
        0.0
    };

    let cp = HeartbeatCheckpoint {
        timestamp_utc: Utc::now(),
        run_id: run_id.to_string(),
        elapsed_secs,
        sample_count,
        current_rss_mib,
        peak_rss_mib,
        hour2_median_rss_mib: hour2_median,
        latest_hour_median_rss_mib: latest_median,
        rss_growth_pct: growth_pct,
        avg_host_cpu_pct,
        queue_depth,
        oldest_queued_age_secs,
        total_requests,
        total_errors,
        error_rate_pct: err_rate,
    };

    serde_json::to_writer(&mut *writer, &cp)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    writer.get_ref().sync_data()?;
    Ok(())
}

/// Read `samples_5s.jsonl` from disk (for post-hoc evaluation or recovery after detached daemon run).
pub fn load_samples_jsonl(path: &std::path::Path) -> Result<Vec<SampleRecord>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read samples file {}", path.display()))?;
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: SampleRecord = serde_json::from_str(trimmed)
            .with_context(|| format!("parse sample line {} in {}", idx + 1, path.display()))?;
        out.push(rec);
    }
    Ok(out)
}
