//! PERF-01 concurrent workload generator:
//! - 100 concurrent sessions (configurable)
//! - 200 read RPS split 50% list (50 rows) / 25% detail / 15% overview / 10% 30-day instance chart
//! - 10/s non-coalesced single-instance status sync (`refresh`) action enqueues
//! - Strict end-to-end request-to-full-body-read latency with timeouts recorded in BOTH errors and quantiles.

use crate::core::{
    format_chart_query, owned_instance_ids_for_user, select_worst_round, LatencyHistogram,
    ReadMixSelector, RequestOutcome, RoundWorkloadSummary, SeedManifest, SeedRng, SeedUser,
    WorkloadKind,
};
use crate::sampler::WorkloadLiveCounters;
use anyhow::{Context, Result};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, COOKIE};
use reqwest::Client;
use sqlx::types::Uuid;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    BearerToken,
    SessionCookie,
}

#[derive(Clone, Debug)]
pub struct WorkloadConfig {
    pub base_url: String,
    pub run_id: String,
    pub seed: u64,
    pub auth_mode: AuthMode,
    pub concurrent_sessions: usize,
    pub target_read_rps: f64,
    pub target_action_rps: f64,
    pub warmup_secs: u64,
    pub steady_secs: u64,
    pub rounds: usize,
    pub request_timeout_ms: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct WorkloadExecutionReport {
    pub rounds: Vec<RoundWorkloadSummary>,
    pub worst_round: RoundWorkloadSummary,
}

#[derive(Default)]
struct SessionHistograms {
    list: LatencyHistogram,
    detail: LatencyHistogram,
    overview: LatencyHistogram,
    chart_30d: LatencyHistogram,
    action_enqueue: LatencyHistogram,
}

impl SessionHistograms {
    fn record(&mut self, kind: WorkloadKind, latency_us: u64, outcome: RequestOutcome) {
        match kind {
            WorkloadKind::List => self.list.record_outcome(latency_us, outcome),
            WorkloadKind::Detail => self.detail.record_outcome(latency_us, outcome),
            WorkloadKind::Overview => self.overview.record_outcome(latency_us, outcome),
            WorkloadKind::Chart30d => self.chart_30d.record_outcome(latency_us, outcome),
            WorkloadKind::ActionEnqueue => self.action_enqueue.record_outcome(latency_us, outcome),
        }
    }

    fn merge(&mut self, other: &Self) {
        self.list.merge(&other.list);
        self.detail.merge(&other.detail);
        self.overview.merge(&other.overview);
        self.chart_30d.merge(&other.chart_30d);
        self.action_enqueue.merge(&other.action_enqueue);
    }

    fn into_summary(self, round: usize, duration_secs: f64) -> RoundWorkloadSummary {
        let mut overall = LatencyHistogram::new();
        overall.merge(&self.list);
        overall.merge(&self.detail);
        overall.merge(&self.overview);
        overall.merge(&self.chart_30d);
        overall.merge(&self.action_enqueue);

        let read_count = self.list.total_count()
            + self.detail.total_count()
            + self.overview.total_count()
            + self.chart_30d.total_count();
        let action_count = self.action_enqueue.total_count();
        let dur = duration_secs.max(0.001);

        RoundWorkloadSummary {
            round,
            duration_secs,
            read_rps_achieved: read_count as f64 / dur,
            action_rps_achieved: action_count as f64 / dur,
            list: self.list.summary(),
            detail: self.detail.summary(),
            overview: self.overview.summary(),
            chart_30d: self.chart_30d.summary(),
            action_enqueue: self.action_enqueue.summary(),
            overall: overall.summary(),
        }
    }
}

struct ActionTargetRing {
    /// `(instance_id, acting_user_index)` pairs shuffled deterministically.
    items: Vec<(Uuid, usize)>,
    cursor: AtomicUsize,
    seq: AtomicU64,
}

impl ActionTargetRing {
    fn from_manifest(manifest: &SeedManifest, seed: u64) -> Self {
        let user_by_id: HashMap<Uuid, usize> = manifest
            .users
            .iter()
            .enumerate()
            .map(|(i, u)| (u.id, i))
            .collect();
        let fallback_admin = 0usize;

        let mut items: Vec<(Uuid, usize)> = manifest
            .instances
            .iter()
            .map(|inst| {
                let owner_idx = user_by_id
                    .get(&inst.tenant_user_id)
                    .copied()
                    .filter(|&ui| manifest.users[ui].role != "readonly")
                    .unwrap_or(fallback_admin);
                (inst.id, owner_idx)
            })
            .collect();

        // Deterministic Fisher-Yates shuffle so adjacent action enqueues hit distinct instances.
        let mut rng = SeedRng::new(seed ^ 0xAC71_0400);
        for i in (1..items.len()).rev() {
            let j = rng.gen_range_usize(i + 1);
            items.swap(i, j);
        }

        Self {
            items,
            cursor: AtomicUsize::new(0),
            seq: AtomicU64::new(0),
        }
    }

    fn next_target(&self) -> Option<(Uuid, usize, u64)> {
        if self.items.is_empty() {
            return None;
        }
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % self.items.len();
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let (inst_id, user_idx) = self.items[idx];
        Some((inst_id, user_idx, seq))
    }
}

fn build_auth_headers(user: &SeedUser, auth_mode: AuthMode) -> HeaderMap {
    let mut headers = HeaderMap::new();
    match auth_mode {
        AuthMode::BearerToken => {
            if let Ok(val) = HeaderValue::from_str(&format!("Bearer {}", user.api_token)) {
                headers.insert(AUTHORIZATION, val);
            }
        }
        AuthMode::SessionCookie => {
            if let Ok(val) = HeaderValue::from_str(&format!("cp_session={}", user.session_token)) {
                headers.insert(COOKIE, val);
            }
            if let Ok(val) = HeaderValue::from_str(&user.csrf_token) {
                headers.insert("X-CSRF-Token", val);
            }
        }
    }
    headers
}

async fn execute_single_request(
    req_builder: reqwest::RequestBuilder,
    timeout: Duration,
) -> (u64, RequestOutcome) {
    let t0 = Instant::now();
    let res = tokio::time::timeout(timeout, async move {
        let resp = req_builder.send().await?;
        let status = resp.status();
        // Strictly measure end-to-end latency until the full response body has been read.
        let _body = resp.bytes().await?;
        Ok::<reqwest::StatusCode, reqwest::Error>(status)
    })
    .await;

    let elapsed_us = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
    let outcome = match res {
        Err(_timeout) => RequestOutcome::Timeout,
        Ok(Err(_transport)) => RequestOutcome::TransportError,
        Ok(Ok(status)) => {
            if status.is_success() {
                RequestOutcome::Ok
            } else {
                RequestOutcome::HttpError(status.as_u16())
            }
        }
    };
    (elapsed_us, outcome)
}

#[allow(clippy::too_many_arguments)]
async fn run_phase(
    cfg: &WorkloadConfig,
    manifest: &SeedManifest,
    client: &Client,
    counters: &Arc<WorkloadLiveCounters>,
    stop_rx: &watch::Receiver<bool>,
    phase_name: &str,
    duration_secs: u64,
    record_histograms: bool,
) -> Result<(SessionHistograms, f64)> {
    if duration_secs == 0 {
        return Ok((SessionHistograms::default(), 0.0));
    }

    let base_url = cfg.base_url.trim_end_matches('/').to_string();
    let sessions = cfg.concurrent_sessions.max(1);
    let req_timeout = Duration::from_millis(cfg.request_timeout_ms.max(10));
    let chart_query = format_chart_query(manifest.fixed_clock_utc);

    let auth_headers_by_user: Arc<Vec<HeaderMap>> = Arc::new(
        manifest
            .users
            .iter()
            .map(|u| build_auth_headers(u, cfg.auth_mode))
            .collect(),
    );
    let action_ring = Arc::new(ActionTargetRing::from_manifest(
        manifest,
        cfg.seed ^ (duration_secs.wrapping_mul(131)),
    ));

    let read_interval_ns = if cfg.target_read_rps > 0.0 {
        let per_session_rps = cfg.target_read_rps / sessions as f64;
        Some(((1_000_000_000.0 / per_session_rps).round() as u64).max(1_000))
    } else {
        None
    };

    let writable_sessions: Vec<usize> = (0..sessions)
        .filter(|&s| manifest.users[s % manifest.users.len()].role != "readonly")
        .collect();
    let writable_count = writable_sessions.len().max(1);
    let action_interval_ns = if cfg.target_action_rps > 0.0 && !writable_sessions.is_empty() {
        let per_session_rps = cfg.target_action_rps / writable_count as f64;
        Some(((1_000_000_000.0 / per_session_rps).round() as u64).max(1_000))
    } else {
        None
    };

    let phase_start = Instant::now();
    let phase_deadline = phase_start + Duration::from_secs(duration_secs);
    let mut handles = Vec::with_capacity(sessions);

    for s_idx in 0..sessions {
        let user = manifest.users[s_idx % manifest.users.len()].clone();
        let owned_ids = owned_instance_ids_for_user(manifest, &user)
            .map_err(|e| anyhow::anyhow!("session {s_idx}: {e}"))?;

        let client = client.clone();
        let base_url = base_url.clone();
        let chart_query = chart_query.clone();
        let headers = auth_headers_by_user[user.index].clone();
        let all_auth_headers = Arc::clone(&auth_headers_by_user);
        let action_ring = Arc::clone(&action_ring);
        let counters = Arc::clone(counters);
        let mut stop_rx = stop_rx.clone();
        let run_id = cfg.run_id.clone();
        let phase_label = phase_name.to_string();
        let mut rng = SeedRng::new(cfg.seed ^ ((s_idx as u64 + 1) * 0x9E37_79B9));

        let is_writable = user.role != "readonly";
        let writable_pos = writable_sessions
            .iter()
            .position(|&idx| idx == s_idx)
            .unwrap_or(0);

        let handle = tokio::spawn(async move {
            let mut hists = SessionHistograms::default();

            let mut next_read_at = read_interval_ns.map(|iv_ns| {
                let stagger_ns = (iv_ns / sessions as u64) * s_idx as u64;
                phase_start + Duration::from_nanos(stagger_ns)
            });
            let mut next_action_at = if is_writable {
                action_interval_ns.map(|iv_ns| {
                    let stagger_ns = (iv_ns / writable_count as u64) * writable_pos as u64;
                    phase_start + Duration::from_nanos(stagger_ns)
                })
            } else {
                None
            };

            loop {
                if *stop_rx.borrow() || Instant::now() >= phase_deadline {
                    break;
                }

                let next_event = match (next_read_at, next_action_at) {
                    (Some(r), Some(a)) => {
                        if r <= a {
                            Some((r, false))
                        } else {
                            Some((a, true))
                        }
                    }
                    (Some(r), None) => Some((r, false)),
                    (None, Some(a)) => Some((a, true)),
                    (None, None) => None,
                };
                let Some((due_at, is_action)) = next_event else {
                    break;
                };
                if due_at >= phase_deadline {
                    break;
                }

                let now = Instant::now();
                if due_at > now {
                    tokio::select! {
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(due_at)) => {}
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                break;
                            }
                        }
                    }
                }
                if *stop_rx.borrow() || Instant::now() >= phase_deadline {
                    break;
                }

                if is_action {
                    if let Some(iv_ns) = action_interval_ns {
                        next_action_at = Some(due_at + Duration::from_nanos(iv_ns));
                    }
                    if let Some((inst_id, owner_idx, seq)) = action_ring.next_target() {
                        let url = format!("{base_url}/api/v1/instances/{inst_id}/actions");
                        let idem = format!("bench-{run_id}-{phase_label}-{seq}");
                        let mut req_headers = all_auth_headers[owner_idx].clone();
                        if let Ok(v) = HeaderValue::from_str(&idem) {
                            req_headers.insert("Idempotency-Key", v);
                        }
                        req_headers
                            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                        let req = client
                            .post(&url)
                            .headers(req_headers)
                            .body(r#"{"action":"reboot"}"#);

                        let (lat_us, outcome) = execute_single_request(req, req_timeout).await;
                        counters.total_requests.fetch_add(1, Ordering::Relaxed);
                        counters.total_actions.fetch_add(1, Ordering::Relaxed);
                        if outcome.is_error() {
                            counters.total_errors.fetch_add(1, Ordering::Relaxed);
                        }
                        if record_histograms {
                            hists.record(WorkloadKind::ActionEnqueue, lat_us, outcome);
                        }
                    }
                } else {
                    if let Some(iv_ns) = read_interval_ns {
                        next_read_at = Some(due_at + Duration::from_nanos(iv_ns));
                    }
                    let kind = ReadMixSelector::select(&mut rng);
                    let inst_id = owned_ids[rng.gen_range_usize(owned_ids.len())];
                    let url = match kind {
                        WorkloadKind::List => format!("{base_url}/api/v1/instances?limit=50"),
                        WorkloadKind::Detail => format!("{base_url}/api/v1/instances/{inst_id}"),
                        WorkloadKind::Overview => {
                            let scope = if user.role == "super_admin" {
                                "global"
                            } else {
                                "personal"
                            };
                            format!("{base_url}/api/v1/overview?scope={scope}")
                        }
                        WorkloadKind::Chart30d => {
                            format!("{base_url}/api/v1/traffic/instances/{inst_id}/buckets?{chart_query}")
                        }
                        WorkloadKind::ActionEnqueue => unreachable!(),
                    };

                    let req = client.get(&url).headers(headers.clone());
                    let (lat_us, outcome) = execute_single_request(req, req_timeout).await;
                    counters.total_requests.fetch_add(1, Ordering::Relaxed);
                    counters.total_reads.fetch_add(1, Ordering::Relaxed);
                    if outcome.is_error() {
                        counters.total_errors.fetch_add(1, Ordering::Relaxed);
                    }
                    if record_histograms {
                        hists.record(kind, lat_us, outcome);
                    }
                }
            }
            hists
        });

        handles.push(handle);
    }

    let mut merged = SessionHistograms::default();
    for h in handles {
        let part = h.await.context("workload session task panicked")?;
        merged.merge(&part);
    }
    let elapsed = phase_start.elapsed().as_secs_f64();
    Ok((merged, elapsed))
}

pub async fn run_workload(
    cfg: WorkloadConfig,
    manifest: &SeedManifest,
    counters: Arc<WorkloadLiveCounters>,
    stop_rx: watch::Receiver<bool>,
) -> Result<WorkloadExecutionReport> {
    if manifest.users.is_empty() || manifest.instances.is_empty() {
        anyhow::bail!("seed manifest must contain at least 1 user and 1 instance");
    }

    let client = Client::builder()
        .pool_max_idle_per_host(cfg.concurrent_sessions.max(16))
        .tcp_nodelay(true)
        .build()
        .context("build workload reqwest client")?;

    if cfg.warmup_secs > 0 && !*stop_rx.borrow() {
        let _ = run_phase(
            &cfg,
            manifest,
            &client,
            &counters,
            &stop_rx,
            "warmup",
            cfg.warmup_secs,
            false,
        )
        .await?;
    }

    let rounds_count = cfg.rounds.max(1);
    let mut round_summaries = Vec::with_capacity(rounds_count);
    for r in 1..=rounds_count {
        if *stop_rx.borrow() {
            break;
        }
        let phase_name = format!("round_{r}");
        let (hists, elapsed) = run_phase(
            &cfg,
            manifest,
            &client,
            &counters,
            &stop_rx,
            &phase_name,
            cfg.steady_secs,
            true,
        )
        .await?;
        round_summaries.push(hists.into_summary(r, elapsed));
    }

    let worst_round = select_worst_round(&round_summaries)
        .ok_or_else(|| anyhow::anyhow!("no steady workload rounds completed"))?;

    Ok(WorkloadExecutionReport {
        rounds: round_summaries,
        worst_round,
    })
}
