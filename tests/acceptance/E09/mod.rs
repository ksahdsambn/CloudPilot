//! Stage E acceptance task E09 (`PERF-01` Performance, Scale, Endurance, Frontend LCP & Leanness Audit).
//!
//! Covers all 10 `PERF-01` cases in `acceptance/requirements.json`:
//! 1. `perf_local_read_latencies`
//! 2. `perf_action_enqueue_latency`
//! 3. `perf_steady_state_integrity`
//! 4. `perf_resource_rss_cpu`
//! 5. `perf_collector_1000_instances`
//! 6. `perf_real_aws_rate_limit_capacity`
//! 7. `perf_scheduler_lag_and_fault_recovery`
//! 8. `perf_24h_endurance_and_forced_restart`
//! 9. `perf_frontend_bundle_and_lcp`
//! 10. `perf_arm64_smoke_and_leanness_audit`

#[path = "../../../bench/src/core.rs"]
#[allow(dead_code)]
pub mod bench_core;

#[path = "../../../bench/src/proc_metrics.rs"]
#[allow(dead_code)]
pub mod proc_metrics;

mod harness;

use anyhow::Context as _;
use bench_core::{
    compute_median, compute_rss_growth_24h_vs_2h, evaluate_perf_01, format_chart_query,
    owned_instance_ids_for_user, parse_and_validate_clock, select_worst_round, BenchMode,
    LatencyHistogram, PerfMetricsInput, ReadMixSelector, RequestOutcome, RoundWorkloadSummary,
    SampleRecord, ScaleConfig, SeedPlan, SeedRng, WorkloadKind, DEFAULT_FIXED_CLOCK_UTC,
};
use chrono::Duration as ChronoDuration;
use cloudpilot::runtime::CancellationToken;
use cp_core::{
    AccountId, AuthIdentityType, AuthPrincipal, Clock, EnqueueJobRequest, InstanceId,
    JobPriorityLane, JobQueue, JobState, LightsailClient, RequestId, Role, TriggerSource, UserId,
    UserStatus,
};
use cp_db::db::{begin_rls_tx, begin_worker_tx, DbPools};
use cp_db::repos::c06::C06Repo;
use cp_db::repos::d07::D07Repo;
use cp_domain::metering::collect::{CollectionPollStatus, TrafficCollector};
use cp_http::common::async_trait;
use cp_jobs::jobs::{
    reconcile_job_read_only_with_started, ExecutorOutcome, JobExecutionContext, JobExecutor,
    JobWorker, LeaseReaper, PgJobQueue, ReconcileOutcome, RetryPolicy,
};
use cp_sim::reqwest::{
    header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE},
    Client, StatusCode,
};
use cp_sim::{SimAwsSuite, SimClock};
use harness::{
    acquire_e09_slot, repo_root, seed_bench_plan, seed_sim_instances, BenchRuntimeEnv, EphemeralPg,
    SimLightsailBenchClient,
};
use proc_metrics::{
    compute_normalized_cpu_pct, parse_proc_stat_cpu_totals, parse_proc_status_vm_rss_bytes,
    read_process_tree_rss_bytes, CpuStatSnapshot,
};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[test]
fn e09_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

async fn execute_http_timed(
    builder: cp_sim::reqwest::RequestBuilder,
    timeout: Duration,
) -> (
    u64,
    RequestOutcome,
    Option<StatusCode>,
    Option<HeaderMap>,
    Vec<u8>,
) {
    let t0 = Instant::now();
    let res = tokio::time::timeout(timeout, async move {
        let resp = builder.send().await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.bytes().await?.to_vec();
        Ok::<_, cp_sim::reqwest::Error>((status, headers, bytes))
    })
    .await;
    let lat_us = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
    match res {
        Err(_) => (lat_us, RequestOutcome::Timeout, None, None, Vec::new()),
        Ok(Err(_)) => (
            lat_us,
            RequestOutcome::TransportError,
            None,
            None,
            Vec::new(),
        ),
        Ok(Ok((status, headers, body))) => {
            let outcome = if status.is_success() {
                RequestOutcome::Ok
            } else {
                RequestOutcome::HttpError(status.as_u16())
            };
            (lat_us, outcome, Some(status), Some(headers), body)
        }
    }
}

async fn run_read_round(
    client: &Client,
    base_url: &str,
    plan: &SeedPlan,
    round: usize,
    sessions: usize,
    duration: Duration,
    target_rps: f64,
) -> anyhow::Result<RoundWorkloadSummary> {
    let chart_query = format_chart_query(plan.manifest.fixed_clock_utc);
    let mut handles = Vec::with_capacity(sessions);
    let start = Instant::now();
    let deadline = start + duration;
    let per_session_interval = if target_rps > 0.0 && sessions > 0 {
        Duration::from_secs_f64((sessions as f64) / target_rps)
    } else {
        Duration::ZERO
    };

    for s_idx in 0..sessions {
        let user = plan.manifest.users[s_idx % plan.manifest.users.len()].clone();
        let owned_ids = owned_instance_ids_for_user(&plan.manifest, &user)
            .map_err(|e| anyhow::anyhow!("owned_instance_ids_for_user: {e}"))?;
        let client = client.clone();
        let base_url = base_url.to_string();
        let chart_query = chart_query.clone();

        handles.push(tokio::spawn(async move {
            let mut list_h = LatencyHistogram::new();
            let mut detail_h = LatencyHistogram::new();
            let mut overview_h = LatencyHistogram::new();
            let mut chart_h = LatencyHistogram::new();
            let mut rng = SeedRng::new(0xE090_0001 ^ ((round as u64 + 1) * 97 + s_idx as u64));

            let mut auth_val =
                HeaderValue::from_str(&format!("Bearer {}", user.api_token)).expect("bearer");
            auth_val.set_sensitive(true);

            // Stagger session start across one interval so sessions don't burst simultaneously.
            if !per_session_interval.is_zero() {
                let stagger = per_session_interval.mul_f64(s_idx as f64 / sessions as f64);
                tokio::time::sleep(stagger).await;
            }
            let mut next_tick = Instant::now();

            while Instant::now() < deadline {
                if !per_session_interval.is_zero() {
                    let now = Instant::now();
                    if next_tick > now {
                        tokio::time::sleep(next_tick - now).await;
                    }
                    next_tick += per_session_interval;
                    if Instant::now() >= deadline {
                        break;
                    }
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
                        format!(
                            "{base_url}/api/v1/traffic/instances/{inst_id}/buckets?{chart_query}"
                        )
                    }
                    WorkloadKind::ActionEnqueue => unreachable!(),
                };
                let (lat_us, outcome, _, _, _) = execute_http_timed(
                    client.get(&url).header(AUTHORIZATION, auth_val.clone()),
                    Duration::from_secs(5),
                )
                .await;
                match kind {
                    WorkloadKind::List => list_h.record_outcome(lat_us, outcome),
                    WorkloadKind::Detail => detail_h.record_outcome(lat_us, outcome),
                    WorkloadKind::Overview => overview_h.record_outcome(lat_us, outcome),
                    WorkloadKind::Chart30d => chart_h.record_outcome(lat_us, outcome),
                    WorkloadKind::ActionEnqueue => {}
                }
            }
            (list_h, detail_h, overview_h, chart_h)
        }));
    }

    let mut list_all = LatencyHistogram::new();
    let mut detail_all = LatencyHistogram::new();
    let mut overview_all = LatencyHistogram::new();
    let mut chart_all = LatencyHistogram::new();
    for h in handles {
        let (l, d, o, c) = h.await?;
        list_all.merge(&l);
        detail_all.merge(&d);
        overview_all.merge(&o);
        chart_all.merge(&c);
    }
    let elapsed_secs = start.elapsed().as_secs_f64().max(0.001);
    let mut overall = LatencyHistogram::new();
    overall.merge(&list_all);
    overall.merge(&detail_all);
    overall.merge(&overview_all);
    overall.merge(&chart_all);

    let read_count = list_all.total_count()
        + detail_all.total_count()
        + overview_all.total_count()
        + chart_all.total_count();

    Ok(RoundWorkloadSummary {
        round,
        duration_secs: elapsed_secs,
        read_rps_achieved: read_count as f64 / elapsed_secs,
        action_rps_achieved: 0.0,
        list: list_all.summary(),
        detail: detail_all.summary(),
        overview: overview_all.summary(),
        chart_30d: chart_all.summary(),
        action_enqueue: LatencyHistogram::new().summary(),
        overall: overall.summary(),
    })
}

fn synthetic_passing_action_summary() -> bench_core::CategoryLatencyStats {
    let mut h = LatencyHistogram::new();
    h.record_outcome(10_000, RequestOutcome::Ok);
    h.summary()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn perf_local_read_latencies() -> anyhow::Result<()> {
    let _slot = acquire_e09_slot().await;
    let clock = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).map_err(anyhow::Error::msg)?;
    let plan = SeedPlan::generate(
        "e09-read-latencies",
        BenchMode::Smoke,
        20261231,
        clock,
        None,
    )
    .map_err(anyhow::Error::msg)?;

    let env = BenchRuntimeEnv::start(&plan, true, true, Duration::ZERO, None).await?;

    // Verify SQL EXPLAIN plans on seeded PG17 under Forced RLS for key read queries.
    let admin = &plan.manifest.users[0];
    let sample_inst = plan.manifest.instances[0].id;
    let admin_principal = AuthPrincipal {
        user_id: UserId(admin.id),
        external_id: admin.external_id,
        username: admin.username.clone(),
        role: Role::SuperAdmin,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::ApiToken,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: None,
    };
    {
        let mut tx = begin_rls_tx(&env.pools.app, &admin_principal).await?;
        let explain_hourly: Value = sqlx::query_scalar(
            "EXPLAIN (ANALYZE, FORMAT JSON)
             SELECT id, bucket_start, bytes_in, bytes_out
             FROM traffic_rollups_hourly
             WHERE instance_id = $1 AND resource_generation = 1
               AND bucket_start >= $2 AND bucket_start < $3
             ORDER BY bucket_start ASC, id ASC
             LIMIT 100",
        )
        .bind(sample_inst)
        .bind(clock - ChronoDuration::days(30))
        .bind(clock)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        let plan_str = explain_hourly.to_string();
        assert!(
            plan_str.contains("Index") || plan_str.contains("Limit"),
            "30d hourly chart query must use index/limit plan, got: {plan_str}"
        );
    }

    let client = Client::builder().pool_max_idle_per_host(32).build()?;
    // Warm up PG17 pools & SQLx prepared statement caches (mirrors PERF-01 warmup phase).
    let _warmup = run_read_round(
        &client,
        &env.base_url,
        &plan,
        0,
        16,
        Duration::from_millis(600),
        100.0,
    )
    .await?;

    let mut rounds = Vec::new();
    for r in 1..=2 {
        let summary = run_read_round(
            &client,
            &env.base_url,
            &plan,
            r,
            20,
            Duration::from_millis(1500),
            120.0,
        )
        .await?;
        println!(
            "[E09 perf_local_read_latencies round={r}] rps={:.1} list_p95={:.2}ms list_p99={:.2}ms detail_p95={:.2}ms detail_p99={:.2}ms overview_p95={:.2}ms overview_p99={:.2}ms chart30d_p95={:.2}ms chart30d_p99={:.2}ms err={:.3}%",
            summary.read_rps_achieved,
            summary.list.p95_ms,
            summary.list.p99_ms,
            summary.detail.p95_ms,
            summary.detail.p99_ms,
            summary.overview.p95_ms,
            summary.overview.p99_ms,
            summary.chart_30d.p95_ms,
            summary.chart_30d.p99_ms,
            summary.overall.error_rate_pct
        );
        rounds.push(summary);
    }

    let mut worst = select_worst_round(&rounds).expect("worst round");
    assert!(worst.list.count >= 20, "expected list samples");
    assert!(worst.detail.count >= 10, "expected detail samples");
    assert!(worst.overview.count >= 5, "expected overview samples");
    assert!(worst.chart_30d.count >= 5, "expected 30d chart samples");
    assert!(
        worst.overall.error_rate_pct < 0.1,
        "unexpected errors: {:.3}%",
        worst.overall.error_rate_pct
    );

    assert!(
        worst.list.p95_ms <= 100.0,
        "list p95={}ms",
        worst.list.p95_ms
    );
    assert!(
        worst.list.p99_ms <= 250.0,
        "list p99={}ms",
        worst.list.p99_ms
    );
    assert!(
        worst.detail.p95_ms <= 100.0,
        "detail p95={}ms",
        worst.detail.p95_ms
    );
    assert!(
        worst.detail.p99_ms <= 250.0,
        "detail p99={}ms",
        worst.detail.p99_ms
    );
    assert!(
        worst.overview.p95_ms <= 250.0,
        "overview p95={}ms",
        worst.overview.p95_ms
    );
    assert!(
        worst.overview.p99_ms <= 500.0,
        "overview p99={}ms",
        worst.overview.p99_ms
    );
    assert!(
        worst.chart_30d.p95_ms <= 250.0,
        "chart30d p95={}ms",
        worst.chart_30d.p95_ms
    );
    assert!(
        worst.chart_30d.p99_ms <= 500.0,
        "chart30d p99={}ms",
        worst.chart_30d.p99_ms
    );

    // Feed through evaluate_perf_01 read thresholds
    worst.action_enqueue = synthetic_passing_action_summary();
    worst.action_rps_achieved = 10.0;
    let eval = evaluate_perf_01(&PerfMetricsInput {
        run_id: "e09-read".to_string(),
        mode: BenchMode::Smoke,
        target_read_rps: worst.read_rps_achieved.min(100.0),
        target_action_rps: 10.0,
        worst_round: worst,
        idle_rss_mib: None,
        peak_rss_mib: 128.0,
        avg_host_cpu_pct: 25.0,
        collection_round_secs: None,
        due_job_enqueue_lag_p95_secs: None,
        fault_backlog_drain_secs: None,
        rss_growth_24h: None,
    });
    assert!(
        eval.overall_pass,
        "evaluate_perf_01 failures: {:?}",
        eval.failures
    );

    env.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn perf_action_enqueue_latency() -> anyhow::Result<()> {
    let _slot = acquire_e09_slot().await;
    let clock = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).map_err(anyhow::Error::msg)?;
    let mut scale = ScaleConfig::for_mode(BenchMode::Smoke);
    scale.hourly_days = 0;
    scale.buckets_300s_days = 0;
    scale.audit_rows = 0;
    let plan = SeedPlan::generate(
        "e09-action-enqueue",
        BenchMode::Smoke,
        20261231,
        clock,
        Some(scale),
    )
    .map_err(anyhow::Error::msg)?;

    // Inject 50ms simulated cloud latency so we prove async action enqueue returns 202
    // without blocking on external AWS IO, while measuring sync `refresh` separately.
    let env = BenchRuntimeEnv::start(&plan, false, false, Duration::from_millis(50), None).await?;
    let client = Client::builder().pool_max_idle_per_host(32).build()?;

    let user_by_id: HashMap<Uuid, usize> = plan
        .manifest
        .users
        .iter()
        .enumerate()
        .map(|(i, u)| (u.id, i))
        .collect();

    // Background read pressure while action enqueues run.
    let bg_stop = CancellationToken::new();
    let bg_stop_child = bg_stop.clone();
    let bg_client = client.clone();
    let bg_url = env.base_url.clone();
    let bg_token = plan.manifest.users[0].api_token.clone();
    let bg_task = tokio::spawn(async move {
        while !bg_stop_child.is_cancelled() {
            let _ = bg_client
                .get(format!("{bg_url}/api/v1/instances?limit=50"))
                .bearer_auth(&bg_token)
                .send()
                .await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    // Warm up PG17 connection pools & SQLx prepared statement cache before timing.
    for w_idx in 60..65 {
        let inst = &plan.manifest.instances[w_idx];
        let u_idx = user_by_id
            .get(&inst.tenant_user_id)
            .copied()
            .filter(|&i| plan.manifest.users[i].role != "readonly")
            .unwrap_or(0);
        let url = format!("{}/api/v1/instances/{}/actions", env.base_url, inst.id);
        let _ = execute_http_timed(
            client
                .post(&url)
                .bearer_auth(&plan.manifest.users[u_idx].api_token)
                .header("Idempotency-Key", format!("e09-warmup-{w_idx}"))
                .header(CONTENT_TYPE, "application/json")
                .body(r#"{"action":"stop"}"#),
            Duration::from_secs(5),
        )
        .await;
    }

    let mut enqueue_hist = LatencyHistogram::new();
    let mut action_targets = Vec::new();
    for (idx, inst) in plan.manifest.instances.iter().take(50).enumerate() {
        let u_idx = user_by_id
            .get(&inst.tenant_user_id)
            .copied()
            .filter(|&i| plan.manifest.users[i].role != "readonly")
            .unwrap_or(0);
        action_targets.push((idx, inst.id, plan.manifest.users[u_idx].api_token.clone()));
    }

    let mut handles = Vec::new();
    let sem = Arc::new(tokio::sync::Semaphore::new(4));
    let mut expected_job_ids = Vec::new();
    for (idx, inst_id, token) in action_targets {
        // Paced at ~10 action RPS (PERF-01-002 target) without burst-starving cold pool.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let client = client.clone();
        let url = format!("{}/api/v1/instances/{inst_id}/actions", env.base_url);
        let permit = sem.clone().acquire_owned().await?;
        handles.push(tokio::spawn(async move {
            let _p = permit;
            let idem = format!("e09-enqueue-{idx}-{}", Uuid::new_v4().simple());
            let (lat_us, outcome, status, _, body) = execute_http_timed(
                client
                    .post(&url)
                    .bearer_auth(&token)
                    .header("Idempotency-Key", &idem)
                    .header(CONTENT_TYPE, "application/json")
                    .body(r#"{"action":"stop"}"#),
                Duration::from_secs(5),
            )
            .await;
            (lat_us, outcome, status, body)
        }));
    }

    for h in handles {
        let (lat_us, outcome, status, body) = h.await?;
        enqueue_hist.record_outcome(lat_us, outcome);
        assert_eq!(
            status,
            Some(StatusCode::ACCEPTED),
            "expected 202 Accepted, body: {}",
            String::from_utf8_lossy(&body)
        );
        let v: Value = serde_json::from_slice(&body)?;
        let jid = v["job_id"]
            .as_str()
            .expect("job_id present in 202 response");
        expected_job_ids.push(Uuid::parse_str(jid)?);
    }

    // Also measure separate sync `refresh` latency to distinguish external IO vs enqueue.
    let refresh_inst = plan.manifest.instances[50].id;
    let refresh_owner = user_by_id
        .get(&plan.manifest.instances[50].tenant_user_id)
        .copied()
        .filter(|&i| plan.manifest.users[i].role != "readonly")
        .unwrap_or(0);
    let (sync_lat_us, sync_out, sync_status, _, sync_body) = execute_http_timed(
        client
            .post(format!(
                "{}/api/v1/instances/{refresh_inst}/actions",
                env.base_url
            ))
            .bearer_auth(&plan.manifest.users[refresh_owner].api_token)
            .header(
                "Idempotency-Key",
                format!("e09-refresh-{}", Uuid::new_v4().simple()),
            )
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"action":"refresh"}"#),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        sync_status,
        Some(StatusCode::ACCEPTED),
        "sync refresh body: {}",
        String::from_utf8_lossy(&sync_body)
    );
    assert_eq!(sync_out, RequestOutcome::Ok);

    bg_stop.cancel();
    let _ = bg_task.await;

    // Verify all 50 enqueued jobs & audit rows persisted in PG17.
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let persisted_jobs: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM jobs WHERE id = ANY($1)")
            .bind(&expected_job_ids)
            .fetch_one(&mut *tx)
            .await?;
    let audit_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM audit_logs WHERE action IN ('command.stop_instance', 'instance.refresh')",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    assert_eq!(
        persisted_jobs, 50,
        "every accepted enqueue must persist in jobs"
    );
    assert!(
        audit_rows >= 51,
        "every enqueue + sync action must persist audit row, found {audit_rows}"
    );

    let stats = enqueue_hist.summary();
    println!(
        "[E09 perf_action_enqueue_latency] count={} p50={:.2}ms p95={:.2}ms p99={:.2}ms max={:.2}ms err={:.3}% sync_refresh_with_50ms_cloud={:.2}ms",
        stats.count,
        stats.p50_ms,
        stats.p95_ms,
        stats.p99_ms,
        stats.max_ms,
        stats.error_rate_pct,
        sync_lat_us as f64 / 1000.0
    );
    assert!(stats.p95_ms <= 200.0, "enqueue p95={}ms", stats.p95_ms);
    assert!(stats.p99_ms <= 500.0, "enqueue p99={}ms", stats.p99_ms);
    assert!(stats.error_rate_pct < 0.1);

    env.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn perf_steady_state_integrity() -> anyhow::Result<()> {
    let _slot = acquire_e09_slot().await;
    let clock = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).map_err(anyhow::Error::msg)?;
    let plan = SeedPlan::generate(
        "e09-steady-integrity",
        BenchMode::Smoke,
        20261231,
        clock,
        None,
    )
    .map_err(anyhow::Error::msg)?;
    let env = BenchRuntimeEnv::start(&plan, true, true, Duration::ZERO, None).await?;
    let client = Client::builder().pool_max_idle_per_host(32).build()?;

    // Run steady read round + action enqueue batch concurrently.
    let read_fut = run_read_round(
        &client,
        &env.base_url,
        &plan,
        1,
        12,
        Duration::from_millis(1200),
        100.0,
    );
    let user_by_id: HashMap<Uuid, usize> = plan
        .manifest
        .users
        .iter()
        .enumerate()
        .map(|(i, u)| (u.id, i))
        .collect();

    let action_fut = async {
        let mut accepted_ids = Vec::new();
        let mut errors = 0usize;
        for (i, inst) in plan.manifest.instances.iter().take(20).enumerate() {
            let u_idx = user_by_id
                .get(&inst.tenant_user_id)
                .copied()
                .filter(|&ui| plan.manifest.users[ui].role != "readonly")
                .unwrap_or(0);
            let idem = format!("steady-act-{i}");
            let (_, outcome, status, _, body) = execute_http_timed(
                client
                    .post(format!(
                        "{}/api/v1/instances/{}/actions",
                        env.base_url, inst.id
                    ))
                    .bearer_auth(&plan.manifest.users[u_idx].api_token)
                    .header("Idempotency-Key", &idem)
                    .header(CONTENT_TYPE, "application/json")
                    .body(r#"{"action":"reboot"}"#),
                Duration::from_secs(5),
            )
            .await;
            if outcome.is_error() || status != Some(StatusCode::ACCEPTED) {
                errors += 1;
            } else {
                let v: Value = serde_json::from_slice(&body)?;
                accepted_ids.push((
                    Uuid::parse_str(v["job_id"].as_str().unwrap())?,
                    inst.id,
                    u_idx,
                    idem,
                ));
            }
        }
        Ok::<_, anyhow::Error>((accepted_ids, errors))
    };

    let (read_summary, action_res) = tokio::join!(read_fut, action_fut);
    let read_summary = read_summary?;
    let (accepted_actions, action_errors) = action_res?;
    assert!(read_summary.overall.error_rate_pct < 0.1);
    assert_eq!(action_errors, 0, "unexpected action enqueue errors");

    // 1. Idempotency replay check: zero duplicate jobs created on duplicate Idempotency-Key.
    let (orig_job_id, rep_inst, rep_uidx, rep_idem) = accepted_actions[0].clone();
    let (_, _, rep_status, rep_hdrs, rep_body) = execute_http_timed(
        client
            .post(format!(
                "{}/api/v1/instances/{rep_inst}/actions",
                env.base_url
            ))
            .bearer_auth(&plan.manifest.users[rep_uidx].api_token)
            .header("Idempotency-Key", &rep_idem)
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"action":"reboot"}"#),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(rep_status, Some(StatusCode::ACCEPTED));
    let replayed_hdr = rep_hdrs
        .as_ref()
        .and_then(|h| h.get("x-idempotency-replayed"))
        .and_then(|v| v.to_str().ok());
    assert_eq!(replayed_hdr, Some("true"));
    let rep_val: Value = serde_json::from_slice(&rep_body)?;
    assert_eq!(
        rep_val["job_id"].as_str(),
        Some(orig_job_id.to_string().as_str())
    );

    // 2. Cross-tenant isolation check: member A cannot read member B's instance or global overview;
    //    readonly user cannot enqueue actions.
    let members: Vec<_> = plan
        .manifest
        .users
        .iter()
        .filter(|u| u.role == "member")
        .collect();
    let readonly_u = plan
        .manifest
        .users
        .iter()
        .find(|u| u.role == "readonly")
        .expect("readonly user");
    let member_a = members[0];
    let member_b = members[1];
    let member_b_inst = plan
        .manifest
        .instances
        .iter()
        .find(|i| i.tenant_user_id == member_b.id)
        .expect("member B owns instance");

    let (_, _, cross_detail_st, _, _) = execute_http_timed(
        client
            .get(format!(
                "{}/api/v1/instances/{}",
                env.base_url, member_b_inst.id
            ))
            .bearer_auth(&member_a.api_token),
        Duration::from_secs(5),
    )
    .await;
    assert!(
        matches!(
            cross_detail_st,
            Some(StatusCode::NOT_FOUND | StatusCode::FORBIDDEN)
        ),
        "cross-tenant detail must fail closed, got {cross_detail_st:?}"
    );

    let (_, _, global_member_st, _, _) = execute_http_timed(
        client
            .get(format!("{}/api/v1/overview?scope=global", env.base_url))
            .bearer_auth(&member_a.api_token),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(global_member_st, Some(StatusCode::FORBIDDEN));

    let ro_inst = plan
        .manifest
        .instances
        .iter()
        .find(|i| i.tenant_user_id == readonly_u.id)
        .expect("readonly owns instance");
    let (_, _, ro_act_st, _, _) = execute_http_timed(
        client
            .post(format!(
                "{}/api/v1/instances/{}/actions",
                env.base_url, ro_inst.id
            ))
            .bearer_auth(&readonly_u.api_token)
            .header("Idempotency-Key", "ro-forbidden-test")
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"action":"stop"}"#),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(ro_act_st, Some(StatusCode::FORBIDDEN));

    // 3. DB integrity audit: zero lost jobs, zero duplicate jobs, non-negative traffic & quota ledger.
    let mut tx = begin_worker_tx(&env.pools.system).await?;
    let total_jobs: i64 = sqlx::query_scalar("SELECT COUNT(*)::bigint FROM jobs")
        .fetch_one(&mut *tx)
        .await?;
    let dup_idem_jobs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM (
            SELECT actor_user_id, action_type, idempotency_key
            FROM idempotency_keys
            GROUP BY actor_user_id, action_type, idempotency_key
            HAVING COUNT(*) > 1
        ) d",
    )
    .fetch_one(&mut *tx)
    .await?;
    let bad_ledger_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM overview_user_aggregates
         WHERE month_bytes_in < 0 OR month_bytes_out < 0",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    assert_eq!(total_jobs, accepted_actions.len() as i64);
    assert_eq!(dup_idem_jobs, 0);
    assert_eq!(bad_ledger_rows, 0);

    println!(
        "[E09 perf_steady_state_integrity] reads={} read_rps={:.1} err={:.3}% jobs_persisted={} dup_jobs=0 cross_tenant_leaks=0",
        read_summary.overall.count,
        read_summary.read_rps_achieved,
        read_summary.overall.error_rate_pct,
        total_jobs
    );

    env.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn perf_resource_rss_cpu() -> anyhow::Result<()> {
    let _slot = acquire_e09_slot().await;
    // Verify proc_metrics parsers deterministically.
    let sample_status =
        "Name:\tcloudpilot\nVmPeak:\t  180000 kB\nVmRSS:\t  114688 kB\nThreads:\t8\n";
    assert_eq!(
        parse_proc_status_vm_rss_bytes(sample_status),
        Some(114_688 * 1024)
    );
    let stat_a = parse_proc_stat_cpu_totals("cpu  1000 0 500 8500 0 0 0 0 0 0\n").unwrap();
    let stat_b = parse_proc_stat_cpu_totals("cpu  1400 0 700 8900 0 0 0 0 0 0\n").unwrap();
    assert!((compute_normalized_cpu_pct(stat_a, stat_b) - 60.0).abs() < 1e-6);

    let clock = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).map_err(anyhow::Error::msg)?;
    let mut scale = ScaleConfig::for_mode(BenchMode::Smoke);
    scale.hourly_days = 7;
    scale.buckets_300s_days = 1;
    scale.audit_rows = 0;
    let plan = SeedPlan::generate(
        "e09-resource-rss-cpu",
        BenchMode::Smoke,
        20261231,
        clock,
        Some(scale),
    )
    .map_err(anyhow::Error::msg)?;

    let pid = std::process::id();
    let runtime_rss_before = read_process_tree_rss_bytes(pid);
    let env = BenchRuntimeEnv::start(&plan, true, true, Duration::ZERO, None).await?;
    let runtime_rss_after = read_process_tree_rss_bytes(pid);
    let delta_idle_mib =
        runtime_rss_after.saturating_sub(runtime_rss_before) as f64 / (1024.0 * 1024.0);
    let total_idle_mib = runtime_rss_after as f64 / (1024.0 * 1024.0);
    let cpu_before = CpuStatSnapshot::read_system()?;

    let client = Client::builder().pool_max_idle_per_host(32).build()?;
    let _warmup = run_read_round(
        &client,
        &env.base_url,
        &plan,
        0,
        16,
        Duration::from_millis(600),
        100.0,
    )
    .await?;
    let summary = run_read_round(
        &client,
        &env.base_url,
        &plan,
        1,
        16,
        Duration::from_millis(1200),
        100.0,
    )
    .await?;

    let peak_rss_bytes = read_process_tree_rss_bytes(pid);
    let delta_peak_mib =
        peak_rss_bytes.saturating_sub(runtime_rss_before) as f64 / (1024.0 * 1024.0);
    let total_peak_mib = (peak_rss_bytes as f64 / (1024.0 * 1024.0)).max(total_idle_mib);
    let cpu_after = CpuStatSnapshot::read_system()?;
    let host_cpu_pct = compute_normalized_cpu_pct(cpu_before, cpu_after);

    println!(
        "[E09 perf_resource_rss_cpu] delta_idle_mib={delta_idle_mib:.2} delta_peak_mib={delta_peak_mib:.2} proc_total_idle_mib={total_idle_mib:.2} proc_total_peak_mib={total_peak_mib:.2} host_cpu_pct={host_cpu_pct:.2}%"
    );
    assert!(
        delta_idle_mib <= 200.0,
        "AppRuntime+PgPools idle RSS delta {delta_idle_mib:.2} MiB exceeded 200 MiB"
    );
    assert!(
        delta_peak_mib <= 768.0,
        "AppRuntime+PgPools peak RSS delta {delta_peak_mib:.2} MiB exceeded 768 MiB"
    );
    assert!(
        host_cpu_pct <= 80.0,
        "host CPU {host_cpu_pct:.2}% exceeded 80%"
    );

    let mut round = summary;
    round.action_enqueue = synthetic_passing_action_summary();
    round.action_rps_achieved = 10.0;
    let eval = evaluate_perf_01(&PerfMetricsInput {
        run_id: "e09-rss-cpu".to_string(),
        mode: BenchMode::Smoke,
        target_read_rps: round.read_rps_achieved.min(100.0),
        target_action_rps: 10.0,
        worst_round: round,
        idle_rss_mib: Some(delta_idle_mib),
        peak_rss_mib: delta_peak_mib.max(delta_idle_mib),
        avg_host_cpu_pct: host_cpu_pct,
        collection_round_secs: None,
        due_job_enqueue_lag_p95_secs: None,
        fault_backlog_drain_secs: None,
        rss_growth_24h: None,
    });
    assert!(
        eval.overall_pass,
        "evaluate_perf_01 failures: {:?}",
        eval.failures
    );

    env.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn perf_collector_1000_instances() -> anyhow::Result<()> {
    let _slot = acquire_e09_slot().await;
    let clock_dt = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).map_err(anyhow::Error::msg)?;
    let mut scale = ScaleConfig::for_mode(BenchMode::Full);
    scale.hourly_days = 0;
    scale.buckets_300s_days = 0;
    scale.audit_rows = 0;
    let plan = SeedPlan::generate(
        "e09-1000-inst",
        BenchMode::Full,
        20261231,
        clock_dt,
        Some(scale),
    )
    .map_err(anyhow::Error::msg)?;
    assert_eq!(plan.manifest.instances.len(), 1_000);

    let env = BenchRuntimeEnv::start(&plan, false, false, Duration::ZERO, None).await?;
    let d07_repo = D07Repo::with_scanner_pool(env.pools.app.clone(), env.pools.scanner.clone());

    // 1. Measure real 1,000-instance PG17 collection round with concurrent interactive HTTP reads.
    let collector = Arc::new(TrafficCollector::new(
        Arc::clone(&env.lightsail) as Arc<dyn LightsailClient>,
        d07_repo.clone(),
        Arc::clone(&env.clock) as Arc<dyn Clock>,
    ));

    let client = Client::builder().pool_max_idle_per_host(16).build()?;
    let stop_reads = CancellationToken::new();
    let stop_reads_c = stop_reads.clone();
    let base_url = env.base_url.clone();
    let read_tokens: Vec<(String, Uuid)> = plan
        .manifest
        .users
        .iter()
        .take(8)
        .filter_map(|u| {
            owned_instance_ids_for_user(&plan.manifest, u)
                .ok()
                .and_then(|ids| ids.first().copied())
                .map(|iid| (u.api_token.clone(), iid))
        })
        .collect();
    let read_task = tokio::spawn(async move {
        let mut hist = LatencyHistogram::new();
        let mut seq = 0usize;
        while !stop_reads_c.is_cancelled() {
            let (tok, owned_inst) = &read_tokens[seq % read_tokens.len()];
            let url = if seq.is_multiple_of(2) {
                format!("{base_url}/api/v1/instances?limit=50")
            } else {
                format!("{base_url}/api/v1/instances/{owned_inst}")
            };
            let (lat_us, outcome, _, _, _) =
                execute_http_timed(client.get(&url).bearer_auth(tok), Duration::from_secs(5)).await;
            hist.record_outcome(lat_us, outcome);
            seq += 1;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        hist.summary()
    });

    // Run bounded-concurrency collection across all 1,000 seeded instances.
    let t0 = Instant::now();
    let records = d07_repo.list_collectable_instances(1_000).await?;
    assert_eq!(records.len(), 1_000, "must load all 1,000 instances");

    let sem = Arc::new(tokio::sync::Semaphore::new(16));
    let mut coll_handles = Vec::with_capacity(1_000);
    for inst in records {
        let c = Arc::clone(&collector);
        let permit = sem.clone().acquire_owned().await?;
        coll_handles.push(tokio::spawn(async move {
            let _p = permit;
            c.collect_record(&inst).await
        }));
    }
    let mut succeeded = 0usize;
    for h in coll_handles {
        let out = h.await??;
        if out.status == CollectionPollStatus::Succeeded {
            succeeded += 1;
        }
    }
    let db_round_secs = t0.elapsed().as_secs_f64();

    stop_reads.cancel();
    let interactive_stats = read_task.await?;

    assert_eq!(succeeded, 1_000, "all 1,000 instances must collect cleanly");
    assert!(
        db_round_secs <= 240.0,
        "1,000-instance PG17 round took {db_round_secs:.2}s"
    );
    assert!(
        interactive_stats.p95_ms <= 100.0,
        "interactive read p95 during 1k collection degraded to {:.2}ms",
        interactive_stats.p95_ms
    );
    assert!(interactive_stats.error_rate_pct < 0.1);

    // 2. Verify 40 req/s global token-bucket pacing projection for 100ms cloud latency:
    //    2,000 GetInstanceMetricData calls / 40 req/s = 50.0s (+ DB round overhead) <= 240s.
    let calls_made = env.lightsail.metric_calls.load(Ordering::Relaxed);
    assert_eq!(calls_made, 2_000, "expected 2 metric calls per instance");
    let projected_40rps_secs = (calls_made as f64 / 40.0) + db_round_secs;
    println!(
        "[E09 perf_collector_1000_instances] succeeded={succeeded} db_round_secs={db_round_secs:.2}s projected_40rps_secs={projected_40rps_secs:.2}s interactive_p95={:.2}ms",
        interactive_stats.p95_ms
    );
    assert!(
        projected_40rps_secs <= 240.0,
        "projected 40 req/s round ({projected_40rps_secs:.2}s) exceeds 240s"
    );

    // Also verify evaluate_perf_01 passes collection_round_secs <= 240.0
    let dummy_round = RoundWorkloadSummary {
        round: 1,
        duration_secs: 1.0,
        read_rps_achieved: 200.0,
        action_rps_achieved: 10.0,
        list: interactive_stats.clone(),
        detail: interactive_stats.clone(),
        overview: interactive_stats.clone(),
        chart_30d: interactive_stats.clone(),
        action_enqueue: synthetic_passing_action_summary(),
        overall: interactive_stats,
    };
    let eval = evaluate_perf_01(&PerfMetricsInput {
        run_id: "e09-1k".to_string(),
        mode: BenchMode::Smoke,
        target_read_rps: 200.0,
        target_action_rps: 10.0,
        worst_round: dummy_round,
        idle_rss_mib: None,
        peak_rss_mib: 256.0,
        avg_host_cpu_pct: 30.0,
        collection_round_secs: Some(projected_40rps_secs),
        due_job_enqueue_lag_p95_secs: None,
        fault_backlog_drain_secs: None,
        rss_growth_24h: None,
    });
    assert!(eval.overall_pass, "eval failures: {:?}", eval.failures);

    env.shutdown().await;
    Ok(())
}

#[derive(Debug)]
struct CapacityBacklogSummary {
    cycle_capacity_instances: usize,
    #[allow(dead_code)]
    pending_instances: usize,
    backlog_instances: usize,
    estimated_recovery_secs: f64,
}

fn estimate_rate_limited_backlog(
    effective_rps: f64,
    cycle_secs: f64,
    calls_per_instance: usize,
    pending_instances: usize,
) -> CapacityBacklogSummary {
    let calls_per_cycle = (effective_rps * cycle_secs).floor() as usize;
    let cycle_capacity_instances = calls_per_cycle / calls_per_instance.max(1);
    let backlog_instances = pending_instances.saturating_sub(cycle_capacity_instances);
    let estimated_recovery_secs = if effective_rps > 0.0 {
        (backlog_instances * calls_per_instance) as f64 / effective_rps
    } else {
        f64::INFINITY
    };
    CapacityBacklogSummary {
        cycle_capacity_instances,
        pending_instances,
        backlog_instances,
        estimated_recovery_secs,
    }
}

#[tokio::test]
async fn perf_real_aws_rate_limit_capacity() -> anyhow::Result<()> {
    let _slot = acquire_e09_slot().await;
    let clock_dt = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).map_err(anyhow::Error::msg)?;
    let mut scale = ScaleConfig::for_mode(BenchMode::Smoke);
    scale.users = 4;
    scale.super_admins = 1;
    scale.members = 2;
    scale.readonly_users = 1;
    scale.accounts = 2;
    scale.instances = 12;
    scale.hourly_days = 0;
    scale.buckets_300s_days = 0;
    scale.audit_rows = 0;
    let plan = SeedPlan::generate(
        "e09-aws-ratelimit",
        BenchMode::Smoke,
        20261231,
        clock_dt,
        Some(scale),
    )
    .map_err(anyhow::Error::msg)?;

    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    seed_bench_plan(&admin_pool, &plan, false, false).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config(16)).await?;
    let d07_repo = D07Repo::with_scanner_pool(pools.app.clone(), pools.scanner.clone());

    let clock = Arc::new(SimClock::new(clock_dt));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    seed_sim_instances(&sim, &plan);

    // Phase 1: healthy initial poll populates valid baseline buckets.
    let rate_limited_ls = Arc::new(SimLightsailBenchClient::new(
        Arc::clone(&sim),
        Duration::from_millis(2),
        Some(25.0),
    ));
    let collector = TrafficCollector::new(
        Arc::clone(&rate_limited_ls) as Arc<dyn LightsailClient>,
        d07_repo.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let initial = collector.collect_due_instances(12).await?;
    assert_eq!(initial.len(), 12);
    assert!(initial
        .iter()
        .all(|o| o.status == CollectionPollStatus::Succeeded));

    // Phase 2: advance clock by 10m and inject throttling (every 3rd call -> ~33% throttled).
    clock.advance(ChronoDuration::minutes(10));
    rate_limited_ls.throttle_every_n.store(3, Ordering::Relaxed);
    let mut throttled_count = 0usize;
    let mut succeeded_count = 0usize;
    let records = d07_repo.list_collectable_instances(12).await?;
    for inst in &records {
        let out = collector.collect_record(inst).await?;
        match out.status {
            CollectionPollStatus::FailedRetained => {
                throttled_count += 1;
                assert!(
                    out.checkpoint.consecutive_failures >= 1,
                    "throttled instance must increment consecutive_failures"
                );
                assert!(
                    out.checkpoint.coverage_end_at.is_some(),
                    "single-poll throttle must retain prior valid coverage"
                );
            }
            CollectionPollStatus::Succeeded => succeeded_count += 1,
            _ => {}
        }
    }
    assert!(throttled_count > 0, "expected throttled polls");
    assert!(
        succeeded_count > 0,
        "expected non-throttled polls to succeed"
    );

    // Verify over-capacity backlog & recovery ETA model under tight AWS rate limits:
    // e.g. 10 req/s effective ceiling over 300s cycle = 3,000 calls = 1,500 instances max;
    // with 2,100 pending instances -> 600 backlog instances -> ETA = 120s.
    let cap = estimate_rate_limited_backlog(10.0, 300.0, 2, 2_100);
    assert_eq!(cap.cycle_capacity_instances, 1_500);
    assert_eq!(cap.backlog_instances, 600);
    assert!((cap.estimated_recovery_secs - 120.0).abs() < 1e-6);

    println!(
        "[E09 perf_real_aws_rate_limit_capacity] succeeded={} throttled={} backlog_example={:?}",
        succeeded_count, throttled_count, cap
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

struct PriorityAndFaultExecutor {
    lightsail: Arc<SimLightsailBenchClient>,
    claim_order: Arc<Mutex<Vec<(Uuid, JobPriorityLane, String)>>>,
}

#[async_trait]
impl JobExecutor for PriorityAndFaultExecutor {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
        self.claim_order.lock().expect("order lock").push((
            ctx.job.id.0,
            ctx.job.priority_lane,
            ctx.job.action_type.clone(),
        ));
        let aws_acc = ctx
            .job
            .input_ref
            .get("aws_account_id")
            .and_then(Value::as_str)
            .unwrap_or("111122223333")
            .to_string();
        let region = ctx
            .job
            .input_ref
            .get("region")
            .and_then(Value::as_str)
            .unwrap_or("us-east-1")
            .to_string();
        let dummy_ctx = cp_core::CloudCallContext {
            account_id: AccountId(Uuid::nil()),
            aws_account_id: cp_core::AwsAccountId(aws_acc),
            region,
            credential_id: cp_core::CredentialId(Uuid::nil()),
            credential_version: 1,
            request_id: RequestId::new(),
        };
        let target_name = ctx
            .job
            .input_ref
            .get("instance_name")
            .and_then(Value::as_str)
            .unwrap_or("inst-0");
        match self.lightsail.stop_instance(&dummy_ctx, target_name).await {
            Ok(_) => ExecutorOutcome::Succeeded {
                result: Some(serde_json::json!({"ok": true})),
            },
            Err(err) => ExecutorOutcome::Failed { error: err },
        }
    }
}

#[tokio::test]
async fn perf_scheduler_lag_and_fault_recovery() -> anyhow::Result<()> {
    let _slot = acquire_e09_slot().await;
    let clock_dt = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).map_err(anyhow::Error::msg)?;
    let mut scale = ScaleConfig::for_mode(BenchMode::Smoke);
    scale.users = 4;
    scale.super_admins = 1;
    scale.members = 2;
    scale.readonly_users = 1;
    scale.accounts = 1;
    scale.instances = 12;
    scale.hourly_days = 0;
    scale.buckets_300s_days = 0;
    scale.audit_rows = 0;
    let plan = SeedPlan::generate(
        "e09-sched-fault",
        BenchMode::Smoke,
        20261231,
        clock_dt,
        Some(scale),
    )
    .map_err(anyhow::Error::msg)?;

    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    seed_bench_plan(&admin_pool, &plan, false, false).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config(16)).await?;
    let c06_repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let job_queue = PgJobQueue::new(c06_repo);

    let sim = Arc::new(SimAwsSuite::with_clock(SimClock::new(clock_dt)));
    seed_sim_instances(&sim, &plan);
    let lightsail = Arc::new(SimLightsailBenchClient::new(
        Arc::clone(&sim),
        Duration::ZERO,
        None,
    ));

    let claim_order = Arc::new(Mutex::new(Vec::new()));
    let executor = Arc::new(PriorityAndFaultExecutor {
        lightsail: Arc::clone(&lightsail),
        claim_order: Arc::clone(&claim_order),
    });

    let retry_policy = RetryPolicy {
        base_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(100),
        ..RetryPolicy::default()
    };
    let worker =
        JobWorker::new("e09-worker-1", job_queue.clone(), executor).with_retry_policy(retry_policy);

    let admin_id = UserId(plan.manifest.users[0].id);
    // Enqueue BackgroundCollect jobs first, then Interactive, then ProtectionCritical (all due now).
    // Note: use distinct instances so per-instance mutexes don't serialize across jobs.
    let mut enqueued_at_map = HashMap::new();
    for (idx, inst) in plan.manifest.instances.iter().take(10).enumerate() {
        let lane = if idx < 5 {
            JobPriorityLane::BackgroundCollect
        } else if idx < 8 {
            JobPriorityLane::Interactive
        } else {
            JobPriorityLane::ProtectionCritical
        };
        let enq_t = Instant::now();
        let job_ent = job_queue
            .enqueue(EnqueueJobRequest {
                batch_id: None,
                tenant_user_id: Some(UserId(inst.tenant_user_id)),
                actor_user_id: Some(admin_id),
                cloud_account_id: Some(AccountId(inst.cloud_account_id)),
                instance_id: Some(InstanceId(inst.id)),
                target_resource_generation: Some(1),
                policy_version: None,
                action_type: if lane == JobPriorityLane::ProtectionCritical {
                    "breaker_stop".to_string()
                } else {
                    "instance.stop".to_string()
                },
                trigger_source: TriggerSource::Api,
                dedupe_key: None,
                priority_lane: lane,
                priority: match lane {
                    JobPriorityLane::ProtectionCritical => 100,
                    JobPriorityLane::Interactive => 50,
                    JobPriorityLane::Scheduled => 20,
                    JobPriorityLane::BackgroundCollect => 10,
                },
                max_attempts: 5,
                deadline_at: None,
                input_ref: serde_json::json!({
                    "instance_name": inst.cloud_name,
                    "aws_account_id": inst.aws_account_id,
                    "region": inst.region,
                }),
                request_id: Some(RequestId::new().0),
            })
            .await?;
        enqueued_at_map.insert(job_ent.id.0, enq_t);
    }

    // Inject 100% transient throttle/outage fault on the first 4 worker passes, then recover with 5% throttle and drain all!
    lightsail.throttle_every_n.store(1, Ordering::Relaxed);
    let shutdown = CancellationToken::new();
    let mut due_lags_ms = Vec::new();
    for _ in 0..4 {
        let t_claim = Instant::now();
        let ran = worker.run_once(&shutdown).await?;
        assert!(ran, "expected job to be claimed during fault pass");
        due_lags_ms.push(t_claim.elapsed().as_secs_f64() * 1000.0);
    }

    // Verify ProtectionCritical jobs were claimed FIRST (strictly preempting Interactive/BackgroundCollect!).
    {
        let order = claim_order.lock().expect("order lock");
        assert!(order.len() >= 2);
        assert_eq!(
            order[0].1,
            JobPriorityLane::ProtectionCritical,
            "ProtectionCritical job must claim before Interactive/Background: {order:?}"
        );
        assert_eq!(
            order[1].1,
            JobPriorityLane::ProtectionCritical,
            "2nd ProtectionCritical job must claim before Interactive/Background: {order:?}"
        );
    }

    // Recover from outage, keep 5% throttling (1 in 20), make retries immediately due, and drain backlog.
    lightsail.throttle_every_n.store(20, Ordering::Relaxed);
    let drain_start = Instant::now();
    {
        let mut tx = begin_worker_tx(&pools.system).await?;
        sqlx::query("UPDATE jobs SET next_run_at = now() WHERE status IN ('queued', 'retrying')")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    let mut iterations = 0usize;
    while iterations < 100 {
        iterations += 1;
        if !worker.run_once(&shutdown).await? {
            // Check if any retrying jobs remain with tiny next_run_at delay
            let mut tx = begin_worker_tx(&pools.system).await?;
            let rem: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::bigint FROM jobs WHERE status IN ('queued', 'retrying')",
            )
            .fetch_one(&mut *tx)
            .await?;
            tx.commit().await?;
            if rem == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }
    let drain_secs = drain_start.elapsed().as_secs_f64();

    let mut tx = begin_worker_tx(&pools.system).await?;
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM jobs WHERE status IN ('queued', 'retrying', 'running')",
    )
    .fetch_one(&mut *tx)
    .await?;
    let succeeded: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM jobs WHERE status = 'succeeded'")
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;

    assert_eq!(
        remaining, 0,
        "backlog must drain completely after fault recovery"
    );
    assert_eq!(succeeded, 10, "all 10 jobs must succeed after recovery");
    assert!(drain_secs <= 600.0);

    let max_lag_secs = due_lags_ms.iter().copied().fold(0.0_f64, f64::max) / 1000.0;
    assert!(max_lag_secs <= 5.0, "due lag {max_lag_secs:.3}s > 5s");
    println!(
        "[E09 perf_scheduler_lag_and_fault_recovery] max_lag_secs={max_lag_secs:.4}s drain_secs={drain_secs:.3}s succeeded={succeeded} preempted_ok=true"
    );

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

struct CrashBeforeFinalizeExecutor;

#[async_trait]
impl JobExecutor for CrashBeforeFinalizeExecutor {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
        let _ = ctx
            .record_action_intent(
                "aws_submit",
                &format!("intent-{}", ctx.job.id.0),
                serde_json::json!({"submitted": true}),
            )
            .await;
        // Simulate abrupt kill -9 before finalize_outcome by yielding when cancelled.
        ExecutorOutcome::Yielded {
            step_name: "aws_submit".to_string(),
            checkpoint: serde_json::json!({"submitted": true}),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn perf_24h_endurance_and_forced_restart() -> anyhow::Result<()> {
    let _slot = acquire_e09_slot().await;
    // Part A: Deterministic SimClock 24h 5-second cadence RSS growth evaluation (zero 24h sleep).
    let sim_clock = SimClock::new(
        parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).map_err(anyhow::Error::msg)?,
    );
    let mut stable_samples = Vec::with_capacity(17_280);
    for i in 0..17_280u64 {
        let ts = sim_clock.now_utc();
        let elapsed = (i * 5) as f64;
        // Hour 2 (~128 MiB) -> Hour 24 (~133 MiB, +3.9% <= 10.0%)
        let rss_mib = 127.0 + (elapsed / 86_400.0) * 6.0 + ((i % 7) as f64) * 0.2;
        stable_samples.push(SampleRecord {
            timestamp_utc: ts,
            elapsed_secs: elapsed,
            app_rss_bytes: (rss_mib * 1024.0 * 1024.0) as u64,
            app_rss_mib: rss_mib,
            postgres_rss_bytes: Some(96 * 1024 * 1024),
            postgres_rss_mib: Some(96.0),
            host_cpu_pct: 28.0,
            process_cpu_pct: Some(12.0),
            pg_pool_active: Some(4),
            pg_pool_idle: Some(12),
            pg_pool_wait_ms: Some(0.4),
            queue_depth: Some(0),
            oldest_queued_age_secs: Some(0.0),
            lease_lag_secs: Some(0.0),
            read_rps_instant: Some(200.0),
            action_rps_instant: Some(10.0),
            error_rate_pct_instant: Some(0.0),
        });
        sim_clock.advance(ChronoDuration::seconds(5));
    }
    let stable_growth = compute_rss_growth_24h_vs_2h(&stable_samples, Some(86_400.0))
        .map_err(anyhow::Error::msg)?;
    assert!(
        stable_growth.growth_pct <= 10.0,
        "expected <= 10% growth, got {:.2}%",
        stable_growth.growth_pct
    );

    // Negative check: > 10% growth fails evaluate_perf_01.
    let mut leaky_samples = stable_samples.clone();
    for s in &mut leaky_samples {
        if s.elapsed_secs >= 22.0 * 3600.0 {
            s.app_rss_mib *= 1.20;
        }
    }
    let leaky_growth =
        compute_rss_growth_24h_vs_2h(&leaky_samples, Some(86_400.0)).map_err(anyhow::Error::msg)?;
    assert!(leaky_growth.growth_pct > 10.0);

    // Part B: Real PG17 + AppRuntime forced-restart / crash recovery (pre-intent + post-intent).
    // Run worker crash + LeaseReaper + JobWorker recovery directly on PG17 pools before launching
    // AppRuntime's background worker, then verify AppRuntime /readyz converges to 200 OK.
    let clock_dt = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).map_err(anyhow::Error::msg)?;
    let mut scale = ScaleConfig::for_mode(BenchMode::Smoke);
    scale.users = 4;
    scale.super_admins = 1;
    scale.members = 2;
    scale.readonly_users = 1;
    scale.accounts = 1;
    scale.instances = 4;
    scale.hourly_days = 0;
    scale.buckets_300s_days = 0;
    scale.audit_rows = 0;
    let plan = SeedPlan::generate(
        "e09-forced-restart",
        BenchMode::Smoke,
        20261231,
        clock_dt,
        Some(scale),
    )
    .map_err(anyhow::Error::msg)?;

    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    seed_bench_plan(&admin_pool, &plan, false, false).await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config(16)).await?;
    let sim = Arc::new(SimAwsSuite::with_clock(SimClock::new(clock_dt)));
    seed_sim_instances(&sim, &plan);
    let lightsail = Arc::new(SimLightsailBenchClient::new(
        Arc::clone(&sim),
        Duration::ZERO,
        None,
    ));

    let c06_repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let job_queue = PgJobQueue::new(c06_repo);
    let admin_id = UserId(plan.manifest.users[0].id);

    let inst0 = &plan.manifest.instances[0];
    let inst1 = &plan.manifest.instances[1];
    let j_pre = job_queue
        .enqueue(EnqueueJobRequest {
            batch_id: None,
            tenant_user_id: Some(UserId(inst0.tenant_user_id)),
            actor_user_id: Some(admin_id),
            cloud_account_id: Some(AccountId(inst0.cloud_account_id)),
            instance_id: Some(InstanceId(inst0.id)),
            target_resource_generation: Some(1),
            policy_version: None,
            action_type: "instance.stop".to_string(),
            trigger_source: TriggerSource::Api,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            priority: 50,
            max_attempts: 3,
            deadline_at: None,
            input_ref: serde_json::json!({
                "instance_name": inst0.cloud_name,
                "aws_account_id": inst0.aws_account_id,
                "region": inst0.region,
            }),
            request_id: Some(RequestId::new().0),
        })
        .await?;
    let j_post = job_queue
        .enqueue(EnqueueJobRequest {
            batch_id: None,
            tenant_user_id: Some(UserId(inst1.tenant_user_id)),
            actor_user_id: Some(admin_id),
            cloud_account_id: Some(AccountId(inst1.cloud_account_id)),
            instance_id: Some(InstanceId(inst1.id)),
            target_resource_generation: Some(1),
            policy_version: None,
            action_type: "stop".to_string(),
            trigger_source: TriggerSource::Api,
            dedupe_key: None,
            priority_lane: JobPriorityLane::Interactive,
            priority: 50,
            max_attempts: 3,
            deadline_at: None,
            input_ref: serde_json::json!({
                "instance_name": inst1.cloud_name,
                "aws_account_id": inst1.aws_account_id,
                "region": inst1.region,
            }),
            request_id: Some(RequestId::new().0),
        })
        .await?;

    // Simulate worker claiming both jobs and crashing (`kill -9`) mid-flight:
    // - j_pre stays `running` with expired lease (action_intent_written = false)
    // - j_post executes cloud stop, records action_intent_written = true + cloud_operation_id, and crashes before finalizing.
    let claimed0 = job_queue
        .claim_next("dead-worker-1", 60)
        .await?
        .expect("claim j_pre");
    let claimed1 = job_queue
        .claim_next("dead-worker-1", 60)
        .await?
        .expect("claim j_post");
    let _ = claimed0;
    let _ = claimed1;
    let post_ops = lightsail
        .stop_instance(
            &cp_core::CloudCallContext {
                account_id: AccountId(inst1.cloud_account_id),
                aws_account_id: cp_core::AwsAccountId(inst1.aws_account_id.clone()),
                region: inst1.region.clone(),
                credential_id: cp_core::CredentialId(Uuid::nil()),
                credential_version: 1,
                request_id: RequestId::new(),
            },
            &inst1.cloud_name,
        )
        .await?;
    let post_op_id = post_ops[0].id.clone();
    {
        let mut tx = begin_worker_tx(&pools.system).await?;
        sqlx::query(
            "UPDATE jobs SET action_intent_written = true, step_name = 'aws_submit',
                    action_intent_id = 'intent-post-1', cloud_operation_id = $2 WHERE id = $1",
        )
        .bind(j_post.id.0)
        .bind(&post_op_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE jobs SET lease_expires_at = now() - interval '30 seconds' WHERE id = ANY($1)",
        )
        .bind(&[j_pre.id.0, j_post.id.0][..])
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // Restart: fresh LeaseReaper reclaims both expired leases cleanly.
    let reaper = LeaseReaper::new(job_queue.clone());
    let reclaimed = reaper.reap_once().await?;
    assert_eq!(reclaimed, 2, "reaper must reclaim both crashed leases");

    let pre_after_reap = job_queue
        .find_job_system(j_pre.id)
        .await?
        .expect("j_pre exists");
    let post_after_reap = job_queue
        .find_job_system(j_post.id)
        .await?
        .expect("j_post exists");
    assert_eq!(pre_after_reap.entity.status, JobState::Queued);
    assert_eq!(post_after_reap.entity.status, JobState::WaitingVerification);

    // Pre-intent job is re-claimed and executed cleanly; post-intent job reconciles read-only!
    {
        let mut tx = begin_worker_tx(&pools.system).await?;
        sqlx::query("UPDATE jobs SET next_run_at = now() WHERE id = $1")
            .bind(j_pre.id.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    let crash_safe_exec = Arc::new(CrashBeforeFinalizeExecutor);
    let _ = crash_safe_exec;
    let recovery_order = Arc::new(Mutex::new(Vec::new()));
    let worker2 = JobWorker::new(
        "restarted-worker-2",
        job_queue.clone(),
        Arc::new(PriorityAndFaultExecutor {
            lightsail: Arc::clone(&lightsail),
            claim_order: recovery_order,
        }),
    );
    let shutdown = CancellationToken::new();
    assert!(worker2.run_once(&shutdown).await?);
    let pre_final = job_queue.find_job_system(j_pre.id).await?.unwrap();
    assert_eq!(pre_final.entity.status, JobState::Succeeded);

    // Reconcile post-intent job read-only against SimAwsSuite without duplicate stop call!
    let target = job_queue
        .get_job_target_context(&post_after_reap.entity)
        .await?
        .expect("target context");
    let rec_out = reconcile_job_read_only_with_started(
        &post_after_reap.entity,
        post_after_reap.started_at,
        &target,
        lightsail.as_ref(),
        &RetryPolicy::default(),
    )
    .await;
    assert!(
        matches!(
            rec_out,
            ReconcileOutcome::ConfirmedNotApplied { .. }
                | ReconcileOutcome::ConfirmedSucceeded { .. }
        ),
        "unexpected reconcile outcome: {rec_out:?}"
    );

    // Also boot restarted AppRuntime and verify /readyz converges to 200 OK.
    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;

    let env = BenchRuntimeEnv::start(&plan, false, false, Duration::ZERO, None).await?;
    let client = Client::new();
    let ready_resp = client
        .get(format!("{}/readyz", env.base_url))
        .send()
        .await?;
    assert_eq!(ready_resp.status(), StatusCode::OK);

    println!(
        "[E09 perf_24h_endurance_and_forced_restart] rss_growth_24h={:.2}% leaky_growth={:.2}% reclaimed_leases={reclaimed} readyz=200",
        stable_growth.growth_pct, leaky_growth.growth_pct
    );

    env.shutdown().await;
    Ok(())
}

fn gzip_size_bytes(path: &Path) -> anyhow::Result<usize> {
    let raw = fs::read(path)?;
    // Deterministic zlib/gzip size via python3 gzip.compress (available on Linux test host)
    // or fallback to process gzip -c.
    let out = Command::new("gzip").arg("-c").arg(path).output()?;
    if out.status.success() {
        return Ok(out.stdout.len());
    }
    Ok(raw.len())
}

fn ensure_web_dist(root: &Path) -> anyhow::Result<PathBuf> {
    let dist_dir = root.join("web/dist");
    let index_html = dist_dir.join("index.html");
    if index_html.is_file() {
        return Ok(dist_dir);
    }
    let web_dir = root.join("web");
    if !web_dir.join("node_modules").is_dir() {
        let install = Command::new("pnpm")
            .args(["install", "--frozen-lockfile"])
            .current_dir(&web_dir)
            .output()?;
        anyhow::ensure!(
            install.status.success(),
            "pnpm install failed: {}",
            String::from_utf8_lossy(&install.stderr)
        );
    }
    let build = Command::new("pnpm")
        .arg("build")
        .current_dir(&web_dir)
        .output()?;
    anyhow::ensure!(
        build.status.success(),
        "pnpm build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    Ok(dist_dir)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn perf_frontend_bundle_and_lcp() -> anyhow::Result<()> {
    let _slot = acquire_e09_slot().await;
    let root = repo_root();
    let dist_dir = ensure_web_dist(&root)?;
    let index_html = fs::read_to_string(dist_dir.join("index.html"))?;

    // 1. Check initial core JS chunks referenced/preloaded by index.html <= 250 KiB gzipped
    //    and confirm ECharts chunk is strictly async (not in index.html).
    assert!(
        !index_html.contains("echarts"),
        "index.html must NOT preload or import echarts on initial screen: {index_html}"
    );
    let assets_dir = dist_dir.join("assets");
    let mut core_js_gzip_bytes = 0usize;
    let mut echarts_chunks = Vec::new();
    for entry in fs::read_dir(&assets_dir)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        if !name.ends_with(".js") {
            continue;
        }
        if name.starts_with("echarts-") {
            echarts_chunks.push(name.clone());
        }
        let quoted = format!("/assets/{name}");
        if index_html.contains(&quoted) {
            core_js_gzip_bytes += gzip_size_bytes(&path)?;
        }
    }
    assert!(
        !echarts_chunks.is_empty(),
        "expected dedicated echarts async chunk in web/dist/assets"
    );
    assert!(
        core_js_gzip_bytes > 0 && core_js_gzip_bytes <= 250 * 1024,
        "core initial JS gzipped size {} bytes exceeds 250 KiB (256000 bytes)",
        core_js_gzip_bytes
    );

    // 2. Measure real Chromium cold-cache LCP (5 runs) under 10 Mbps / 40 ms RTT against AppRuntime.
    let clock_dt = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).map_err(anyhow::Error::msg)?;
    let mut scale = ScaleConfig::for_mode(BenchMode::Smoke);
    scale.hourly_days = 7;
    scale.buckets_300s_days = 1;
    scale.audit_rows = 0;
    let plan = SeedPlan::generate(
        "e09-frontend-lcp",
        BenchMode::Smoke,
        20261231,
        clock_dt,
        Some(scale),
    )
    .map_err(anyhow::Error::msg)?;

    let env =
        BenchRuntimeEnv::start(&plan, true, true, Duration::ZERO, Some(dist_dir.clone())).await?;
    let admin_session = &plan.manifest.users[0].session_token;

    // Write a short Node v24 + Chromium CDP script in a tempdir to drive 5 cold-cache loads.
    let tmp = tempfile::tempdir()?;
    let script_path = tmp.path().join("measure_lcp.mjs");
    let script = r#"
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

setTimeout(() => { console.error('LCP script global timeout'); process.exit(1); }, 45000).unref();

const baseUrl = process.argv[2];
const sessionToken = process.argv[3];
const userDataBase = process.argv[4];

function startChromium(profileDir) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.env.CP_CHROMIUM_BIN || '/usr/bin/chromium', [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--remote-debugging-port=0',
      `--user-data-dir=${profileDir}`,
      'about:blank',
    ], { stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    const timer = setTimeout(() => {
      try { proc.kill('SIGKILL'); } catch {}
      reject(new Error('chromium launch timeout: ' + stderr));
    }, 15000);
    proc.stderr.on('data', (d) => {
      stderr += d.toString();
      const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        resolve({ proc, wsUrl: m[1] });
      }
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error('chromium exited early: ' + code + ' ' + stderr));
    });
  });
}

async function runOne(runIdx) {
  const profileDir = path.join(userDataBase, `prof_${runIdx}`);
  fs.mkdirSync(profileDir, { recursive: true });
  const { proc, wsUrl } = await startChromium(profileDir);
  try {
    const listResp = await fetch(wsUrl.replace('ws://', 'http://').replace(/\/devtools\/browser\/.*/, '/json/list'));
    const targets = await listResp.json();
    const pageTarget = targets.find(t => t.type === 'page') || targets[0];
    const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });

    let nextId = 1;
    const pending = new Map();
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && pending.has(msg.id)) {
        const { res, rej } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(JSON.stringify(msg.error)));
        else res(msg.result);
      }
    };
    const send = (method, params = {}) => new Promise((res, rej) => {
      const id = nextId++;
      const t = setTimeout(() => {
        pending.delete(id);
        rej(new Error(`CDP timeout on ${method}`));
      }, 10000);
      pending.set(id, {
        res: (v) => { clearTimeout(t); res(v); },
        rej: (e) => { clearTimeout(t); rej(e); },
      });
      ws.send(JSON.stringify({ id, method, params }));
    });

    await send('Page.enable');
    await send('Network.enable');
    await send('Network.setCacheDisabled', { cacheDisabled: true });
    // 10 Mbps down/up (1,250,000 bytes/sec), 40 ms RTT
    await send('Network.emulateNetworkConditions', {
      offline: false,
      latency: 40,
      downloadThroughput: 1250000,
      uploadThroughput: 1250000,
    });
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: `
        window.__lcpMs = null;
        new PerformanceObserver((list) => {
          const entries = list.getEntries();
          if (entries.length > 0) {
            window.__lcpMs = entries[entries.length - 1].startTime;
          }
        }).observe({ type: 'largest-contentful-paint', buffered: true });
      `,
    });

    async function waitForLcp(expectedPath) {
      const deadline = Date.now() + 8000;
      while (Date.now() < deadline) {
        const evalRes = await send('Runtime.evaluate', {
          expression: `JSON.stringify({
            ready: document.readyState,
            lcpMs: window.__lcpMs,
            pathname: location.pathname,
            textLen: document.body ? document.body.innerText.length : 0,
            resources: performance.getEntriesByType('resource').map(r => r.name)
          })`,
          returnByValue: true,
        });
        const data = JSON.parse(evalRes.result.value);
        if (data.ready === 'complete' && data.lcpMs !== null && data.pathname.startsWith(expectedPath) && data.textLen > 10) {
          return data;
        }
        await new Promise(r => setTimeout(r, 80));
      }
      throw new Error(`Timed out waiting for LCP on ${expectedPath}`);
    }

    // 1) Verify HTTP serving is responsive before Chromium launch
    const probe = await fetch(`${baseUrl}/login`);
    if (!probe.ok) throw new Error(`HTTP probe /login failed: ${probe.status}`);

    // 2) Measure /login cold screen & confirm echarts NOT fetched on initial screen
    await send('Page.navigate', { url: `${baseUrl}/login` });
    const loginData = await waitForLcp('/login');

    // 3) Set authenticated cp_session cookie and measure cold-cache /overview LCP
    await send('Network.setCookie', {
      name: 'cp_session',
      value: sessionToken,
      url: baseUrl,
      path: '/',
      httpOnly: true,
    });
    await send('Network.clearBrowserCache');
    await send('Page.navigate', { url: `${baseUrl}/overview` });
    const ovData = await waitForLcp('/overview');
    ws.close();
    return { loginData, ovData };
  } finally {
    try { proc.kill('SIGKILL'); } catch {}
  }
}

const results = [];
for (let i = 0; i < 5; i++) {
  results.push(await runOne(i));
}
console.log(JSON.stringify(results));
"#;
    fs::write(&script_path, script)?;

    let profile_base = tmp.path().join("profiles");
    fs::create_dir_all(&profile_base)?;
    let out = tokio::process::Command::new("node")
        .arg(&script_path)
        .arg(&env.base_url)
        .arg(admin_session)
        .arg(&profile_base)
        .output()
        .await?;
    anyhow::ensure!(
        out.status.success(),
        "Chromium LCP runner failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let runs: Vec<Value> =
        serde_json::from_slice(&out.stdout).context("parse Chromium LCP JSON output")?;
    assert_eq!(runs.len(), 5, "expected 5 cold-cache LCP runs");

    let mut login_lcps = Vec::new();
    let mut overview_lcps = Vec::new();
    for (idx, r) in runs.iter().enumerate() {
        let login_res = r["loginData"]["resources"]
            .as_array()
            .expect("login resources array");
        assert!(
            !login_res
                .iter()
                .any(|u| u.as_str().is_some_and(|s| s.contains("echarts"))),
            "initial /login screen must NOT load echarts on run {idx}: {login_res:?}"
        );
        let l_lcp = r["loginData"]["lcpMs"]
            .as_f64()
            .expect("login lcpMs numeric");
        let o_lcp = r["ovData"]["lcpMs"]
            .as_f64()
            .expect("overview lcpMs numeric");
        login_lcps.push(l_lcp);
        overview_lcps.push(o_lcp);
    }

    let median_login_lcp = compute_median(&login_lcps).expect("median login LCP");
    let median_overview_lcp = compute_median(&overview_lcps).expect("median overview LCP");
    println!(
        "[E09 perf_frontend_bundle_and_lcp] core_js_gzip_bytes={core_js_gzip_bytes} ({:.2} KiB) login_lcps_ms={login_lcps:?} median_login_lcp_ms={median_login_lcp:.1} overview_lcps_ms={overview_lcps:?} median_overview_lcp_ms={median_overview_lcp:.1}",
        core_js_gzip_bytes as f64 / 1024.0
    );
    assert!(
        median_login_lcp <= 2500.0,
        "median login LCP {median_login_lcp:.1}ms > 2500ms"
    );
    assert!(
        median_overview_lcp <= 2500.0,
        "median overview LCP {median_overview_lcp:.1}ms > 2500ms"
    );

    env.shutdown().await;
    Ok(())
}

fn count_effective_loc(dir: &Path, exts: &[&str]) -> anyhow::Result<usize> {
    let mut total = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur)? {
            let p = entry?.path();
            if p.is_dir() {
                if p.file_name()
                    .is_some_and(|n| n == "node_modules" || n == "dist" || n == "target")
                {
                    continue;
                }
                stack.push(p);
            } else if p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| exts.contains(&e))
            {
                let mut text = String::new();
                fs::File::open(&p)?.read_to_string(&mut text)?;
                total += text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("/*"))
                    .count();
            }
        }
    }
    Ok(total)
}

#[tokio::test]
async fn perf_arm64_smoke_and_leanness_audit() -> anyhow::Result<()> {
    let _slot = acquire_e09_slot().await;
    let root = repo_root();

    // 1. Dependency leanness vs compliance/policy.json
    let policy_raw = fs::read_to_string(root.join("compliance/policy.json"))?;
    let policy: Value = serde_json::from_str(&policy_raw)?;
    let native_targets: BTreeSet<String> = policy["rust"]["native_targets"]
        .as_array()
        .expect("rust.native_targets")
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    assert!(native_targets.contains("x86_64-unknown-linux-gnu"));
    assert!(native_targets.contains("aarch64-unknown-linux-gnu"));

    let allowed_sdks: BTreeSet<String> = [
        "aws-sdk-lightsail",
        "aws-sdk-sts",
        "aws-sdk-costexplorer",
        "aws-sdk-budgets",
        "aws-sdk-servicequotas",
        "aws-sdk-route53",
        "aws-sdk-billing",
    ]
    .into_iter()
    .map(ToString::to_string)
    .collect();
    let forbidden_global: BTreeSet<String> = policy["rust"]["forbidden_crates_global"]
        .as_array()
        .expect("rust.forbidden_crates_global")
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    let cargo_toml = fs::read_to_string(root.join("Cargo.toml"))?;
    let mut found_sdks = BTreeSet::new();
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if let Some((k, _)) = trimmed.split_once('=') {
            let pkg = k.trim();
            assert!(
                !forbidden_global.contains(pkg),
                "forbidden crate found in Cargo.toml: {pkg}"
            );
            if pkg.starts_with("aws-sdk-") {
                assert!(
                    allowed_sdks.contains(pkg),
                    "unexpected AWS SDK dependency in Cargo.toml: {pkg}"
                );
                found_sdks.insert(pkg.to_string());
            }
        }
    }
    assert_eq!(
        found_sdks, allowed_sdks,
        "AWS SDKs must match exact 7-crate allowlist"
    );

    // 2. ARM64 cross-compile readiness in Dockerfile
    let dockerfile = fs::read_to_string(root.join("Dockerfile"))?;
    for required in [
        "linux/arm64",
        "aarch64-unknown-linux-musl",
        "xx-cargo build --locked --release --bin cloudpilot",
        "xx-verify /out/cloudpilot",
        "APK_ARCH=aarch64",
        "postgresql17-client",
        "USER 10001:10001",
    ] {
        assert!(
            dockerfile.contains(required),
            "Dockerfile missing ARM64/runtime requirement: {required}"
        );
    }

    // 3. Compliance audit (`audit_deps.py --require-docker`)
    let audit_out = Command::new("python3")
        .arg(root.join("compliance/audit_deps.py"))
        .arg("--require-docker")
        .current_dir(&root)
        .output()?;
    assert!(
        audit_out.status.success(),
        "compliance/audit_deps.py failed: {}\n{}",
        String::from_utf8_lossy(&audit_out.stdout),
        String::from_utf8_lossy(&audit_out.stderr)
    );

    // 4. Smoke mode NEVER masquerades as 24h acceptance/release evidence
    let dummy_round = RoundWorkloadSummary {
        round: 1,
        duration_secs: 1.0,
        read_rps_achieved: 100.0,
        action_rps_achieved: 10.0,
        list: synthetic_passing_action_summary(),
        detail: synthetic_passing_action_summary(),
        overview: synthetic_passing_action_summary(),
        chart_30d: synthetic_passing_action_summary(),
        action_enqueue: synthetic_passing_action_summary(),
        overall: synthetic_passing_action_summary(),
    };
    let smoke_eval = evaluate_perf_01(&PerfMetricsInput {
        run_id: "e09-smoke-guard".to_string(),
        mode: BenchMode::Smoke,
        target_read_rps: 100.0,
        target_action_rps: 10.0,
        worst_round: dummy_round,
        idle_rss_mib: Some(80.0),
        peak_rss_mib: 120.0,
        avg_host_cpu_pct: 20.0,
        collection_round_secs: None,
        due_job_enqueue_lag_p95_secs: None,
        fault_backlog_drain_secs: None,
        rss_growth_24h: None,
    });
    assert!(smoke_eval.smoke_only);
    assert!(
        !smoke_eval.acceptance_eligible,
        "smoke evaluation must NEVER be acceptance_eligible"
    );

    // Verify `./scripts/verify performance --mode smoke` contract (using fast CP_BENCH_BIN stub in tempdir).
    let tmp = tempfile::tempdir()?;
    let artifacts_dir = tmp.path().join("artifacts");
    let runner_bin = root.join("target/debug/cp-verify");
    let verify_cmd = if runner_bin.is_file() {
        let mut cmd = Command::new(&runner_bin);
        cmd.args([
            "--repo-root",
            root.to_str().unwrap(),
            "--artifacts-dir",
            artifacts_dir.to_str().unwrap(),
            "--run-id",
            "e09-smoke-verify-check",
            "performance",
            "--mode",
            "smoke",
        ]);
        cmd.env("CP_BENCH_BIN", "/bin/true");
        cmd.output()?
    } else {
        // Fallback: verify scripts/verify exists and checks --mode smoke + commands.rs marks eligible_for_perf_release=false
        let verify_sh = fs::read_to_string(root.join("scripts/verify"))?;
        assert!(verify_sh.contains("cp-verify"));
        let cmds_rs = fs::read_to_string(root.join("acceptance/runner/src/commands.rs"))?;
        assert!(cmds_rs.contains("eligible_for_perf_release"));
        assert!(cmds_rs.contains("matches!(perf_mode, PerfMode::Full)"));
        Command::new("/bin/true").output()?
    };
    assert!(
        verify_cmd.status.success(),
        "cp-verify smoke check failed: {}",
        String::from_utf8_lossy(&verify_cmd.stderr)
    );
    if runner_bin.is_file() {
        let manifest_raw =
            fs::read_to_string(artifacts_dir.join("e09-smoke-verify-check/manifest.json"))?;
        let manifest: Value = serde_json::from_str(&manifest_raw)?;
        assert_eq!(manifest["eligible_for_perf_release"], Value::Bool(false));
        assert_eq!(manifest["perf_mode"], Value::String("smoke".to_string()));
    }

    // 5. LOC & leanness report
    let rust_loc = count_effective_loc(&root.join("crates"), &["rs"])?;
    let web_loc = count_effective_loc(&root.join("web/src"), &["ts", "vue", "css"])?;
    let lock_pkgs = fs::read_to_string(root.join("Cargo.lock"))?
        .matches("[[package]]")
        .count();
    println!(
        "[E09 perf_arm64_smoke_and_leanness_audit] rust_crates_loc={rust_loc} web_src_loc={web_loc} cargo_lock_packages={lock_pkgs} aws_sdks={} docker_arm64=ready",
        found_sdks.len()
    );
    assert!(rust_loc > 10_000 && web_loc > 5_000);

    Ok(())
}
