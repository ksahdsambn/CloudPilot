//! `cp-bench`: CloudPilot `PERF-01` deterministic fixture generator, workload generator,
//! 5-second resource/queue sampler, O(1) latency histogram, and automatic threshold evaluator.

pub mod core;
pub mod proc_metrics;
pub mod sampler;
pub mod seeder;
pub mod workload;

pub use core::*;

/// Create a deterministic `cp_sim::SimClock` anchored at a validated UTC benchmark timestamp.
#[must_use]
pub fn benchmark_sim_clock(clock: chrono::DateTime<chrono::Utc>) -> cp_sim::SimClock {
    cp_sim::SimClock::new(clock)
}

/// Canonical RBAC role strings verified against `cp_core::Role`.
#[must_use]
pub const fn canonical_role_str(role: cp_core::Role) -> &'static str {
    role.as_db_str()
}

/// Helper using workspace `rand` PRNG for jittered bench diagnostics.
#[must_use]
pub fn jittered_seed_mix(seed: u64) -> u64 {
    use rand::Rng as _;
    use rand::SeedableRng as _;
    let mut rng = rand::rngs::SmallRng::seed_from_u64(seed);
    rng.next_u64()
}

#[cfg(test)]
mod tests {
    use crate::core::{
        evaluate_perf_01, parse_and_validate_clock, BenchMode, LatencyHistogram, PerfMetricsInput,
        RequestOutcome, ScaleConfig, SeedPlan, DEFAULT_FIXED_CLOCK_UTC,
    };
    use crate::proc_metrics::{
        compute_normalized_cpu_pct, parse_proc_stat_cpu_totals, parse_proc_status_vm_rss_bytes,
    };
    use crate::sampler::{run_sampler_loop, SamplerConfig, WorkloadLiveCounters};
    use crate::workload::{run_workload, AuthMode, WorkloadConfig};
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    #[test]
    fn proc_parsers_handle_status_and_stat() {
        let status = "Name:\tcloudpilot\nState:\tS (sleeping)\nVmPeak:\t  210000 kB\nVmSize:\t  200000 kB\nVmRSS:\t  131072 kB\nThreads:\t8\n";
        assert_eq!(parse_proc_status_vm_rss_bytes(status), Some(131_072 * 1024));

        let stat_a = "cpu  1000 0 500 8500 0 0 0 0 0 0\ncpu0 250 0 125 2125 0 0 0 0 0 0\n";
        let stat_b = "cpu  1400 0 700 8900 0 0 0 0 0 0\ncpu0 350 0 175 2225 0 0 0 0 0 0\n";
        let a = parse_proc_stat_cpu_totals(stat_a).expect("stat_a");
        let b = parse_proc_stat_cpu_totals(stat_b).expect("stat_b");
        // total delta = 400 + 200 + 400 = 1000; busy delta = 600 => 60.0%
        let pct = compute_normalized_cpu_pct(a, b);
        assert!((pct - 60.0).abs() < 1e-6);
    }

    #[test]
    fn clock_validation_enforces_day_ge_8() {
        assert!(parse_and_validate_clock("2026-12-08T00:00:00Z").is_ok());
        assert!(parse_and_validate_clock("2026-12-07T23:59:59Z").is_err());
    }

    #[tokio::test]
    async fn workload_records_timeouts_in_errors_and_quantiles_and_distinct_actions() {
        let clock = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).unwrap();
        let mut scale = ScaleConfig::for_mode(BenchMode::Smoke);
        scale.users = 4;
        scale.super_admins = 1;
        scale.members = 2;
        scale.readonly_users = 1;
        scale.accounts = 1;
        scale.instances = 40;
        let plan = SeedPlan::generate("unit-test", BenchMode::Smoke, 42, clock, Some(scale))
            .expect("seed plan");

        let owner_by_inst: std::collections::HashMap<String, String> = plan
            .manifest
            .instances
            .iter()
            .map(|i| (i.id.to_string(), i.tenant_user_id.to_string()))
            .collect();
        let user_by_token: std::collections::HashMap<String, (String, String)> = plan
            .manifest
            .users
            .iter()
            .map(|u| (u.api_token.clone(), (u.id.to_string(), u.role.clone())))
            .collect();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let action_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let idem_keys: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let tenant_violations: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
        let query_plus_violations: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
        let req_seq = Arc::new(AtomicUsize::new(0));

        let ap_clone = Arc::clone(&action_paths);
        let ik_clone = Arc::clone(&idem_keys);
        let tv_clone = Arc::clone(&tenant_violations);
        let qp_clone = Arc::clone(&query_plus_violations);
        let seq_clone = Arc::clone(&req_seq);
        let owner_map = Arc::new(owner_by_inst);
        let token_map = Arc::new(user_by_token);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let ap = Arc::clone(&ap_clone);
                let ik = Arc::clone(&ik_clone);
                let tv = Arc::clone(&tv_clone);
                let qp = Arc::clone(&qp_clone);
                let sq = Arc::clone(&seq_clone);
                let omap = Arc::clone(&owner_map);
                let tmap = Arc::clone(&token_map);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req_text = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_text.lines().next().unwrap_or("");
                    let parts: Vec<&str> = first_line.split_whitespace().collect();
                    let method = parts.first().copied().unwrap_or("GET");
                    let path = parts.get(1).copied().unwrap_or("/");

                    if path.contains('+') {
                        qp.fetch_add(1, Ordering::Relaxed);
                    }

                    let mut caller: Option<(String, String)> = None;
                    for line in req_text.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("authorization") {
                                if let Some(tok) = v.trim().strip_prefix("Bearer ") {
                                    caller = tmap.get(tok).cloned();
                                }
                            } else if method == "POST"
                                && path.contains("/actions")
                                && k.eq_ignore_ascii_case("idempotency-key")
                            {
                                ik.lock().unwrap().push(v.trim().to_string());
                            }
                        }
                    }

                    if method == "POST" && path.contains("/actions") {
                        ap.lock().unwrap().push(path.to_string());
                        if let Some((_, role)) = &caller {
                            if role == "readonly" {
                                tv.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    } else if let Some((uid, role)) = &caller {
                        if role != "super_admin" {
                            let inst_id =
                                if let Some(rest) = path.strip_prefix("/api/v1/instances/") {
                                    rest.split('?').next()
                                } else if let Some(rest) =
                                    path.strip_prefix("/api/v1/traffic/instances/")
                                {
                                    rest.split('/').next()
                                } else {
                                    None
                                };
                            if let Some(iid) = inst_id {
                                if omap.get(iid) != Some(uid) {
                                    tv.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }

                    // Inject artificial timeout every 20th request (> 120ms vs 80ms client timeout)
                    let cur = sq.fetch_add(1, Ordering::Relaxed);
                    if cur % 20 == 19 {
                        tokio::time::sleep(std::time::Duration::from_millis(140)).await;
                    }

                    let body = if method == "POST" {
                        r#"{"accepted":true}"#
                    } else {
                        r#"{"items":[]}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let cfg = WorkloadConfig {
            base_url: format!("http://{addr}"),
            run_id: "unit-test".to_string(),
            seed: 42,
            auth_mode: AuthMode::BearerToken,
            concurrent_sessions: 4,
            target_read_rps: 80.0,
            target_action_rps: 10.0,
            warmup_secs: 0,
            steady_secs: 2,
            rounds: 1,
            request_timeout_ms: 80,
        };

        let counters = Arc::new(WorkloadLiveCounters::default());
        let (_stop_tx, stop_rx) = watch::channel(false);
        let report = run_workload(cfg, &plan.manifest, counters, stop_rx)
            .await
            .expect("workload run");
        server_task.abort();

        let summary = &report.worst_round;
        assert!(summary.overall.count >= 60);
        // Timeouts occurred and MUST be recorded in both errors/timeouts AND p99 latency (>= 80ms)!
        assert!(summary.overall.timeouts > 0, "expected timeouts > 0");
        assert_eq!(summary.overall.errors, summary.overall.timeouts);
        assert!(
            summary.overall.p99_ms >= 75.0,
            "timeout latencies must be included in p99 ({}ms)",
            summary.overall.p99_ms
        );

        // Non-coalesced actions: unique idempotency keys & multiple distinct instances
        let keys = idem_keys.lock().unwrap();
        let uniq_keys: HashSet<&String> = keys.iter().collect();
        assert_eq!(keys.len(), uniq_keys.len());
        let paths = action_paths.lock().unwrap();
        let uniq_paths: HashSet<&String> = paths.iter().collect();
        assert!(
            uniq_paths.len() > 1,
            "actions must target distinct instances"
        );
        assert_eq!(
            tenant_violations.load(Ordering::Relaxed),
            0,
            "workload must never issue cross-tenant reads or readonly mutations"
        );
        assert_eq!(
            query_plus_violations.load(Ordering::Relaxed),
            0,
            "workload query strings must never contain unencoded '+'"
        );
    }

    #[test]
    fn sha256_matches_nist_abc_vector() {
        let digest = crate::seeder::sha256_bytes("abc");
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(crate::jittered_seed_mix(1), crate::jittered_seed_mix(2));
    }

    #[tokio::test]
    async fn sampler_writes_5s_samples_and_heartbeat_checkpoints() {
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "cp_bench_sampler_unit_{}_{}",
            std::process::id(),
            crate::jittered_seed_mix(42)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tmp = TempDirGuard(dir);
        let counters = Arc::new(WorkloadLiveCounters::default());
        counters.total_requests.store(100, Ordering::Relaxed);
        counters.total_errors.store(1, Ordering::Relaxed);

        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = SamplerConfig {
            run_id: "sampler-unit".to_string(),
            artifacts_dir: tmp.0.clone(),
            sample_interval_secs: 1,
            heartbeat_every_samples: 1,
            target_pid: Some(std::process::id()),
            target_process_name: None,
            postgres_pid: None,
            database_url: None,
            base_url: None,
            admin_bearer_token: None,
            duration_secs: Some(3),
        };

        let handle = tokio::spawn(run_sampler_loop(cfg, counters, stop_rx));
        tokio::time::sleep(std::time::Duration::from_millis(2300)).await;
        let _ = stop_tx.send(true);
        let summary = handle.await.unwrap().unwrap();

        assert!(summary.sample_count >= 2);
        assert!(summary.peak_rss_mib > 0.0);
        assert!(summary.samples_path.exists());
        assert!(summary.heartbeat_path.exists());
    }

    #[test]
    fn evaluator_marks_smoke_only_and_catches_threshold_failures() {
        let mut h_ok = LatencyHistogram::new();
        h_ok.record_outcome(12_000, RequestOutcome::Ok);
        let mut h_bad = LatencyHistogram::new();
        h_bad.record_outcome(300_000, RequestOutcome::Timeout);

        let round = crate::core::RoundWorkloadSummary {
            round: 1,
            duration_secs: 60.0,
            read_rps_achieved: 200.0,
            action_rps_achieved: 10.0,
            list: h_ok.summary(),
            detail: h_ok.summary(),
            overview: h_ok.summary(),
            chart_30d: h_ok.summary(),
            action_enqueue: h_ok.summary(),
            overall: h_bad.summary(),
        };

        let input = PerfMetricsInput {
            run_id: "smoke-1".to_string(),
            mode: BenchMode::Smoke,
            target_read_rps: 200.0,
            target_action_rps: 10.0,
            worst_round: round,
            idle_rss_mib: Some(120.0),
            peak_rss_mib: 350.0,
            avg_host_cpu_pct: 40.0,
            collection_round_secs: None,
            due_job_enqueue_lag_p95_secs: None,
            fault_backlog_drain_secs: None,
            rss_growth_24h: None,
        };
        let report = evaluate_perf_01(&input);
        assert!(report.smoke_only);
        assert!(!report.acceptance_eligible);
        assert!(!report.overall_pass);
        assert!(!report.failures.is_empty());
    }
}
