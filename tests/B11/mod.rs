//! Stage B task B11 integration test suite (`PERF-01` Benchmark Harness, Seed Generator & Sampler).

#[path = "../../bench/src/core.rs"]
#[allow(dead_code)]
mod bench_core;

use bench_core::{
    compute_median, compute_rss_growth_24h_vs_2h, evaluate_perf_01, first_day_of_utc_month,
    format_chart_query, owned_instance_ids_for_user, parse_and_validate_clock, select_worst_round,
    thirty_days_before, utc_timestamp_ymd_hms, validate_fixed_clock, BenchMode,
    CategoryLatencyStats, LatencyHistogram, PerfMetricsInput, ReadMixSelector, RequestOutcome,
    RoundWorkloadSummary, RssGrowthReport, SampleRecord, SeedPlan, SeedRng, WorkloadKind,
    DEFAULT_FIXED_CLOCK_UTC,
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use cp_core::Clock;
use cp_sim::SimClock;
use std::collections::HashMap;

#[test]
fn b11_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[test]
fn b11_deterministic_seed_reproducibility_and_clock_guard() {
    let sim_clock = SimClock::new(utc_timestamp_ymd_hms(2026, 12, 8, 0, 0, 0));
    let clock = validate_fixed_clock(sim_clock.now_utc()).expect("day 8 UTC clock must be valid");
    assert_eq!(
        first_day_of_utc_month(clock),
        NaiveDate::from_ymd_opt(2026, 12, 1).unwrap()
    );
    assert_eq!(
        thirty_days_before(clock),
        utc_timestamp_ymd_hms(2026, 11, 8, 0, 0, 0)
    );

    // Day < 8 must fail so 7d 300s paired buckets never cross billing month boundary
    let bad_clock = utc_timestamp_ymd_hms(2026, 12, 7, 23, 59, 59);
    assert!(validate_fixed_clock(bad_clock).is_err());
    assert!(parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).is_ok());

    let plan_a = SeedPlan::generate("run-1", BenchMode::Full, 20261231, clock, None).unwrap();
    let plan_b = SeedPlan::generate("run-1", BenchMode::Full, 20261231, clock, None).unwrap();
    assert_eq!(plan_a.manifest, plan_b.manifest);
    assert_eq!(plan_a.grants, plan_b.grants);

    // Verify PERF-01 full scale
    assert_eq!(plan_a.manifest.users.len(), 100);
    assert_eq!(plan_a.manifest.accounts.len(), 20);
    assert_eq!(plan_a.manifest.instances.len(), 1_000);
    assert_eq!(plan_a.manifest.scale.expected_hourly_rows(), 720_000);
    assert_eq!(plan_a.manifest.scale.expected_300s_bucket_rows(), 2_016_000);
    assert_eq!(plan_a.manifest.scale.audit_rows, 1_000_000);
    assert!(!plan_a.manifest.smoke_only);

    // Different seed must produce different deterministic plan
    let plan_c = SeedPlan::generate("run-1", BenchMode::Full, 999999, clock, None).unwrap();
    assert_ne!(plan_a.manifest.users[0].id, plan_c.manifest.users[0].id);
    assert_ne!(
        plan_a.manifest.instances[0].id,
        plan_c.manifest.instances[0].id
    );

    // Smoke mode sets smoke_only = true and compact scale
    let smoke = SeedPlan::generate("smoke-1", BenchMode::Smoke, 20261231, clock, None).unwrap();
    assert!(smoke.manifest.smoke_only);
    assert_eq!(smoke.manifest.users.len(), 20);
    assert_eq!(smoke.manifest.accounts.len(), 4);
    assert_eq!(smoke.manifest.instances.len(), 100);
}

#[test]
fn b11_every_user_including_readonly_owns_instances_and_no_cross_tenant_fallback() {
    let clock = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).unwrap();
    for mode in [BenchMode::Smoke, BenchMode::Full] {
        let plan = SeedPlan::generate("ownership-check", mode, 20261231, clock, None).unwrap();
        let owner_by_inst: HashMap<_, _> = plan
            .manifest
            .instances
            .iter()
            .map(|i| (i.id, i.tenant_user_id))
            .collect();

        let readonly_count = plan
            .manifest
            .users
            .iter()
            .filter(|u| u.role == "readonly")
            .count();
        assert!(readonly_count > 0, "must have readonly users in {mode:?}");

        for user in &plan.manifest.users {
            let ids = owned_instance_ids_for_user(&plan.manifest, user)
                .expect("every user including readonly must own >= 1 instance");
            assert!(!ids.is_empty(), "user {} owns 0 instances", user.username);
            if user.role == "super_admin" {
                assert_eq!(ids.len(), plan.manifest.instances.len());
            } else {
                for id in &ids {
                    assert_eq!(
                        owner_by_inst.get(id).copied(),
                        Some(user.id),
                        "non-super_admin user {} must only query owned instances",
                        user.username
                    );
                }
            }
        }
    }

    // Synthetic manifest where a non-super_admin user has 0 owned instances MUST error (never fall back)
    let mut plan = SeedPlan::generate("no-fallback", BenchMode::Smoke, 42, clock, None).unwrap();
    let ro_user = plan
        .manifest
        .users
        .iter()
        .find(|u| u.role == "readonly")
        .unwrap()
        .clone();
    plan.manifest
        .instances
        .retain(|i| i.tenant_user_id != ro_user.id);
    assert!(owned_instance_ids_for_user(&plan.manifest, &ro_user).is_err());
}

#[test]
fn b11_chart_query_uses_z_utc_without_unencoded_plus() {
    let clock = parse_and_validate_clock(DEFAULT_FIXED_CLOCK_UTC).unwrap();
    let query = format_chart_query(clock);
    assert!(
        !query.contains('+'),
        "chart query must not contain unencoded '+': {query}"
    );
    assert!(
        !query.contains(' '),
        "chart query must not contain spaces: {query}"
    );

    // Simulate application/x-www-form-urlencoded decoding (`+` -> space)
    let mut params: HashMap<String, String> = HashMap::new();
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').expect("key=value");
        let decoded = v.replace('+', " ");
        params.insert(k.to_string(), decoded);
    }
    assert_eq!(
        params.get("granularity").map(String::as_str),
        Some("hourly")
    );
    assert_eq!(params.get("limit").map(String::as_str), Some("200"));

    let start_dt = DateTime::parse_from_rfc3339(params.get("start").unwrap())
        .expect("start timestamp must parse after form-urlencoded decode")
        .with_timezone(&Utc);
    let end_dt = DateTime::parse_from_rfc3339(params.get("end").unwrap())
        .expect("end timestamp must parse after form-urlencoded decode")
        .with_timezone(&Utc);
    assert_eq!(start_dt, thirty_days_before(clock));
    assert_eq!(end_dt, clock);
}

#[test]
fn b11_read_mix_50_25_15_10_distribution() {
    // Exact 0..99 mapping check
    let mut exact_counts: HashMap<WorkloadKind, usize> = HashMap::new();
    for pct in 0..100u8 {
        *exact_counts
            .entry(ReadMixSelector::from_pct(pct))
            .or_insert(0) += 1;
    }
    assert_eq!(exact_counts[&WorkloadKind::List], 50);
    assert_eq!(exact_counts[&WorkloadKind::Detail], 25);
    assert_eq!(exact_counts[&WorkloadKind::Overview], 15);
    assert_eq!(exact_counts[&WorkloadKind::Chart30d], 10);

    // Empirical PRNG distribution over 100,000 draws
    let mut rng = SeedRng::new(20261231);
    let mut counts: HashMap<WorkloadKind, usize> = HashMap::new();
    let total = 100_000usize;
    for _ in 0..total {
        *counts.entry(ReadMixSelector::select(&mut rng)).or_insert(0) += 1;
    }

    let pct = |k: WorkloadKind| (counts[&k] as f64 / total as f64) * 100.0;
    assert!((pct(WorkloadKind::List) - 50.0).abs() < 0.5);
    assert!((pct(WorkloadKind::Detail) - 25.0).abs() < 0.5);
    assert!((pct(WorkloadKind::Overview) - 15.0).abs() < 0.5);
    assert!((pct(WorkloadKind::Chart30d) - 10.0).abs() < 0.5);
}

#[test]
fn b11_timeout_inclusion_in_latency_and_error_rate() {
    // 985 fast Ok @ 10ms + 15 Timeouts @ 500ms -> error_rate = 1.5%, p99 >= 500ms
    let mut hist = LatencyHistogram::new();
    for _ in 0..985 {
        hist.record_outcome(10_000, RequestOutcome::Ok);
    }
    for _ in 0..15 {
        hist.record_outcome(500_000, RequestOutcome::Timeout);
    }
    assert_eq!(hist.total_count(), 1_000);
    assert_eq!(hist.error_count(), 15);
    assert_eq!(hist.timeout_count(), 15);
    assert!((hist.error_rate_pct() - 1.5).abs() < 1e-9);
    assert!((hist.p95_ms() - 10.0).abs() < 0.2);
    assert!(
        hist.p99_ms() >= 500.0,
        "timeouts MUST be included in p99 latency, got {}ms",
        hist.p99_ms()
    );

    // 940 fast Ok @ 10ms + 60 Timeouts @ 500ms -> BOTH p95 and p99 >= 500ms
    let mut hist2 = LatencyHistogram::new();
    for _ in 0..940 {
        hist2.record_outcome(10_000, RequestOutcome::Ok);
    }
    for _ in 0..60 {
        hist2.record_outcome(500_000, RequestOutcome::Timeout);
    }
    assert!(hist2.p95_ms() >= 500.0);
    assert!(hist2.p99_ms() >= 500.0);

    // 999 Ok + 1 Timeout => 0.1% error rate (must fail strict `< 0.1%` threshold!)
    let mut hist_edge = LatencyHistogram::new();
    for _ in 0..999 {
        hist_edge.record_outcome(5_000, RequestOutcome::Ok);
    }
    hist_edge.record_outcome(10_000_000, RequestOutcome::Timeout);
    assert!((hist_edge.error_rate_pct() - 0.1).abs() < 1e-9);
    assert!(hist_edge.percentile_ms(0.9995) >= 10_000.0);
    assert!(hist_edge.max_ms() >= 10_000.0);
}

#[test]
fn b11_percentile_math_p95_p99_and_merge() {
    let empty = LatencyHistogram::new();
    assert_eq!(empty.percentile_ms(0.95), 0.0);
    assert_eq!(empty.percentile_ms(0.99), 0.0);

    let mut h = LatencyHistogram::new();
    for ms in 1..=100u64 {
        h.record_outcome(ms * 1_000, RequestOutcome::Ok);
    }
    assert_eq!(h.min_ms(), 1.0);
    assert_eq!(h.max_ms(), 100.0);
    assert!((h.mean_ms() - 50.5).abs() < 1e-6);
    assert!((h.p50_ms() - 50.0).abs() < 0.2);
    assert!((h.p95_ms() - 95.0).abs() < 0.2);
    assert!((h.p99_ms() - 99.0).abs() < 0.2);

    // Cross-band 1..=1000 ms (b0 + b1)
    let mut h_wide_a = LatencyHistogram::new();
    let mut h_wide_b = LatencyHistogram::new();
    for ms in 1..=500u64 {
        h_wide_a.record_outcome(ms * 1_000, RequestOutcome::Ok);
    }
    for ms in 501..=1000u64 {
        h_wide_b.record_outcome(ms * 1_000, RequestOutcome::Ok);
    }
    h_wide_a.merge(&h_wide_b);
    assert_eq!(h_wide_a.total_count(), 1_000);
    assert!((h_wide_a.p95_ms() - 950.0).abs() < 1.5);
    assert!((h_wide_a.p99_ms() - 990.0).abs() < 1.5);
}

fn make_sample(elapsed_secs: f64, rss_mib: f64, cpu_pct: f64) -> SampleRecord {
    SampleRecord {
        timestamp_utc: Utc::now() + Duration::seconds(elapsed_secs as i64),
        elapsed_secs,
        app_rss_bytes: (rss_mib * 1024.0 * 1024.0) as u64,
        app_rss_mib: rss_mib,
        postgres_rss_bytes: Some(256 * 1024 * 1024),
        postgres_rss_mib: Some(256.0),
        host_cpu_pct: cpu_pct,
        process_cpu_pct: Some(cpu_pct * 0.5),
        pg_pool_active: Some(4),
        pg_pool_idle: Some(28),
        pg_pool_wait_ms: Some(0.5),
        queue_depth: Some(0),
        oldest_queued_age_secs: Some(0.0),
        lease_lag_secs: Some(0.0),
        read_rps_instant: Some(200.0),
        action_rps_instant: Some(10.0),
        error_rate_pct_instant: Some(0.0),
    }
}

#[test]
fn b11_hour24_vs_hour2_rss_growth_formula() {
    assert_eq!(compute_median(&[10.0, 30.0, 20.0]), Some(20.0));
    assert_eq!(compute_median(&[10.0, 20.0, 30.0, 40.0]), Some(25.0));
    assert_eq!(compute_median(&[]), None);

    // 24h series every 5s: hour 2 median = 200 MiB, hour 24 median = 220 MiB (+10.0% pass)
    let mut samples = Vec::new();
    for t in (0..=86_400).step_by(5) {
        let tf = t as f64;
        let rss = if (3600.0..7200.0).contains(&tf) {
            200.0
        } else if tf >= 82_800.0 {
            // Add an isolated top-1% spike to prove median handles transients properly
            if t % 500 == 0 {
                260.0
            } else {
                220.0
            }
        } else {
            210.0
        };
        samples.push(make_sample(tf, rss, 45.0));
    }

    let growth = compute_rss_growth_24h_vs_2h(&samples, Some(86_400.0)).unwrap();
    assert_eq!(growth.hour2_sample_count, 720);
    assert_eq!(growth.hour24_sample_count, 721);
    assert!((growth.hour2_median_rss_mib - 200.0).abs() < 1e-6);
    assert!((growth.hour24_median_rss_mib - 220.0).abs() < 1e-6);
    assert!((growth.growth_pct - 10.0).abs() < 1e-6);
    assert!(growth.within_10pct_limit);

    // Now push hour 24 median to 221.0 MiB (+10.5% fail)
    for s in samples.iter_mut().filter(|s| s.elapsed_secs >= 82_800.0) {
        s.app_rss_mib = 221.0;
    }
    let growth_fail = compute_rss_growth_24h_vs_2h(&samples, Some(86_400.0)).unwrap();
    assert!((growth_fail.growth_pct - 10.5).abs() < 1e-6);
    assert!(!growth_fail.within_10pct_limit);

    // Short run (< 7200s) returns explicit error
    assert!(compute_rss_growth_24h_vs_2h(&samples[..100], Some(500.0)).is_err());
}

fn passing_round(round: usize) -> RoundWorkloadSummary {
    let ok_fast = CategoryLatencyStats {
        count: 10_000,
        errors: 0,
        timeouts: 0,
        http_errors: 0,
        transport_errors: 0,
        error_rate_pct: 0.0,
        min_ms: 2.0,
        mean_ms: 15.0,
        p50_ms: 14.0,
        p95_ms: 45.0,
        p99_ms: 90.0,
        max_ms: 120.0,
    };
    let ok_chart = CategoryLatencyStats {
        p95_ms: 120.0,
        p99_ms: 240.0,
        ..ok_fast.clone()
    };
    let ok_action = CategoryLatencyStats {
        p95_ms: 85.0,
        p99_ms: 180.0,
        ..ok_fast.clone()
    };
    let overall = CategoryLatencyStats {
        count: 50_000,
        errors: 10,
        timeouts: 2,
        http_errors: 8,
        transport_errors: 0,
        error_rate_pct: 0.02,
        min_ms: 2.0,
        mean_ms: 25.0,
        p50_ms: 20.0,
        p95_ms: 120.0,
        p99_ms: 240.0,
        max_ms: 450.0,
    };
    RoundWorkloadSummary {
        round,
        duration_secs: 1800.0,
        read_rps_achieved: 200.0,
        action_rps_achieved: 10.0,
        list: ok_fast.clone(),
        detail: ok_fast,
        overview: ok_chart.clone(),
        chart_30d: ok_chart,
        action_enqueue: ok_action,
        overall,
    }
}

#[test]
fn b11_threshold_evaluator_pass_fail_smoke_and_worst_round() {
    let mut r1 = passing_round(1);
    let mut r2 = passing_round(2);
    let r3 = passing_round(3);
    r1.list.p95_ms = 30.0;
    r2.list.p95_ms = 55.0;
    r2.overall.error_rate_pct = 0.04;
    let worst = select_worst_round(&[r1, r2, r3]).unwrap();
    assert!((worst.list.p95_ms - 55.0).abs() < 1e-6);
    assert!((worst.overall.error_rate_pct - 0.04).abs() < 1e-6);

    let full_ok = PerfMetricsInput {
        run_id: "perf-full-1".to_string(),
        mode: BenchMode::Full,
        target_read_rps: 200.0,
        target_action_rps: 10.0,
        worst_round: worst.clone(),
        idle_rss_mib: Some(150.0),
        peak_rss_mib: 512.0,
        avg_host_cpu_pct: 62.0,
        collection_round_secs: Some(185.0),
        due_job_enqueue_lag_p95_secs: Some(1.8),
        fault_backlog_drain_secs: Some(320.0),
        rss_growth_24h: Some(RssGrowthReport {
            hour2_sample_count: 720,
            hour24_sample_count: 720,
            hour2_median_rss_mib: 400.0,
            hour24_median_rss_mib: 420.0,
            growth_pct: 5.0,
            within_10pct_limit: true,
        }),
    };
    let rep_ok = evaluate_perf_01(&full_ok);
    assert!(rep_ok.overall_pass);
    assert!(!rep_ok.smoke_only);
    assert!(rep_ok.acceptance_eligible);
    assert!(rep_ok.failures.is_empty());

    // Smoke mode records smoke_only = true and acceptance_eligible = false even when thresholds pass
    let mut smoke_ok = full_ok.clone();
    smoke_ok.mode = BenchMode::Smoke;
    let rep_smoke = evaluate_perf_01(&smoke_ok);
    assert!(rep_smoke.overall_pass);
    assert!(rep_smoke.smoke_only);
    assert!(!rep_smoke.acceptance_eligible);

    // Threshold failure detection across every dimension
    let mut bad = full_ok;
    bad.worst_round.list.p95_ms = 101.0;
    bad.worst_round.detail.p99_ms = 251.0;
    bad.worst_round.overview.p95_ms = 251.0;
    bad.worst_round.chart_30d.p99_ms = 501.0;
    bad.worst_round.action_enqueue.p95_ms = 201.0;
    bad.worst_round.overall.error_rate_pct = 0.1; // boundary: must be strictly < 0.1%
    bad.idle_rss_mib = Some(201.0);
    bad.peak_rss_mib = 769.0;
    bad.avg_host_cpu_pct = 80.5;
    bad.collection_round_secs = Some(241.0);
    bad.due_job_enqueue_lag_p95_secs = Some(5.1);
    bad.fault_backlog_drain_secs = Some(601.0);
    bad.rss_growth_24h.as_mut().unwrap().growth_pct = 10.5;

    let rep_bad = evaluate_perf_01(&bad);
    assert!(!rep_bad.overall_pass);
    assert!(!rep_bad.acceptance_eligible);
    assert_eq!(rep_bad.failures.len(), 13);
}
