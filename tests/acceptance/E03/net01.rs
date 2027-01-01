use super::harness::{dt, month_date, E03Env};
use chrono::Duration as ChronoDuration;
use cp_core::{
    BucketStatus, Clock, InstancePowerState, LightsailMetricDatapoint, MeteringRepo, Role,
    TrafficMetricBucket, TrafficScopeType,
};
use cp_db::db::DbContext;
use cp_db::repos::d07::{CoarseHourlyBackfillInput, D07Repo};
use cp_db::repos::d08::{
    D08Repo, PendingResolutionDecision, PendingVerificationInput, SharedPoolEventType,
};
use cp_db::repos::d28::{D28Repo, TripBreakerInput};
use cp_domain::metering::collect::TrafficCollector;
use cp_domain::metering::ledger::ApplyPoolEventCommand;
use cp_domain::policies::traffic::SafeUnlockRequest;
use cp_http::common::http::{Method, StatusCode};
use cp_sim::MetricSeriesMode;
use serde_json::{json, Value};

/// CP-NET01-001: 5-minute default collection, concurrent/short-interval refresh coalescing,
/// zero duplicate counting across repeated polls of the same 300s bucket, and coverage/delay/gap/next
/// metadata presentation.
pub async fn run_net01_5min_collect_coalesce_and_no_dup_poll() -> anyhow::Result<()> {
    let t0 = dt(2027, 2, 10, 10, 10, 0);
    let env = E03Env::start_at(t0).await?;
    let admin = env.bootstrap_admin().await?;
    let alice = env
        .create_and_login_user(
            &admin,
            "alice",
            "alice@cp.local",
            Role::Member,
            "AlicePass123!",
        )
        .await?;
    let aws_acc = "111122223333";
    let acct = env
        .seed_cloud_account(&admin, aws_acc, "prod-net01-1")
        .await?;
    env.grant_account(
        &admin,
        acct,
        alice.user_id,
        None,
        vec!["read".to_string(), "start".to_string(), "stop".to_string()],
    )
    .await?;
    env.seed_bundle_catalog("us-east-1", "nano_3_0", 1_000)
        .await?;

    let inst = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net01-inst-1",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            true,
            false,
            dt(2027, 2, 10, 10, 0, 0),
        )
        .await?;

    // Set exact 300s bucket metrics for [10:00, 10:05) and [10:05, 10:10)
    env.sim.set_metric_mode(
        aws_acc,
        "us-east-1",
        "net01-inst-1",
        "NetworkIn",
        MetricSeriesMode::Custom(vec![
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 0, 0),
                sum: Some(1_111_000.0),
                unit: "Bytes".to_string(),
            },
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 5, 0),
                sum: Some(2_222_000.0),
                unit: "Bytes".to_string(),
            },
        ]),
    );
    env.sim.set_metric_mode(
        aws_acc,
        "us-east-1",
        "net01-inst-1",
        "NetworkOut",
        MetricSeriesMode::Custom(vec![
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 0, 0),
                sum: Some(3_333_000.0),
                unit: "Bytes".to_string(),
            },
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 5, 0),
                sum: Some(4_444_000.0),
                unit: "Bytes".to_string(),
            },
        ]),
    );

    // 1. Concurrent / rapid 5x manual refresh coalesces and never double-counts
    let d07_repo = D07Repo::with_scanner_pool(env.pools.app.clone(), env.pools.scanner.clone());
    // Seed an active queued refresh job first to verify HTTP refresh coalesces onto it cleanly
    let seeded_job = d07_repo
        .enqueue_or_coalesce_traffic_refresh(
            &DbContext::for_principal(&alice.principal()),
            inst.id,
            alice.user_id,
            "seed-coalesce-req",
        )
        .await?;
    assert!(!seeded_job.coalesced);

    let mut refresh_job_ids = Vec::new();
    for _ in 0..5 {
        let (st, _, body) = env
            .request(
                Method::POST,
                &format!("/api/v1/traffic/instances/{}/refresh", inst.id.0),
                Some(&alice),
                None,
                None,
                None,
                None,
            )
            .await?;
        assert_eq!(st, StatusCode::ACCEPTED, "refresh resp: {body}");
        refresh_job_ids.push(body["job_id"].as_str().unwrap().to_string());
    }
    assert!(
        refresh_job_ids
            .iter()
            .all(|j| j == &seeded_job.job_id.to_string()),
        "all 5 manual refreshes must coalesce onto active refresh job: {refresh_job_ids:?}"
    );
    d07_repo
        .complete_traffic_refresh_job(seeded_job.job_id, true, None, None, t0)
        .await?;

    // 2. Repeatedly collect the same 300s buckets (simulating accelerated pre-threshold polling at +2m, +2m)
    let collector = TrafficCollector::new(env.sim.clone(), d07_repo.clone(), env.clock.clone());
    for _ in 0..3 {
        let out = collector.collect_instance_by_id(inst.id).await?;
        assert!(out.error.is_none());
        env.advance_clock(ChronoDuration::minutes(1));
    }

    // Total must be exact: (1_111_000 + 2_222_000) + (3_333_000 + 4_444_000) = 11_110_000
    let (st_sum, _, sum_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/instances/{}?preset=this_month", inst.id.0),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_sum, StatusCode::OK, "summary: {sum_body}");
    assert_eq!(sum_body["network_in_bytes"], 3_333_000);
    assert_eq!(sum_body["network_out_bytes"], 7_777_000);
    assert_eq!(sum_body["total_bytes"], 11_110_000);
    assert!(sum_body["last_collected_at"].is_string());
    assert!(sum_body["coverage_end_at"].is_string());
    assert!(sum_body["next_collection_at"].is_string());
    assert_eq!(sum_body["stale"], false);
    assert_eq!(sum_body["gap_count"], 0);

    env.cleanup().await?;
    Ok(())
}

/// CP-NET01-002: 300s left-closed right-open paired buckets, explicit zero valid for consecutive
/// confirmation, partial (one-side missing) & negative values marked anomalous, control metric note,
/// and AWS billing vs estimated credits disclosure separation.
pub async fn run_net01_300s_paired_buckets_zero_valid_and_disclosure() -> anyhow::Result<()> {
    let t_now = dt(2027, 2, 10, 10, 20, 0);
    let env = E03Env::start_at(t_now).await?;
    let admin = env.bootstrap_admin().await?;
    let alice = env
        .create_and_login_user(
            &admin,
            "alice",
            "alice@cp.local",
            Role::Member,
            "AlicePass123!",
        )
        .await?;
    let aws_acc = "111122223333";
    let acct = env
        .seed_cloud_account(&admin, aws_acc, "prod-net01-2")
        .await?;
    env.grant_account(&admin, acct, alice.user_id, None, vec!["read".to_string()])
        .await?;
    env.seed_bundle_catalog("us-east-1", "nano_3_0", 1_000)
        .await?;

    let inst = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net01-paired",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            true,
            false,
            dt(2027, 2, 10, 10, 0, 0),
        )
        .await?;

    // [10:00, 10:05): explicit 0 In + 0 Out -> Valid closed bucket
    // [10:05, 10:10): In=1234, Out=missing -> Partial anomaly
    // [10:10, 10:15): In=-50, Out=400 -> NegativeAnomaly
    // [10:15, 10:20): In=1000, Out=2000 -> Valid closed bucket (3000 bytes)
    env.sim.set_metric_mode(
        aws_acc,
        "us-east-1",
        "net01-paired",
        "NetworkIn",
        MetricSeriesMode::Custom(vec![
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 0, 0),
                sum: Some(0.0),
                unit: "Bytes".to_string(),
            },
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 5, 0),
                sum: Some(1234.0),
                unit: "Bytes".to_string(),
            },
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 10, 0),
                sum: Some(-50.0),
                unit: "Bytes".to_string(),
            },
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 15, 0),
                sum: Some(1000.0),
                unit: "Bytes".to_string(),
            },
        ]),
    );
    env.sim.set_metric_mode(
        aws_acc,
        "us-east-1",
        "net01-paired",
        "NetworkOut",
        MetricSeriesMode::Custom(vec![
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 0, 0),
                sum: Some(0.0),
                unit: "Bytes".to_string(),
            },
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 10, 0),
                sum: Some(400.0),
                unit: "Bytes".to_string(),
            },
            LightsailMetricDatapoint {
                timestamp: dt(2027, 2, 10, 10, 15, 0),
                sum: Some(2000.0),
                unit: "Bytes".to_string(),
            },
        ]),
    );

    let d07_repo = D07Repo::with_scanner_pool(env.pools.app.clone(), env.pools.scanner.clone());
    let collector = TrafficCollector::new(env.sim.clone(), d07_repo, env.clock.clone());
    let out = collector.collect_instance_by_id(inst.id).await?;
    assert_eq!(out.partial_count, 1);
    assert_eq!(out.negative_anomaly_count, 1);
    assert_eq!(out.valid_count, 2);

    // Verify buckets via HTTP
    let (st_b, _, buckets_body) = env
        .request(
            Method::GET,
            &format!(
                "/api/v1/traffic/instances/{}/buckets?granularity=300s&limit=10",
                inst.id.0
            ),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_b, StatusCode::OK, "buckets: {buckets_body}");
    let items = buckets_body["items"].as_array().unwrap();
    let b_zero = items
        .iter()
        .find(|b| b["bucket_start"].as_str() == Some("2027-02-10T10:00:00Z"))
        .unwrap();
    assert_eq!(b_zero["status"], "valid");
    assert_eq!(b_zero["total_bytes"], 0);
    let b_partial = items
        .iter()
        .find(|b| b["bucket_start"].as_str() == Some("2027-02-10T10:05:00Z"))
        .unwrap();
    assert_eq!(b_partial["status"], "partial");
    let b_neg = items
        .iter()
        .find(|b| b["bucket_start"].as_str() == Some("2027-02-10T10:10:00Z"))
        .unwrap();
    assert_eq!(b_neg["status"], "negative_anomaly");

    // Verify summary total excludes anomalies, includes explicit zero bucket, and exposes control_definition_note
    let (st_s, _, sum_body) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/instances/{}?preset=this_month", inst.id.0),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_s, StatusCode::OK);
    assert_eq!(sum_body["total_bytes"], 3_000);
    assert_eq!(sum_body["completeness"], "partial");
    assert_eq!(sum_body["gap_count"], 2);
    assert!(sum_body["control_definition_note"]
        .as_str()
        .unwrap()
        .contains("NetworkIn + NetworkOut"));

    // Verify Cost & Credits disclosure separation (AWS billing vs estimated/unverified source & timestamp)
    let (st_cost, _, cost_body) = env
        .request(
            Method::GET,
            "/api/v1/cost/summary",
            Some(&admin),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_cost, StatusCode::OK, "cost summary: {cost_body}");
    assert!(cost_body["estimated_query_cost_notice"].is_string());
    assert!(cost_body["availability"].is_string());

    let (st_cred, _, cred_body) = env
        .request(
            Method::GET,
            "/api/v1/cost/credits",
            Some(&admin),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_cred, StatusCode::OK, "credits: {cred_body}");
    assert!(cred_body["availability"].is_string());

    env.cleanup().await?;
    Ok(())
}

/// CP-NET01-003: 15-minute default staleness, missing/stale not treated as zero and does not
/// release circuit breaker, lookback delayed revision overwrites instead of adding, non-overlapping
/// coarse rollup, and byte-exact consistency across summary/buckets/export.
pub async fn run_net01_15m_stale_revision_and_nonoverlap_rollup() -> anyhow::Result<()> {
    let t0 = dt(2027, 2, 10, 10, 5, 0);
    let env = E03Env::start_at(t0).await?;
    let admin = env.bootstrap_admin().await?;
    let alice = env
        .create_and_login_user(
            &admin,
            "alice",
            "alice@cp.local",
            Role::Member,
            "AlicePass123!",
        )
        .await?;
    let aws_acc = "111122223333";
    let acct = env
        .seed_cloud_account(&admin, aws_acc, "prod-net01-3")
        .await?;
    env.grant_account(
        &admin,
        acct,
        alice.user_id,
        None,
        vec!["read".to_string(), "start".to_string(), "stop".to_string()],
    )
    .await?;
    env.seed_bundle_catalog("us-east-1", "nano_3_0", 1_000)
        .await?;

    let inst = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net01-stale-rev",
            "nano_3_0",
            "nano_3_0",
            InstancePowerState::Running,
            true,
            false,
            dt(2026, 11, 1, 0, 0, 0),
        )
        .await?;

    // Collect initial [10:00, 10:05) -> 1000 + 2000 = 3000
    env.sim.set_metric_mode(
        aws_acc,
        "us-east-1",
        "net01-stale-rev",
        "NetworkIn",
        MetricSeriesMode::Custom(vec![LightsailMetricDatapoint {
            timestamp: dt(2027, 2, 10, 10, 0, 0),
            sum: Some(1_000.0),
            unit: "Bytes".to_string(),
        }]),
    );
    env.sim.set_metric_mode(
        aws_acc,
        "us-east-1",
        "net01-stale-rev",
        "NetworkOut",
        MetricSeriesMode::Custom(vec![LightsailMetricDatapoint {
            timestamp: dt(2027, 2, 10, 10, 0, 0),
            sum: Some(2_000.0),
            unit: "Bytes".to_string(),
        }]),
    );
    let d07_repo = D07Repo::with_scanner_pool(env.pools.app.clone(), env.pools.scanner.clone());
    let collector = TrafficCollector::new(env.sim.clone(), d07_repo.clone(), env.clock.clone());
    collector.collect_instance_by_id(inst.id).await?;

    // Trip a circuit breaker lock on inst, then advance +16m (> 15m default staleness)
    let d28_repo = D28Repo::with_pools(env.pools.app.clone(), env.pools.system.clone());
    let (brk, _) = d28_repo
        .trip_breaker_lock(&TripBreakerInput {
            scope_type: "instance".to_string(),
            instance_id: Some(inst.id),
            tenant_user_id: Some(alice.user_id),
            cloud_account_id: acct,
            resource_generation: Some(1),
            billing_period_month: month_date(2027, 2),
            consecutive_confirmations: 3,
            last_confirmed_bucket_end: Some(dt(2027, 2, 10, 10, 5, 0)),
            evidence_sealed: json!({ "used_bytes": 950_000_000_000_i64, "threshold_bytes": 900_000_000_000_i64 }),
            tripped_at: t0,
            enqueue_force_stop: false,
            rule_id: None,
            policy_version: None,
            request_id: None,
        })
        .await?;

    env.set_clock(dt(2027, 2, 10, 10, 22, 0));
    let (st_stale, _, stale_sum) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/instances/{}?preset=this_month", inst.id.0),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_stale, StatusCode::OK);
    assert_eq!(stale_sum["stale"], true);

    // Stale/missing sample MUST NOT unlock the circuit breaker!
    let unlock_err = env
        .services()
        .d28_services
        .policy
        .safe_unlock_breaker(
            &alice.principal(),
            brk.id,
            &SafeUnlockRequest {
                reason: "try unlock while stale".to_string(),
                new_control_limit_bytes: Some(2_000_000_000_000),
                threshold_adjusted: true,
                request_id: None,
                source_ip: None,
            },
        )
        .await
        .expect_err("stale sample must block breaker unlock");
    assert_eq!(unlock_err.code, cp_core::ErrorCode::ResourceConflict);

    // Lookback delayed revision updates [10:00, 10:05) by overwrite (not addition): 1500 + 2500 = 4000
    env.set_clock(dt(2027, 2, 10, 10, 10, 0));
    env.sim.set_metric_mode(
        aws_acc,
        "us-east-1",
        "net01-stale-rev",
        "NetworkIn",
        MetricSeriesMode::Custom(vec![LightsailMetricDatapoint {
            timestamp: dt(2027, 2, 10, 10, 0, 0),
            sum: Some(1_500.0),
            unit: "Bytes".to_string(),
        }]),
    );
    env.sim.set_metric_mode(
        aws_acc,
        "us-east-1",
        "net01-stale-rev",
        "NetworkOut",
        MetricSeriesMode::Custom(vec![LightsailMetricDatapoint {
            timestamp: dt(2027, 2, 10, 10, 0, 0),
            sum: Some(2_500.0),
            unit: "Bytes".to_string(),
        }]),
    );
    collector.collect_instance_by_id(inst.id).await?;

    // Non-overlapping coarse rollup in 2026-11:
    // Hour 00:00..01:00 has 300s bucket [00:00, 00:05) = 9000+9000=18000;
    // Coarse hourly backfill for 00:00..01:00 MUST be skipped, while 01:00..02:00 = 1000+1000=2000 applies -> total 20_000
    d07_repo
        .upsert_buckets_300s(&[TrafficMetricBucket {
            instance_id: inst.id,
            tenant_user_id: Some(alice.user_id),
            cloud_account_id: acct,
            resource_generation: 1,
            billing_period_month: month_date(2026, 11),
            bucket_start: dt(2026, 11, 1, 0, 0, 0),
            bucket_end: dt(2026, 11, 1, 0, 5, 0),
            bytes_in: Some(9_000),
            bytes_out: Some(9_000),
            data_quality: BucketStatus::Valid,
            source: "lightsail_5m".to_string(),
            revision: 1,
        }])
        .await?;
    d07_repo
        .upsert_coarse_hourly_rollups(
            &[
                CoarseHourlyBackfillInput {
                    instance_id: inst.id,
                    tenant_user_id: Some(alice.user_id),
                    cloud_account_id: acct,
                    resource_generation: 1,
                    billing_period_month: month_date(2026, 11),
                    bucket_start: dt(2026, 11, 1, 0, 0, 0),
                    bytes_in: Some(50_000),
                    bytes_out: Some(50_000),
                    data_quality: BucketStatus::Valid,
                },
                CoarseHourlyBackfillInput {
                    instance_id: inst.id,
                    tenant_user_id: Some(alice.user_id),
                    cloud_account_id: acct,
                    resource_generation: 1,
                    billing_period_month: month_date(2026, 11),
                    bucket_start: dt(2026, 11, 1, 1, 0, 0),
                    bytes_in: Some(1_000),
                    bytes_out: Some(1_000),
                    data_quality: BucketStatus::Valid,
                },
            ],
            env.clock.now_utc(),
        )
        .await?;

    // Check 3-way byte consistency across summary, buckets, JSON export, and CSV export for Feb 2026
    let (_, _, feb_sum) = env
        .request(
            Method::GET,
            &format!("/api/v1/traffic/instances/{}?preset=this_month", inst.id.0),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    let (_, _, feb_bkt) = env
        .request(
            Method::GET,
            &format!(
                "/api/v1/traffic/instances/{}/buckets?granularity=300s&start=2027-02-01T00:00:00Z&end=2027-03-01T00:00:00Z",
                inst.id.0
            ),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    let (_, _, feb_json) = env
        .request(
            Method::GET,
            &format!(
                "/api/v1/traffic/instances/{}/export?format=json&start=2027-02-01T00:00:00Z&end=2027-03-01T00:00:00Z",
                inst.id.0
            ),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    let (st_csv, _, csv_bytes) = env
        .request_raw(
            Method::GET,
            &format!(
                "/api/v1/traffic/instances/{}/export?format=csv&start=2027-02-01T00:00:00Z&end=2027-03-01T00:00:00Z",
                inst.id.0
            ),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_csv, StatusCode::OK);
    let bkt_sum: i64 = feb_bkt["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b["status"] == "valid")
        .filter_map(|b| b["total_bytes"].as_i64())
        .sum();
    let exp_sum: i64 = feb_json
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b["status"] == "valid")
        .filter_map(|b| b["total_bytes"].as_i64())
        .sum();
    let csv_str = String::from_utf8(csv_bytes)?;
    let csv_sum: i64 = csv_str
        .lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| {
            let cols: Vec<&str> = line.split(',').collect();
            if cols.get(6) == Some(&"valid") {
                cols.get(5).and_then(|v| v.parse::<i64>().ok())
            } else {
                None
            }
        })
        .sum();
    assert_eq!(feb_sum["total_bytes"], 4_000);
    assert_eq!(bkt_sum, 4_000);
    assert_eq!(exp_sum, 4_000);
    assert_eq!(csv_sum, 4_000);

    // Also verify Nov 2025 custom range non-overlapping total = 20_000
    let (_, _, nov_sum) = env
        .request(
            Method::GET,
            &format!(
                "/api/v1/traffic/instances/{}?preset=custom&start=2026-11-01T00:00:00Z&end=2026-12-01T00:00:00Z",
                inst.id.0
            ),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(nov_sum["total_bytes"], 20_000);

    env.cleanup().await?;
    Ok(())
}

/// CP-NET01-004: Cross-ownership / rebuild mid-bucket goes to pending verification ledger (never
/// double-attributed); unknown plan quota allows absolute-byte rules, pauses percentage rules, and
/// personal control override never alters AWS shared pool allowance.
pub async fn run_net01_pending_bucket_and_unknown_plan_degrade() -> anyhow::Result<()> {
    let now = dt(2027, 2, 10, 12, 0, 0);
    let env = E03Env::start_at(now).await?;
    let admin = env.bootstrap_admin().await?;
    let alice = env
        .create_and_login_user(
            &admin,
            "alice",
            "alice@cp.local",
            Role::Member,
            "AlicePass123!",
        )
        .await?;
    let bob = env
        .create_and_login_user(
            &admin,
            "bob",
            "bob@cp.local",
            Role::Member,
            "BobPassword123!",
        )
        .await?;
    let aws_acc = "111122223333";
    let acct = env
        .seed_cloud_account(&admin, aws_acc, "prod-net01-4")
        .await?;
    env.grant_account(&admin, acct, alice.user_id, None, vec!["read".to_string()])
        .await?;
    env.grant_account(&admin, acct, bob.user_id, None, vec!["read".to_string()])
        .await?;

    // Instance with unknown custom bundle (not in catalog)
    let inst_unk = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net01-unknown-plan",
            "unknown_custom_bundle_x",
            "unknown_custom_bundle_x",
            InstancePowerState::Running,
            true,
            false,
            dt(2027, 2, 1, 0, 0, 0),
        )
        .await?;

    let inst_unk_abs = env
        .seed_instance_both(
            acct,
            aws_acc,
            Some(alice.user_id),
            "us-east-1",
            "net01-unknown-abs",
            "unknown_custom_bundle_x",
            "unknown_custom_bundle_x",
            InstancePowerState::Running,
            true,
            false,
            dt(2027, 2, 1, 0, 0, 0),
        )
        .await?;

    let d08_repo = D08Repo::with_pools(
        env.pools.app.clone(),
        env.pools.scanner.clone(),
        env.pools.system.clone(),
    );
    let b0 = dt(2027, 2, 10, 10, 0, 0);
    d08_repo
        .upsert_buckets_300s(&[TrafficMetricBucket {
            instance_id: inst_unk.id,
            tenant_user_id: Some(bob.user_id),
            cloud_account_id: acct,
            resource_generation: 1,
            billing_period_month: month_date(2027, 2),
            bucket_start: b0,
            bucket_end: b0 + ChronoDuration::seconds(300),
            bytes_in: Some(10_000_000),
            bytes_out: Some(20_000_000),
            data_quality: BucketStatus::PendingVerification,
            source: "lightsail_5m".to_string(),
            revision: 1,
        }])
        .await?;
    let pending = d08_repo
        .insert_pending_verification_entry(&PendingVerificationInput {
            cloud_account_id: acct,
            instance_id: inst_unk.id,
            resource_generation: 1,
            billing_period_month: month_date(2027, 2),
            bucket_start: b0,
            bucket_end: b0 + ChronoDuration::seconds(300),
            bytes_in: Some(10_000_000),
            bytes_out: Some(20_000_000),
            candidate_user_ids: vec![alice.user_id, bob.user_id],
            reason: "mid-bucket ownership transfer".to_string(),
            occurred_at: now,
        })
        .await?;

    // Neither Alice nor Bob receives double-attributed pending bucket bytes
    let (_, _, alice_sum) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary?period=2027-02",
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    let (_, _, bob_sum) = env
        .request(
            Method::GET,
            "/api/v1/traffic/me/summary?period=2027-02",
            Some(&bob),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(alice_sum["total_bytes"], 0);
    assert_eq!(bob_sum["total_bytes"], 0);

    // Resolve pending entry to Bob -> single attribution, audited
    let resolved = d08_repo
        .resolve_pending_verification_entry(
            &admin.principal(),
            pending.id,
            PendingResolutionDecision::AttributeToUser(bob.user_id),
            now,
        )
        .await?
        .unwrap();
    assert_eq!(resolved.resolved_user_id, Some(bob.user_id));

    // Add a valid closed 300s bucket of 50_000 bytes on inst_unk (unknown quota)
    let b1 = dt(2027, 2, 10, 10, 5, 0);
    let b1_bucket = TrafficMetricBucket {
        instance_id: inst_unk.id,
        tenant_user_id: Some(alice.user_id),
        cloud_account_id: acct,
        resource_generation: 1,
        billing_period_month: month_date(2027, 2),
        bucket_start: b1,
        bucket_end: b1 + ChronoDuration::seconds(300),
        bytes_in: Some(20_000),
        bytes_out: Some(30_000),
        data_quality: BucketStatus::Valid,
        source: "lightsail_5m".to_string(),
        revision: 1,
    };
    d08_repo
        .upsert_buckets_300s(std::slice::from_ref(&b1_bucket))
        .await?;

    let (st_unk, _, unk_sum) = env
        .request(
            Method::GET,
            &format!(
                "/api/v1/traffic/instances/{}?preset=this_month",
                inst_unk.id.0
            ),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(st_unk, StatusCode::OK);
    assert_eq!(unk_sum["total_bytes"], 50_000);
    assert_eq!(unk_sum["quota_source"], "unknown");
    assert!(unk_sum["quota_bytes"].is_null());

    // Percentage rule on unknown-quota instance does NOT fire (safely paused),
    // while absolute_bytes rule (40_000 bytes) DOES fire!
    let (st_pct, _, pct_rule) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst_unk.id.0.to_string(),
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 5000, "action_mode": "notify_only" }
                ]
            })),
        )
        .await?;
    assert_eq!(st_pct, StatusCode::CREATED, "pct rule: {pct_rule}");
    let pct_rule_id = cp_core::TrafficRuleId(pct_rule["id"].as_str().unwrap().parse()?);
    let eval_pct = env
        .eval_rule(
            &alice.principal(),
            pct_rule_id,
            TrafficScopeType::Instance,
            &inst_unk.id.0.to_string(),
            Some(inst_unk.id),
            acct,
            50_000,
            None,
            Some(b1_bucket.clone()),
            None,
            0,
            dt(2027, 2, 1, 0, 0, 0),
        )
        .await?;
    assert!(
        eval_pct.triggered_actions.is_empty(),
        "percentage rule must pause safely when quota is unknown: {eval_pct:?}"
    );

    let (st_abs, _, abs_rule) = env
        .request(
            Method::POST,
            "/api/v1/traffic/rules",
            Some(&alice),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst_unk_abs.id.0.to_string(),
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "absolute_bytes", "threshold_value": 40_000, "action_mode": "notify_only" }
                ]
            })),
        )
        .await?;
    assert_eq!(st_abs, StatusCode::CREATED, "abs rule: {abs_rule}");
    let abs_rule_id = cp_core::TrafficRuleId(abs_rule["id"].as_str().unwrap().parse()?);
    let eval_abs = env
        .eval_rule(
            &alice.principal(),
            abs_rule_id,
            TrafficScopeType::Instance,
            &inst_unk_abs.id.0.to_string(),
            Some(inst_unk_abs.id),
            acct,
            50_000,
            None,
            Some(b1_bucket),
            None,
            0,
            dt(2027, 2, 1, 0, 0, 0),
        )
        .await?;
    assert_eq!(eval_abs.triggered_actions.len(), 1);

    // Personal control_limit_bytes override shows up in instance summary without changing AWS shared pool allowance
    let (st_ovr_upd, _, ovr_upd) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/traffic/rules/{}", pct_rule_id.0),
            Some(&alice),
            None,
            None,
            None,
            Some(json!({
                "scope_type": "instance",
                "scope_id": inst_unk.id.0.to_string(),
                "control_limit_bytes": 500_000_000_i64,
                "tiers": [
                    { "tier_order": 1, "threshold_kind": "percent_bps", "threshold_value": 5000, "action_mode": "notify_only" }
                ]
            })),
        )
        .await?;
    assert_eq!(
        st_ovr_upd,
        StatusCode::OK,
        "override rule update: {ovr_upd}"
    );
    let (_, _, ovr_sum) = env
        .request(
            Method::GET,
            &format!(
                "/api/v1/traffic/instances/{}?preset=this_month",
                inst_unk.id.0
            ),
            Some(&alice),
            None,
            None,
            None,
            None,
        )
        .await?;
    assert_eq!(ovr_sum["quota_bytes"], 500_000_000);
    assert_eq!(ovr_sum["quota_source"], "user_override");

    let pool_out = env
        .services()
        .d08_services
        .ledger
        .apply_pool_event(
            None,
            &ApplyPoolEventCommand {
                cloud_account_id: acct,
                region: "us-east-1".to_string(),
                bundle_id_or_group: "unknown_custom_bundle_x".to_string(),
                event_type: SharedPoolEventType::Create,
                instance_id: Some(inst_unk.id),
                resource_generation: Some(1),
                delta_active_instances: 1,
                delta_deleted_instances: 0,
                delta_in_bytes: 20_000,
                delta_out_bytes: 30_000,
                delta_unverified_bytes: 0,
                quota_source: None,
                has_incomplete_history: false,
                note: Some("unknown plan pool check".to_string()),
            },
        )
        .await?;
    assert_eq!(pool_out.total_allowance_bytes, 0);
    assert_ne!(pool_out.completeness, "complete");

    let _: Value = json!(null);
    env.cleanup().await?;
    Ok(())
}
