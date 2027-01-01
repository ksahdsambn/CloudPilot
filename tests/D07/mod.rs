//! Stage D task D07 real PostgreSQL 17 + `SimAwsSuite` + `SimClock` integration tests (`NET-01`).
//!
//! Covers:
//! 1. 300s UTC `[start, end)` alignment, UTC month boundary isolation, and no overlapping double-counting.
//! 2. Gap backfill without double-counting (300s lookback healing & coarse `>63d` backfill).
//! 3. Outage missingness stored as `NULL` / `"missing"` (NEVER zero-filled) vs explicit zero-traffic (`0` valid),
//!    plus `Partial` and `NegativeAnomaly` handling.
//! 4. Freshness/stale flags (`>15m` lag, `MetricSeriesMode::Stale`) and single-poll AWS failure tolerance.
//! 5. HTTP routes (`/api/v1/traffic/instances/{id}*`) with `C01`/`C11` auth, `C02` RBAC/grants,
//!    Forced RLS tenant isolation, coalesced refresh, keyset pagination, and CSV/JSON export.

mod harness;

use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use cp_core::{
    BucketStatus, Clock, LightsailMetricDatapoint, MeteringRepo, Role, TrafficMetricBucket,
};
use cp_db::db::{begin_scanner_tx, verify_forced_rls_coverage, DbContext};
use cp_domain::metering::collect::{CollectionPollStatus, TrafficCollector};
use cp_http::routes::d07::D07HttpState;
use cp_sim::aws::{MetricSeriesMode, SimAwsSuite};
use cp_sim::clock::SimClock;
use cp_sim::faults::SimFault;
use harness::{
    build_c02_authz, make_d07_repo, make_principal, make_sim_instance, seed_d07_fixture,
    spawn_d07_server, EphemeralPg, TokenMapAuthenticator,
};
use sqlx::Row;
use std::collections::BTreeMap;
use std::sync::Arc;

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss)
        .single()
        .expect("valid UTC datetime")
}

#[tokio::test]
async fn d07_300s_alignment_month_boundary_and_no_double_counting() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;

    let forced_tables = verify_forced_rls_coverage(&admin_pool).await?;
    assert!(forced_tables
        .iter()
        .any(|t| t == "traffic_metric_buckets_300s"));
    assert!(forced_tables.iter().any(|t| t == "traffic_rollups_hourly"));
    assert!(forced_tables.iter().any(|t| t == "traffic_rollups_daily"));
    assert!(forced_tables.iter().any(|t| t == "traffic_rollups_monthly"));

    let t_create = utc(2026, 1, 1, 0, 0, 0);
    let seed = seed_d07_fixture(&pools, t_create).await?;
    let repo = make_d07_repo(&pools);

    let clock = SimClock::new(utc(2026, 1, 31, 23, 47, 19)); // intentionally unaligned clock
    let sim = Arc::new(SimAwsSuite::with_clock(clock.clone()));
    sim.seed_instance(
        &seed.aws_account_id.0,
        make_sim_instance("d07-inst-a", "us-east-1", &seed.aws_account_id.0, t_create),
    );
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkIn",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 1_000.0,
        },
    );
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkOut",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 2_000.0,
        },
    );

    let collector = TrafficCollector::new(sim.clone(), repo.clone(), Arc::new(clock.clone()));

    // Poll 1 at 23:47:19 -> aligns down to 23:45:00, collecting 6 buckets [23:15, 23:45).
    let out1 = collector.collect_instance_by_id(seed.inst_a_id).await?;
    assert_eq!(out1.status, CollectionPollStatus::Succeeded);
    assert_eq!(out1.window_start, Some(utc(2026, 1, 31, 23, 15, 0)));
    assert_eq!(out1.window_end, Some(utc(2026, 1, 31, 23, 45, 0)));
    assert_eq!(out1.valid_count, 6);

    // Poll 2 at 23:52:00 -> aligns to 23:50:00, overlapping 5 buckets [23:20, 23:45) + 1 new [23:45, 23:50).
    clock.set(utc(2026, 1, 31, 23, 52, 0));
    let out2 = collector.collect_instance_by_id(seed.inst_a_id).await?;
    assert_eq!(out2.status, CollectionPollStatus::Succeeded);
    assert_eq!(out2.valid_count, 6);

    let user_a_ctx = DbContext::for_user(seed.user_a_id, Role::Member);
    let jan_summary = repo
        .query_instance_traffic_summary(
            &user_a_ctx,
            seed.inst_a_id,
            utc(2026, 1, 1, 0, 0, 0),
            utc(2026, 2, 1, 0, 0, 0),
        )
        .await?
        .expect("jan summary");
    // 7 distinct 300s buckets: 7 * 1000 in, 7 * 2000 out = 21000 total (NO double-counting!).
    assert_eq!(jan_summary.network_in_bytes, 7_000);
    assert_eq!(jan_summary.network_out_bytes, 14_000);
    assert_eq!(jan_summary.total_bytes, 21_000);
    assert_eq!(jan_summary.valid_bucket_count, 7);

    // Verify hourly/daily/monthly rollups also match exact non-overlapping totals.
    let mut tx = begin_scanner_tx(repo.scanner_pool()).await?;
    let (h_in, h_out): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(bytes_in), 0)::bigint, COALESCE(SUM(bytes_out), 0)::bigint
         FROM traffic_rollups_hourly WHERE instance_id = $1",
    )
    .bind(seed.inst_a_id.0)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!((h_in, h_out), (7_000, 14_000));

    let (m_in, m_out): (i64, i64) = sqlx::query_as(
        "SELECT bytes_in, bytes_out FROM traffic_rollups_monthly
         WHERE instance_id = $1 AND billing_period_month = $2",
    )
    .bind(seed.inst_a_id.0)
    .bind(NaiveDate::from_ymd_opt(2026, 1, 1).unwrap())
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!((m_in, m_out), (7_000, 14_000));
    tx.commit().await?;

    // Repo rejects unaligned and cross-month buckets.
    let unaligned_err = repo
        .upsert_buckets_300s(&[TrafficMetricBucket {
            instance_id: seed.inst_a_id,
            tenant_user_id: Some(seed.user_a_id),
            cloud_account_id: seed.account_id,
            resource_generation: 1,
            billing_period_month: NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            bucket_start: utc(2026, 1, 31, 23, 51, 0),
            bucket_end: utc(2026, 1, 31, 23, 56, 0),
            bytes_in: Some(10),
            bytes_out: Some(10),
            data_quality: BucketStatus::Valid,
            source: "lightsail_5m".to_string(),
            revision: 1,
        }])
        .await;
    assert!(unaligned_err.is_err());

    let cross_month_err = repo
        .upsert_buckets_300s(&[TrafficMetricBucket {
            instance_id: seed.inst_a_id,
            tenant_user_id: Some(seed.user_a_id),
            cloud_account_id: seed.account_id,
            resource_generation: 1,
            billing_period_month: NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            bucket_start: utc(2026, 1, 31, 23, 55, 0),
            bucket_end: utc(2026, 2, 1, 0, 5, 0),
            bytes_in: Some(10),
            bytes_out: Some(10),
            data_quality: BucketStatus::Valid,
            source: "lightsail_5m".to_string(),
            revision: 1,
        }])
        .await;
    assert!(cross_month_err.is_err());

    // Advance SimClock across UTC month boundary into Feb 1 00:15 -> Jan stays untouched, Feb gets 3 buckets.
    clock.set(utc(2026, 2, 1, 0, 15, 0));
    let out_feb = collector.collect_instance_by_id(seed.inst_a_id).await?;
    assert_eq!(out_feb.window_start, Some(utc(2026, 2, 1, 0, 0, 0)));
    assert_eq!(out_feb.window_end, Some(utc(2026, 2, 1, 0, 15, 0)));
    assert_eq!(out_feb.valid_count, 3);

    let jan_after = repo
        .query_instance_traffic_summary(
            &user_a_ctx,
            seed.inst_a_id,
            utc(2026, 1, 1, 0, 0, 0),
            utc(2026, 2, 1, 0, 0, 0),
        )
        .await?
        .expect("jan summary");
    assert_eq!(jan_after.total_bytes, 21_000);

    let feb_summary = repo
        .query_instance_traffic_summary(
            &user_a_ctx,
            seed.inst_a_id,
            utc(2026, 2, 1, 0, 0, 0),
            utc(2026, 3, 1, 0, 0, 0),
        )
        .await?
        .expect("feb summary");
    assert_eq!(feb_summary.network_in_bytes, 3_000);
    assert_eq!(feb_summary.network_out_bytes, 6_000);
    assert_eq!(feb_summary.total_bytes, 9_000);

    admin_pool.close().await;
    pools.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d07_gap_backfill_outage_missingness_zero_traffic_and_coarse_non_overlap(
) -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;

    let t_create = utc(2026, 1, 1, 0, 0, 0);
    let seed = seed_d07_fixture(&pools, t_create).await?;
    let repo = make_d07_repo(&pools);

    let clock = SimClock::new(utc(2026, 1, 15, 10, 15, 0));
    let sim = Arc::new(SimAwsSuite::with_clock(clock.clone()));
    sim.seed_instance(
        &seed.aws_account_id.0,
        make_sim_instance("d07-inst-a", "us-east-1", &seed.aws_account_id.0, t_create),
    );

    // 1. Outage missingness: AWS returns empty metricData -> MUST be stored as NULL / 'missing', NEVER 0.
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkIn",
        MetricSeriesMode::Missing,
    );
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkOut",
        MetricSeriesMode::Missing,
    );

    let collector = TrafficCollector::new(sim.clone(), repo.clone(), Arc::new(clock.clone()));
    let out_missing = collector.collect_instance_by_id(seed.inst_a_id).await?;
    assert_eq!(out_missing.valid_count, 0);
    assert_eq!(out_missing.missing_count, 6);

    // Verify raw PG17 columns store NULL (not 0).
    let mut tx = begin_scanner_tx(repo.scanner_pool()).await?;
    let row = sqlx::query(
        "SELECT bytes_in, bytes_out, bytes_total, both_directions_valid, data_quality
         FROM traffic_metric_buckets_300s
         WHERE instance_id = $1 AND bucket_start = $2",
    )
    .bind(seed.inst_a_id.0)
    .bind(utc(2026, 1, 15, 9, 45, 0))
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(row.get::<Option<i64>, _>("bytes_in"), None);
    assert_eq!(row.get::<Option<i64>, _>("bytes_out"), None);
    assert_eq!(row.get::<Option<i64>, _>("bytes_total"), None);
    assert!(!row.get::<bool, _>("both_directions_valid"));
    assert_eq!(row.get::<String, _>("data_quality"), "missing");
    tx.commit().await?;

    // Check HTTP JSON & CSV export for missingness (no zero-filling!).
    let mut tokens = BTreeMap::new();
    tokens.insert(
        "tok_a".to_string(),
        make_principal(seed.user_a_id, "user_a_d07", Role::Member, vec!["*"]),
    );
    let d07_state = Arc::new(
        D07HttpState::new(repo.clone())
            .with_clock(Arc::new(clock.clone()))
            .with_authz(build_c02_authz(&pools)),
    );
    let client = spawn_d07_server(TokenMapAuthenticator { tokens }, d07_state).await;

    let sum_missing = client
        .request(
            "GET",
            &format!(
                "/api/v1/traffic/instances/{}?preset=this_month",
                seed.inst_a_id.0
            ),
            Some("tok_a"),
            None,
            None,
        )
        .await;
    assert_eq!(sum_missing.status, 200);
    assert_eq!(sum_missing.body["completeness"], "missing");
    assert_eq!(sum_missing.body["gap_count"], 6);

    let csv_missing = client
        .request(
            "GET",
            &format!(
                "/api/v1/traffic/instances/{}/export?format=csv",
                seed.inst_a_id.0
            ),
            Some("tok_a"),
            None,
            None,
        )
        .await;
    assert_eq!(csv_missing.status, 200);
    assert!(csv_missing
        .content_type
        .as_deref()
        .is_some_and(|ct| ct.contains("text/csv")));
    assert!(csv_missing.raw_body.contains(",300,,,,missing"));
    assert!(!csv_missing.raw_body.contains(",300,0,0,0,missing"));

    // 2. Gap recovery: AWS recovers at 10:30 -> lookback heals [09:45, 10:15) + collects [10:15, 10:30)
    //    with explicit ZERO traffic for [09:45, 10:00) and 500 bytes for [10:00, 10:30).
    let mut pts_in = Vec::new();
    let mut pts_out = Vec::new();
    for i in 0..9 {
        let ts = utc(2026, 1, 15, 9, 45, 0) + Duration::seconds(i * 300);
        let val = if i < 3 { 0.0 } else { 500.0 };
        pts_in.push(LightsailMetricDatapoint {
            timestamp: ts,
            sum: Some(val),
            unit: "Bytes".to_string(),
        });
        pts_out.push(LightsailMetricDatapoint {
            timestamp: ts,
            sum: Some(val),
            unit: "Bytes".to_string(),
        });
    }
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkIn",
        MetricSeriesMode::Custom(pts_in),
    );
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkOut",
        MetricSeriesMode::Custom(pts_out),
    );
    clock.set(utc(2026, 1, 15, 10, 30, 0));
    let out_healed = collector.collect_instance_by_id(seed.inst_a_id).await?;
    assert_eq!(out_healed.valid_count, 9);
    assert_eq!(out_healed.missing_count, 0);

    // Explicit 0-traffic bucket at 09:45 is Valid with 0 bytes & bumped revision!
    let mut tx = begin_scanner_tx(repo.scanner_pool()).await?;
    let row_zero = sqlx::query(
        "SELECT bytes_in, bytes_out, bytes_total, data_quality, revision
         FROM traffic_metric_buckets_300s
         WHERE instance_id = $1 AND bucket_start = $2",
    )
    .bind(seed.inst_a_id.0)
    .bind(utc(2026, 1, 15, 9, 45, 0))
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(row_zero.get::<Option<i64>, _>("bytes_in"), Some(0));
    assert_eq!(row_zero.get::<Option<i64>, _>("bytes_out"), Some(0));
    assert_eq!(row_zero.get::<Option<i64>, _>("bytes_total"), Some(0));
    assert_eq!(row_zero.get::<String, _>("data_quality"), "valid");
    assert!(row_zero.get::<i32, _>("revision") >= 2);
    tx.commit().await?;

    // Summary now shows 6 * (500 + 500) = 6000 total bytes, completeness == "complete".
    let sum_healed = client
        .request(
            "GET",
            &format!(
                "/api/v1/traffic/instances/{}?preset=this_month",
                seed.inst_a_id.0
            ),
            Some("tok_a"),
            None,
            None,
        )
        .await;
    assert_eq!(sum_healed.status, 200);
    assert_eq!(sum_healed.body["network_in_bytes"], 3_000);
    assert_eq!(sum_healed.body["network_out_bytes"], 3_000);
    assert_eq!(sum_healed.body["total_bytes"], 6_000);
    assert_eq!(sum_healed.body["completeness"], "complete");
    assert_eq!(sum_healed.body["gap_count"], 0);

    // 3. Partial + NegativeAnomaly in [10:30, 10:40) are stored distinctly and never zero-filled.
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkIn",
        MetricSeriesMode::Custom(vec![
            LightsailMetricDatapoint {
                timestamp: utc(2026, 1, 15, 10, 30, 0),
                sum: Some(123.0),
                unit: "Bytes".to_string(),
            },
            LightsailMetricDatapoint {
                timestamp: utc(2026, 1, 15, 10, 35, 0),
                sum: Some(-50.0),
                unit: "Bytes".to_string(),
            },
        ]),
    );
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkOut",
        MetricSeriesMode::Custom(vec![LightsailMetricDatapoint {
            timestamp: utc(2026, 1, 15, 10, 35, 0),
            sum: Some(400.0),
            unit: "Bytes".to_string(),
        }]),
    );
    clock.set(utc(2026, 1, 15, 10, 40, 0));
    let out_anom = collector.collect_instance_by_id(seed.inst_a_id).await?;
    assert_eq!(out_anom.partial_count, 1);
    assert_eq!(out_anom.negative_anomaly_count, 1);

    // Valid total must remain unchanged at 6,000, completeness now "partial", gap_count == 2.
    let sum_partial = client
        .request(
            "GET",
            &format!(
                "/api/v1/traffic/instances/{}?preset=this_month",
                seed.inst_a_id.0
            ),
            Some("tok_a"),
            None,
            None,
        )
        .await;
    assert_eq!(sum_partial.body["total_bytes"], 6_000);
    assert_eq!(sum_partial.body["completeness"], "partial");
    assert_eq!(sum_partial.body["gap_count"], 2);

    // 4. Coarse backfill (>63 days old) across [2025-11-01 00:00, 2025-11-01 03:00):
    //    Suppose hour [00:00, 01:00) already has a valid 300s bucket (9000 in + 9000 out);
    //    coarse hourly backfill for [00:00, 03:00) MUST NOT double-count [00:00, 01:00)!
    repo.upsert_buckets_300s(&[TrafficMetricBucket {
        instance_id: seed.inst_a_id,
        tenant_user_id: Some(seed.user_a_id),
        cloud_account_id: seed.account_id,
        resource_generation: 1,
        billing_period_month: NaiveDate::from_ymd_opt(2025, 11, 1).unwrap(),
        bucket_start: utc(2025, 11, 1, 0, 0, 0),
        bucket_end: utc(2025, 11, 1, 0, 5, 0),
        bytes_in: Some(9_000),
        bytes_out: Some(9_000),
        data_quality: BucketStatus::Valid,
        source: "lightsail_5m".to_string(),
        revision: 1,
    }])
    .await?;

    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkIn",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 1_000.0,
        },
    );
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkOut",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 1_000.0,
        },
    );
    let inst_rec = repo
        .get_instance_for_collection(seed.inst_a_id)
        .await?
        .expect("inst rec");
    collector
        .backfill_coarse_range(
            &inst_rec,
            utc(2025, 11, 1, 0, 0, 0),
            utc(2025, 11, 1, 3, 0, 0),
        )
        .await?;

    let nov_summary = repo
        .query_instance_traffic_summary(
            &DbContext::for_user(seed.user_a_id, Role::Member),
            seed.inst_a_id,
            utc(2025, 11, 1, 0, 0, 0),
            utc(2025, 12, 1, 0, 0, 0),
        )
        .await?
        .expect("nov summary");
    // [00:00, 00:05) = 9000+9000=18000 (300s in hour 00:00..01:00);
    // [01:00, 03:00) = 2 coarse hours * 2000 = 4000; total = 22000 (NO overlap on 00:00..01:00!).
    assert_eq!(nov_summary.network_in_bytes, 11_000);
    assert_eq!(nov_summary.network_out_bytes, 11_000);
    assert_eq!(nov_summary.total_bytes, 22_000);
    assert!(nov_summary.used_coarse_backfill);

    // Explicitly attempting to write coarse hourly backfill over hour 00:00..01:00 (which already
    // holds a 300s bucket) must be ignored and never double-counted.
    repo.upsert_coarse_hourly_rollups(
        &[cp_db::repos::d07::CoarseHourlyBackfillInput {
            instance_id: seed.inst_a_id,
            tenant_user_id: Some(seed.user_a_id),
            cloud_account_id: seed.account_id,
            resource_generation: 1,
            billing_period_month: NaiveDate::from_ymd_opt(2025, 11, 1).unwrap(),
            bucket_start: utc(2025, 11, 1, 0, 0, 0),
            bytes_in: Some(50_000),
            bytes_out: Some(50_000),
            data_quality: BucketStatus::Valid,
        }],
        clock.now_utc(),
    )
    .await?;

    let nov_after = repo
        .query_instance_traffic_summary(
            &DbContext::for_user(seed.user_a_id, Role::Member),
            seed.inst_a_id,
            utc(2025, 11, 1, 0, 0, 0),
            utc(2025, 12, 1, 0, 0, 0),
        )
        .await?
        .expect("nov summary after");
    assert_eq!(nov_after.total_bytes, 22_000);

    admin_pool.close().await;
    pools.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d07_freshness_stale_detection_and_single_poll_failure_tolerance() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;

    let t_create = utc(2026, 1, 1, 0, 0, 0);
    let seed = seed_d07_fixture(&pools, t_create).await?;
    let repo = make_d07_repo(&pools);

    let clock = SimClock::new(utc(2026, 1, 15, 12, 0, 0));
    let sim = Arc::new(SimAwsSuite::with_clock(clock.clone()));
    sim.seed_instance(
        &seed.aws_account_id.0,
        make_sim_instance("d07-inst-a", "us-east-1", &seed.aws_account_id.0, t_create),
    );
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkIn",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 2_000.0,
        },
    );
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkOut",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 3_000.0,
        },
    );

    let collector = TrafficCollector::new(sim.clone(), repo.clone(), Arc::new(clock.clone()));
    let ok_poll = collector.collect_instance_by_id(seed.inst_a_id).await?;
    assert_eq!(ok_poll.status, CollectionPollStatus::Succeeded);
    assert!(!ok_poll.stale);
    assert_eq!(
        ok_poll.latest_complete_bucket_end,
        Some(utc(2026, 1, 15, 12, 0, 0))
    );

    // Single-poll failure tolerance: inject Throttle on GetInstanceMetricData.
    clock.advance(Duration::seconds(300)); // 12:05:00Z
    sim.inject_fault("GetInstanceMetricData", SimFault::Throttle);
    let failed_poll = collector.collect_instance_by_id(seed.inst_a_id).await?;
    assert_eq!(failed_poll.status, CollectionPollStatus::FailedRetained);
    assert!(failed_poll.error.is_some());
    assert_eq!(failed_poll.checkpoint.consecutive_failures, 1);
    assert_eq!(
        failed_poll.checkpoint.coverage_end_at,
        Some(utc(2026, 1, 15, 12, 0, 0))
    );
    assert!(!failed_poll.stale); // 5m lag <= 15m default threshold

    // Existing valid buckets remain intact (6 * 5000 = 30,000 bytes).
    let user_a_ctx = DbContext::for_user(seed.user_a_id, Role::Member);
    let sum_after_fail = repo
        .query_instance_traffic_summary(
            &user_a_ctx,
            seed.inst_a_id,
            utc(2026, 1, 1, 0, 0, 0),
            utc(2026, 2, 1, 0, 0, 0),
        )
        .await?
        .expect("summary");
    assert_eq!(sum_after_fail.total_bytes, 30_000);

    // Advance clock past 15m stale threshold -> 12:20:00Z (20m lag from 12:00:00Z).
    clock.set(utc(2026, 1, 15, 12, 20, 0));

    let mut tokens = BTreeMap::new();
    tokens.insert(
        "tok_a".to_string(),
        make_principal(seed.user_a_id, "user_a_d07", Role::Member, vec!["*"]),
    );
    let d07_state = Arc::new(
        D07HttpState::new(repo.clone())
            .with_clock(Arc::new(clock.clone()))
            .with_authz(build_c02_authz(&pools)),
    );
    let client = spawn_d07_server(TokenMapAuthenticator { tokens }, d07_state).await;

    let stale_resp = client
        .request(
            "GET",
            &format!(
                "/api/v1/traffic/instances/{}?preset=this_month",
                seed.inst_a_id.0
            ),
            Some("tok_a"),
            None,
            None,
        )
        .await;
    assert_eq!(stale_resp.status, 200);
    assert_eq!(stale_resp.body["stale"], true);

    // Next poll succeeds without fault -> heals gap [12:00, 12:20) and clears stale + failures!
    let recovered = collector.collect_instance_by_id(seed.inst_a_id).await?;
    assert_eq!(recovered.status, CollectionPollStatus::Succeeded);
    assert_eq!(recovered.checkpoint.consecutive_failures, 0);
    assert_eq!(
        recovered.latest_complete_bucket_end,
        Some(utc(2026, 1, 15, 12, 20, 0))
    );
    assert!(!recovered.stale);

    let fresh_resp = client
        .request(
            "GET",
            &format!(
                "/api/v1/traffic/instances/{}?preset=this_month",
                seed.inst_a_id.0
            ),
            Some("tok_a"),
            None,
            None,
        )
        .await;
    assert_eq!(fresh_resp.status, 200);
    assert_eq!(fresh_resp.body["stale"], false);
    // 10 distinct buckets total: [11:30, 12:20) = 10 * (2000 + 3000) = 50,000 bytes.
    assert_eq!(fresh_resp.body["total_bytes"], 50_000);

    admin_pool.close().await;
    pools.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d07_http_auth_c02_rbac_rls_isolation_coalesced_refresh_and_pagination(
) -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;

    let t_create = utc(2026, 1, 1, 0, 0, 0);
    let seed = seed_d07_fixture(&pools, t_create).await?;
    let repo = make_d07_repo(&pools);

    let clock = SimClock::new(utc(2026, 1, 20, 8, 30, 0));
    let sim = Arc::new(SimAwsSuite::with_clock(clock.clone()));
    for (name, region) in [
        ("d07-inst-a", "us-east-1"),
        ("d07-inst-b", "us-west-2"),
        ("d07-inst-r", "us-east-1"),
    ] {
        sim.seed_instance(
            &seed.aws_account_id.0,
            make_sim_instance(name, region, &seed.aws_account_id.0, t_create),
        );
    }

    let mut tokens = BTreeMap::new();
    tokens.insert(
        "tok_admin".to_string(),
        make_principal(seed.admin_id, "admin_d07", Role::SuperAdmin, vec!["*"]),
    );
    tokens.insert(
        "tok_a".to_string(),
        make_principal(seed.user_a_id, "user_a_d07", Role::Member, vec!["*"]),
    );
    tokens.insert(
        "tok_a_read".to_string(),
        make_principal(
            seed.user_a_id,
            "user_a_d07",
            Role::Member,
            vec!["traffic:read"],
        ),
    );
    tokens.insert(
        "tok_a_write".to_string(),
        make_principal(
            seed.user_a_id,
            "user_a_d07",
            Role::Member,
            vec!["traffic:write"],
        ),
    );
    tokens.insert(
        "tok_b".to_string(),
        make_principal(seed.user_b_id, "user_b_d07", Role::Member, vec!["*"]),
    );
    tokens.insert(
        "tok_ro".to_string(),
        make_principal(seed.readonly_id, "readonly_d07", Role::Readonly, vec!["*"]),
    );

    // 1. Queue-only server (no dispatcher) to test coalesced POST /refresh job deduplication.
    let state_queued = Arc::new(
        D07HttpState::new(repo.clone())
            .with_clock(Arc::new(clock.clone()))
            .with_authz(build_c02_authz(&pools)),
    );
    let client_q = spawn_d07_server(
        TokenMapAuthenticator {
            tokens: tokens.clone(),
        },
        state_queued,
    )
    .await;

    // Unauthenticated -> 401
    let unauth = client_q
        .request(
            "GET",
            &format!("/api/v1/traffic/instances/{}", seed.inst_a_id.0),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(unauth.status, 401);

    // Cross-tenant RLS isolation: User A cannot read, export, or refresh User B's instance -> 404.
    for (method, suffix) in [
        ("GET", ""),
        ("GET", "/buckets"),
        ("GET", "/export?format=json"),
        ("POST", "/refresh"),
    ] {
        let r = client_q
            .request(
                method,
                &format!("/api/v1/traffic/instances/{}{suffix}", seed.inst_b_id.0),
                Some("tok_a"),
                None,
                None,
            )
            .await;
        assert_eq!(
            r.status, 404,
            "expected 404 for {method} {suffix} on User B instance"
        );
    }

    // Readonly user: GET -> 200, POST /refresh -> 403.
    let ro_get = client_q
        .request(
            "GET",
            &format!("/api/v1/traffic/instances/{}", seed.inst_r_id.0),
            Some("tok_ro"),
            None,
            None,
        )
        .await;
    assert_eq!(ro_get.status, 200);
    let ro_post = client_q
        .request(
            "POST",
            &format!("/api/v1/traffic/instances/{}/refresh", seed.inst_r_id.0),
            Some("tok_ro"),
            None,
            None,
        )
        .await;
    assert_eq!(ro_post.status, 403);

    // API token scopes: traffic:read allows GET, denies POST /refresh -> 403.
    let tok_read_get = client_q
        .request(
            "GET",
            &format!("/api/v1/traffic/instances/{}", seed.inst_a_id.0),
            Some("tok_a_read"),
            None,
            None,
        )
        .await;
    assert_eq!(tok_read_get.status, 200);
    let tok_read_post = client_q
        .request(
            "POST",
            &format!("/api/v1/traffic/instances/{}/refresh", seed.inst_a_id.0),
            Some("tok_a_read"),
            None,
            None,
        )
        .await;
    assert_eq!(tok_read_post.status, 403);

    // Coalescing: two POST /refresh calls for inst_a return the SAME queued job_id.
    let ref1 = client_q
        .request(
            "POST",
            &format!("/api/v1/traffic/instances/{}/refresh", seed.inst_a_id.0),
            Some("tok_a_write"),
            None,
            None,
        )
        .await;
    assert_eq!(ref1.status, 202);
    let ref2 = client_q
        .request(
            "POST",
            &format!("/api/v1/traffic/instances/{}/refresh", seed.inst_a_id.0),
            Some("tok_a_write"),
            None,
            None,
        )
        .await;
    assert_eq!(ref2.status, 202);
    assert_eq!(ref1.body["job_id"], ref2.body["job_id"]);
    assert_eq!(
        ref2.body["message"],
        "coalesced onto active traffic refresh job"
    );

    // Mark the queued job succeeded so we can test inline execution with collector.
    let job_uuid = uuid::Uuid::parse_str(ref1.body["job_id"].as_str().unwrap()).unwrap();
    repo.complete_traffic_refresh_job(
        cp_core::JobId::from_uuid(job_uuid),
        true,
        None,
        None,
        clock.now_utc(),
    )
    .await?;

    // 2. Inline collector server to verify end-to-end refresh + keyset pagination + super_admin access.
    let collector = Arc::new(TrafficCollector::new(
        sim.clone(),
        repo.clone(),
        Arc::new(clock.clone()),
    ));
    let state_inline = Arc::new(
        D07HttpState::new(repo.clone())
            .with_collector(collector)
            .with_authz(build_c02_authz(&pools)),
    );
    let client = spawn_d07_server(TokenMapAuthenticator { tokens }, state_inline).await;

    // SuperAdmin can refresh User B's instance (defaults to 1_000_000 bytes/bucket in SimAwsSuite).
    let admin_ref = client
        .request(
            "POST",
            &format!("/api/v1/traffic/instances/{}/refresh", seed.inst_b_id.0),
            Some("tok_admin"),
            None,
            None,
        )
        .await;
    assert_eq!(admin_ref.status, 202);

    // Keyset pagination on /buckets?granularity=300s&limit=2&sort_dir=asc returns 6 buckets across 3 pages.
    let mut seen_starts = Vec::new();
    let mut cursor_q = String::new();
    for _ in 0..5 {
        let path = format!(
            "/api/v1/traffic/instances/{}/buckets?granularity=300s&limit=2&sort_dir=asc{cursor_q}",
            seed.inst_b_id.0
        );
        let page = client
            .request("GET", &path, Some("tok_b"), None, None)
            .await;
        assert_eq!(page.status, 200);
        let items = page.body["items"].as_array().unwrap();
        for item in items {
            seen_starts.push(item["bucket_start"].as_str().unwrap().to_string());
        }
        if !page.body["pagination"]["has_more"].as_bool().unwrap() {
            break;
        }
        let next_c = page.body["pagination"]["next_cursor"].as_str().unwrap();
        cursor_q = format!("&cursor={next_c}");
    }
    assert_eq!(seen_starts.len(), 6);
    let unique_count = seen_starts
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    assert_eq!(unique_count, 6);

    // Revoking User A's grant causes POST /refresh to fail with 403 Forbidden.
    let mut tx = pools.app.begin().await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true)",
    )
    .bind(seed.admin_id.0.to_string())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE user_account_grants SET status = 'revoked' WHERE tenant_user_id = $1 AND cloud_account_id = $2",
    )
    .bind(seed.user_a_id.0)
    .bind(seed.account_id.0)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let revoked_ref = client
        .request(
            "POST",
            &format!("/api/v1/traffic/instances/{}/refresh", seed.inst_a_id.0),
            Some("tok_a"),
            None,
            None,
        )
        .await;
    assert_eq!(revoked_ref.status, 403);

    admin_pool.close().await;
    pools.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d07_coarse_hourly_only_day_no_double_counting_and_partial_day_backfill(
) -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools().await?;

    let t_create = utc(2025, 10, 1, 0, 0, 0);
    let seed = seed_d07_fixture(&pools, t_create).await?;
    let repo = make_d07_repo(&pools);

    // SimClock is 2026-01-15: 2025-10-15 is 92 days old (>63d 300s retention, <=455d hourly retention).
    let clock = SimClock::new(utc(2026, 1, 15, 12, 0, 0));
    let sim = Arc::new(SimAwsSuite::with_clock(clock.clone()));
    sim.seed_instance(
        &seed.aws_account_id.0,
        make_sim_instance("d07-inst-a", "us-east-1", &seed.aws_account_id.0, t_create),
    );
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkIn",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 1_000.0,
        },
    );
    sim.set_metric_mode(
        &seed.aws_account_id.0,
        "us-east-1",
        "d07-inst-a",
        "NetworkOut",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 2_000.0,
        },
    );

    let collector = TrafficCollector::new(sim.clone(), repo.clone(), Arc::new(clock.clone()));
    let inst_rec = repo
        .get_instance_for_collection(seed.inst_a_id)
        .await?
        .expect("inst rec");

    // 1. Partial-day coarse hourly backfill [00:00, 06:00) on 2025-10-15 with ZERO 300s buckets.
    collector
        .backfill_coarse_range(
            &inst_rec,
            utc(2025, 10, 15, 0, 0, 0),
            utc(2025, 10, 15, 6, 0, 0),
        )
        .await?;

    let mut tx = begin_scanner_tx(repo.scanner_pool()).await?;
    let daily_src: String = sqlx::query_scalar(
        "SELECT coverage_source FROM traffic_rollups_daily
         WHERE instance_id = $1 AND bucket_date = $2",
    )
    .bind(seed.inst_a_id.0)
    .bind(NaiveDate::from_ymd_opt(2025, 10, 15).unwrap())
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(daily_src, "mixed");
    tx.commit().await?;

    let user_a_ctx = DbContext::for_user(seed.user_a_id, Role::Member);
    let partial_summary = repo
        .query_instance_traffic_summary(
            &user_a_ctx,
            seed.inst_a_id,
            utc(2025, 10, 1, 0, 0, 0),
            utc(2025, 11, 1, 0, 0, 0),
        )
        .await?
        .expect("partial oct summary");
    // Exact 1x: 6 hours * (1000 in + 2000 out) = 6000 in, 12000 out, 18000 total.
    assert_eq!(partial_summary.network_in_bytes, 6_000);
    assert_eq!(partial_summary.network_out_bytes, 12_000);
    assert_eq!(partial_summary.total_bytes, 18_000);
    assert_eq!(partial_summary.valid_bucket_count, 6);

    // 2. Backfill the rest of the same UTC day by requesting the full 24h range [00:00, 24:00).
    //    list_valid_intervals must NOT mark [06:00, 24:00) occupied via the daily rollup!
    collector
        .backfill_coarse_range(
            &inst_rec,
            utc(2025, 10, 15, 0, 0, 0),
            utc(2025, 10, 16, 0, 0, 0),
        )
        .await?;

    let full_summary = repo
        .query_instance_traffic_summary(
            &user_a_ctx,
            seed.inst_a_id,
            utc(2025, 10, 1, 0, 0, 0),
            utc(2025, 11, 1, 0, 0, 0),
        )
        .await?
        .expect("full oct summary");
    // Exact 1x for all 24 hours: 24 * 1000 = 24000 in, 24 * 2000 = 48000 out, 72000 total.
    assert_eq!(full_summary.network_in_bytes, 24_000);
    assert_eq!(full_summary.network_out_bytes, 48_000);
    assert_eq!(full_summary.total_bytes, 72_000);
    assert_eq!(full_summary.valid_bucket_count, 24);

    // 3. Export must contain exactly the 24 hourly buckets (NO duplicate daily bucket).
    let exported = repo
        .export_instance_buckets(
            &user_a_ctx,
            seed.inst_a_id,
            utc(2025, 10, 15, 0, 0, 0),
            utc(2025, 10, 16, 0, 0, 0),
        )
        .await?
        .expect("exported buckets");
    assert_eq!(exported.len(), 24);
    assert!(exported.iter().all(|b| b.granularity_seconds == 3600));
    let exported_total: i64 = exported.iter().filter_map(|b| b.total_bytes).sum();
    assert_eq!(exported_total, 72_000);

    // Also verify HTTP /export?format=json returns 24 non-overlapping buckets summing to 72_000.
    let mut tokens = BTreeMap::new();
    tokens.insert(
        "tok_a".to_string(),
        make_principal(seed.user_a_id, "user_a_d07", Role::Member, vec!["*"]),
    );
    let d07_state = Arc::new(
        D07HttpState::new(repo.clone())
            .with_clock(Arc::new(clock.clone()))
            .with_authz(build_c02_authz(&pools)),
    );
    let client = spawn_d07_server(TokenMapAuthenticator { tokens }, d07_state).await;
    let http_export = client
        .request(
            "GET",
            &format!(
                "/api/v1/traffic/instances/{}/export?format=json&start=2025-10-15T00:00:00Z&end=2025-10-16T00:00:00Z",
                seed.inst_a_id.0
            ),
            Some("tok_a"),
            None,
            None,
        )
        .await;
    assert_eq!(http_export.status, 200);
    let arr = http_export.body.as_array().expect("json array");
    assert_eq!(arr.len(), 24);
    let http_sum: i64 = arr
        .iter()
        .filter_map(|item| item["total_bytes"].as_i64())
        .sum();
    assert_eq!(http_sum, 72_000);

    admin_pool.close().await;
    pools.close().await;
    pg.cleanup().await;
    Ok(())
}
