use crate::common::{read_utf8, repo_root, ApiSession, E08AppEnv, EphemeralPg};
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use cp_core::{
    AccountId, CoreError, DnsBindingStatus, DnsProvider, DnsRecordMode, DnsRecordType,
    DnsSyncState, DnsUpsertRequest, EnqueueJobRequest, ErrorCode, GrantStatus, InstanceId,
    JobPriorityLane, JobQueue, JobState, NotificationChannel, NotificationChannelKind,
    NotificationMessage, NotificationSeverity, RequestId, ScheduleActionKind, ScheduleId,
    TrafficThresholdAction, TrafficThresholdMode, TrafficThresholdTier, TriggerSource, UserId,
};
use cp_db::repos::c06::C06Repo;
use cp_db::repos::d08::SharedPoolEventType;
use cp_domain::compute::destroy::canonical_protection_confirmation_params;
use cp_domain::metering::core::math::{basis_points_threshold_reached, evaluate_threshold_tier};
use cp_domain::metering::core::pairing::{
    pair_daily_windows_strict, pair_hourly_windows_strict, pair_metric_points_300s,
    reconcile_non_overlapping_windows, MetricPoint,
};
use cp_domain::metering::core::quota::{
    bundle_monthly_gb, effective_bundle_quota_bytes, is_half_allowance_region,
    lightsail_bundle_monthly_bytes, normalize_bundle_equivalence_group, QuotaSource,
    HALF_ALLOWANCE_REGIONS,
};
use cp_domain::metering::core::window::{amz_date, billing_period, utc_day};
use cp_domain::metering::ledger::{
    reconcile_pool_step, PoolEventStepInput, PoolLedgerCompleteness, PoolReconciliationState,
};
use cp_domain::schedule::cron::{
    evaluate_cron_misfire, evaluate_misfire, next_occurrences, preview_next_5,
    recover_cron_trigger, validate_cron_expr, validate_iana_timezone, MisfireDecision,
    RecoveryTriggerAction, DEFAULT_MISFIRE_WINDOW_SECONDS,
};
use cp_http::common::{
    async_trait, canonical_params_digest_str, canonical_request_digest, IDEMPOTENCY_KEY_HEADER,
    X_CONFIRMATION_TOKEN_HEADER,
};
use cp_jobs::jobs::{
    CancellationToken, ExecutorOutcome, JobExecutionContext, JobExecutor, JobWorker, PgJobQueue,
};
use cp_providers::dns::cloudflare::{
    CloudflareDnsConfig, CloudflareDnsProvider, CloudflareRecordType, CloudflareUpsertRecordRequest,
};
use cp_providers::dns::core::{
    detect_record_conflicts, normalize_and_validate_fqdn, verify_zone_grant,
    ConflictResolutionMode, DnsOperation, DnsOrchestrator, DnsRetryPolicy,
    DualstackMissingIpPolicy, ManagedRecordExpectation, ReconcileBindingRequest,
    WithdrawBindingRequest, ZoneGrantPolicy,
};
use cp_providers::egress::PolicyEgressValidator;
use cp_providers::messaging::bark::{BarkChannel, BarkChannelConfig};
use cp_providers::messaging::telegram::{
    escape_markdown_v2, format_telegram_chunks, redact_bot_token, TelegramAdapter, TelegramConfig,
    TelegramParseMode,
};
use cp_sim::aws::MetricSeriesMode;
use cp_sim::dns_mocks::{CloudflareDnsRecord, CloudflareZone};
use cp_sim::messaging_mocks::{MockBarkServer, MockTelegramServer};
use cp_sim::reqwest::{Method, StatusCode};
use cp_sim::MockCloudflareServer;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use uuid::Uuid;

fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, hh, mm, ss).unwrap()
}

fn synthetic_ak() -> String {
    ["AKIA", "EXAMPLEE08000001"].concat()
}

fn synthetic_sk() -> String {
    ["SimSecretKey", "!2026E08"].concat()
}

#[test]
fn e08_cf01_upstream_mapping_and_licenses() {
    let root = repo_root();
    assert!(
        !root.join(".gitmodules").exists(),
        ".gitmodules must not exist"
    );

    let license = read_utf8("LICENSE");
    assert!(license.contains("Apache License"));
    assert!(license.contains("Version 2.0"));

    let notice = read_utf8("NOTICE");
    assert!(notice.contains("CloudPilot"));
    assert!(notice.contains("CloudFuse"));

    let third_party = read_utf8("THIRD_PARTY_LICENSES");
    assert!(third_party.contains("imengying/CloudFuse"));

    let mit = read_utf8("docs/upstream/cloudfuse_MIT_LICENSE.txt");
    assert!(mit.contains("MIT License"));
    assert!(mit.contains("CloudFuse"));

    let mapping = read_utf8("docs/upstream/source_mapping.md");
    assert!(mapping.contains("imengying/CloudFuse"));
    assert!(mapping.contains("3f2c97d1385a3899900b094575c923213d20c66e"));
    for required_ref in [
        "src/provider/quota.rs",
        "src/provider/lightsail.rs",
        "src/scheduler/cron.rs",
        "src/scheduler/ddns.rs",
        "src/dns.rs",
        "src/notifier.rs",
    ] {
        assert!(
            mapping.contains(required_ref),
            "source_mapping.md missing upstream entry: {required_ref}"
        );
    }

    let policy_raw = read_utf8("compliance/policy.json");
    let policy: Value = serde_json::from_str(&policy_raw).expect("valid policy.json");
    assert_eq!(
        policy["upstream"]["commit"].as_str(),
        Some("3f2c97d1385a3899900b094575c923213d20c66e")
    );
    assert_eq!(
        policy["licenses"]["project_license"].as_str(),
        Some("Apache-2.0")
    );

    let out = Command::new("python3")
        .arg(root.join("compliance/audit_deps.py"))
        .args(["--check", "licenses", "--json"])
        .current_dir(&root)
        .output()
        .expect("run audit_deps.py --check licenses");
    assert!(
        out.status.success(),
        "license check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn b03_cf01_quota_port_no_double_halving() {
    assert_eq!(HALF_ALLOWANCE_REGIONS.len(), 6);
    for region in HALF_ALLOWANCE_REGIONS {
        assert!(is_half_allowance_region(region));
        assert!(is_half_allowance_region(&region.to_ascii_uppercase()));
    }
    assert!(!is_half_allowance_region("us-east-1"));

    assert_eq!(bundle_monthly_gb("nano_3_0"), Some(1024));
    assert_eq!(bundle_monthly_gb("nano_ipv6_3_0"), Some(1024));
    assert_eq!(
        normalize_bundle_equivalence_group("nano_ipv6_3_0"),
        "nano_3_0"
    );

    let static_std = lightsail_bundle_monthly_bytes("nano_3_0", "us-east-1").unwrap();
    let static_half = lightsail_bundle_monthly_bytes("nano_3_0", "ap-east-1").unwrap();
    assert_eq!(static_std, 1_024_000_000_000);
    assert_eq!(static_half, 512_000_000_000);

    let now_q = utc(2026, 12, 1, 0, 5, 0);
    let api_bundle = effective_bundle_quota_bytes(
        &QuotaSource::AwsGetBundles {
            transfer_per_month_gb: 512,
            fetched_at: utc(2026, 12, 1, 0, 0, 0),
            ttl_seconds: 3600,
        },
        "ap-east-1",
        now_q,
    )
    .unwrap()
    .expect("api bundle resolves");
    assert_eq!(api_bundle.monthly_bytes, 512_000_000_000);
    assert!(!api_bundle.region_halved_applied);

    let api_inst = effective_bundle_quota_bytes(
        &QuotaSource::AwsGetInstances {
            gb_per_month_allocated: 512,
            fetched_at: utc(2026, 12, 1, 0, 0, 0),
        },
        "ap-southeast-2",
        now_q,
    )
    .unwrap()
    .expect("api instance resolves");
    assert_eq!(api_inst.monthly_bytes, 512_000_000_000);
    assert!(!api_inst.region_halved_applied);

    let ipv6_only = lightsail_bundle_monthly_bytes("micro_ipv6_3_0", "ap-southeast-2").unwrap();
    let dual = lightsail_bundle_monthly_bytes("micro_3_0", "ap-southeast-2").unwrap();
    assert_eq!(ipv6_only, dual);
}

#[test]
fn b03_cf01_lightsail_window_pairing_parity() {
    let ts_feb = utc(2026, 2, 15, 12, 0, 0).timestamp_millis();
    let bp = billing_period(ts_feb);
    assert_eq!(bp.start_ms, utc(2026, 2, 1, 0, 0, 0).timestamp_millis());
    assert_eq!(bp.end_ms, utc(2026, 3, 1, 0, 0, 0).timestamp_millis());
    assert_eq!(utc_day(ts_feb), "2026-02-15");
    assert_eq!(amz_date(ts_feb), "20260215T120000Z");

    let t0 = utc(2026, 2, 15, 0, 0, 0).timestamp();
    let t1 = utc(2026, 2, 15, 1, 0, 0).timestamp();
    let in_pts = vec![
        MetricPoint {
            timestamp: t0,
            sum: 100.0,
        },
        MetricPoint {
            timestamp: t1,
            sum: 200.0,
        },
    ];
    let out_pts = vec![
        MetricPoint {
            timestamp: t0,
            sum: 300.0,
        },
        MetricPoint {
            timestamp: t1,
            sum: 400.0,
        },
    ];
    let daily = pair_daily_windows_strict(&in_pts, &out_pts, t0, t0 + 86_400).unwrap();
    assert_eq!(daily.len(), 1);
    assert_eq!(daily[0].in_bytes, 300);
    assert_eq!(daily[0].out_bytes, 700);

    let hourly = pair_hourly_windows_strict(&in_pts, &out_pts, t0, t0 + 7_200).unwrap();
    assert_eq!(hourly.len(), 2);
    assert_eq!(hourly[0].bytes, 400);
    assert_eq!(hourly[1].bytes, 600);

    assert!(pair_daily_windows_strict(&in_pts, &out_pts[..1], t0, t0 + 86_400).is_err());

    let w_start = utc(2026, 2, 15, 0, 0, 0);
    let w_end = utc(2026, 2, 15, 0, 10, 0);
    let dp_in: Vec<_> = [t0, t0 + 300]
        .into_iter()
        .map(|s| cp_core::LightsailMetricDatapoint {
            timestamp: chrono::DateTime::from_timestamp(s, 0).unwrap(),
            sum: Some(1_000.0),
            unit: "Bytes".to_string(),
        })
        .collect();
    let dp_out: Vec<_> = [t0, t0 + 300]
        .into_iter()
        .map(|s| cp_core::LightsailMetricDatapoint {
            timestamp: chrono::DateTime::from_timestamp(s, 0).unwrap(),
            sum: Some(2_000.0),
            unit: "Bytes".to_string(),
        })
        .collect();
    let s300 = pair_metric_points_300s(&dp_in, &dp_out, w_start, w_end, w_end, Some(900)).unwrap();
    let reconciled = reconcile_non_overlapping_windows(&s300.buckets).unwrap();
    assert_eq!(reconciled.total_in_bytes, 2_000);
    assert_eq!(reconciled.total_out_bytes, 4_000);
    assert_eq!(reconciled.total_bytes, 6_000);
}

#[test]
fn b04_cf01_cron_port_dst_recovery() {
    assert!(validate_cron_expr("0 3 * * *").is_ok());
    assert!(validate_cron_expr("invalid cron").is_err());
    assert!(validate_iana_timezone("America/New_York").is_ok());
    assert!(validate_iana_timezone("+08:00").is_err());

    let fires = next_occurrences(
        "30 2 * * *",
        "America/New_York",
        utc(2026, 3, 7, 12, 0, 0).timestamp_millis(),
        3,
    );
    assert_eq!(fires.len(), 3);
    assert!(fires.windows(2).all(|w| w[0] < w[1]));

    let preview = preview_next_5(
        "*/15 * * * *",
        "America/New_York",
        utc(2026, 11, 1, 5, 30, 0),
    )
    .expect("fall-back preview");
    assert_eq!(preview.occurrences.len(), 5);

    assert_eq!(DEFAULT_MISFIRE_WINDOW_SECONDS, 600);
    let scheduled = utc(2026, 5, 10, 10, 0, 0);
    let coal = evaluate_misfire(
        ScheduleActionKind::Stop,
        scheduled,
        scheduled + ChronoDuration::seconds(300),
        None,
        None,
    );
    assert_eq!(coal.decision, MisfireDecision::CoalesceExecuteOne);

    let skipped = evaluate_misfire(
        ScheduleActionKind::Stop,
        scheduled,
        scheduled + ChronoDuration::seconds(601),
        None,
        None,
    );
    assert_eq!(skipped.decision, MisfireDecision::SkipAndAlert);

    let eval_cron = evaluate_cron_misfire(
        "*/5 * * * *",
        "UTC",
        ScheduleActionKind::RotateIp,
        utc(2026, 5, 10, 10, 8, 0),
        None,
        Some(utc(2026, 5, 10, 9, 55, 0)),
    )
    .unwrap()
    .unwrap();
    assert_eq!(eval_cron.decision, MisfireDecision::CoalesceExecuteOne);

    let rule_id = ScheduleId::new_v4();
    let inst_id = InstanceId::new_v4();
    let mut seen = HashSet::new();
    let act1 = recover_cron_trigger(
        rule_id,
        1,
        inst_id,
        "*/5 * * * *",
        "UTC",
        ScheduleActionKind::Start,
        utc(2026, 5, 10, 10, 2, 0),
        None,
        None,
        &seen,
    )
    .unwrap();
    match act1 {
        RecoveryTriggerAction::Execute { trigger_key, .. } => {
            seen.insert(trigger_key.to_dedupe_key());
        }
        other => panic!("expected ExecuteOnce, got {other:?}"),
    }
    let act2 = recover_cron_trigger(
        rule_id,
        1,
        inst_id,
        "*/5 * * * *",
        "UTC",
        ScheduleActionKind::Start,
        utc(2026, 5, 10, 10, 2, 0),
        None,
        None,
        &seen,
    )
    .unwrap();
    assert!(matches!(
        act2,
        RecoveryTriggerAction::AlreadyDispatched { .. }
    ));
}

#[test]
fn d08_cf01_collector_pools_threshold_ledger() {
    let slot = 1_000_000_000_000u64;
    let s0 = PoolReconciliationState::default();

    let o1 = reconcile_pool_step(
        &s0,
        &PoolEventStepInput {
            event_type: SharedPoolEventType::Create,
            delta_active_instances: 1,
            delta_deleted_instances: 0,
            delta_in_bytes: 50_000_000_000,
            delta_out_bytes: 600_000_000_000,
            delta_unverified_bytes: 0,
            per_slot_allowance_bytes: Some(slot),
            region_halved_applied: false,
            has_incomplete_history: false,
            note: None,
        },
    )
    .unwrap();
    assert_eq!(o1.pool_allowance_bytes, Some(slot));
    assert_eq!(o1.net_used_bytes, 650_000_000_000);
    assert_eq!(o1.completeness, PoolLedgerCompleteness::Complete);

    let o2 = reconcile_pool_step(
        &o1.next_state,
        &PoolEventStepInput {
            event_type: SharedPoolEventType::Delete,
            delta_active_instances: -1,
            delta_deleted_instances: 1,
            delta_in_bytes: 0,
            delta_out_bytes: 0,
            delta_unverified_bytes: 0,
            per_slot_allowance_bytes: Some(slot),
            region_halved_applied: false,
            has_incomplete_history: false,
            note: Some("deleted".to_string()),
        },
    )
    .unwrap();
    assert_eq!(o2.next_state.peak_concurrent_instances, 1);
    assert_eq!(o2.net_used_bytes, 650_000_000_000);

    let o3 = reconcile_pool_step(
        &o2.next_state,
        &PoolEventStepInput {
            event_type: SharedPoolEventType::Create,
            delta_active_instances: 1,
            delta_deleted_instances: 0,
            delta_in_bytes: 0,
            delta_out_bytes: 350_000_000_000,
            delta_unverified_bytes: 0,
            per_slot_allowance_bytes: Some(slot),
            region_halved_applied: false,
            has_incomplete_history: false,
            note: Some("rebuilt".to_string()),
        },
    )
    .unwrap();
    assert_eq!(o3.pool_allowance_bytes, Some(slot));
    assert_eq!(o3.net_used_bytes, 1_000_000_000_000);
    assert_eq!(o3.utilization_basis_points, Some(10_000));

    assert_eq!(
        basis_points_threshold_reached(950_000_000_000, Some(slot), 0, 9_500).unwrap(),
        Some(true)
    );
    assert_eq!(
        basis_points_threshold_reached(949_999_999_999, Some(slot), 0, 9_500).unwrap(),
        Some(false)
    );
    let tier_cfg = TrafficThresholdTier {
        level: 1,
        mode: TrafficThresholdMode::BasisPoints,
        basis_points: Some(9_500),
        absolute_bytes: None,
        reserve_bytes: 0,
        action: TrafficThresholdAction::StopNotify,
        delay_after_stop_minutes: None,
    };
    let tier = evaluate_threshold_tier(950_000_000_000, Some(slot), &tier_cfg).unwrap();
    assert_eq!(tier, Some(true));
}

#[tokio::test]
async fn c06_cf01_jobs_domain_guard_and_executor() -> anyhow::Result<()> {
    struct MutexProbeExecutor {
        completed: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl JobExecutor for MutexProbeExecutor {
        async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
            if ctx.job.action_type == "fail_once" && ctx.job.attempt_count == 1 {
                return ExecutorOutcome::Failed {
                    error: CoreError::new(ErrorCode::ProviderThrottled, "transient"),
                };
            }
            self.completed.fetch_add(1, Ordering::SeqCst);
            ExecutorOutcome::Succeeded {
                result: Some(json!({ "ok": true, "execution_version": ctx.job.execution_version })),
            }
        }
    }

    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;

    let admin_id = UserId::new_v4();
    let user_id = UserId::new_v4();
    let account_id = Uuid::new_v4();
    let inst1 = Uuid::new_v4();
    let inst2 = Uuid::new_v4();

    let mut tx = admin_pool.begin().await?;
    sqlx::query("SET LOCAL ROLE cp_migrator")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO users (id, username, email, role, status, password_hash, mfa_required)
         VALUES ($1, 'e08_c06_admin', 'e08_c06_a@example.test', 'super_admin', 'active', 'hash', true),
                ($2, 'e08_c06_user', 'e08_c06_u@example.test', 'member', 'active', 'hash', false)",
    )
    .bind(admin_id.0)
    .bind(user_id.0)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true),
                set_config('app.current_role', 'super_admin', true),
                set_config('app.system_scope', '', true)",
    )
    .bind(admin_id.0.to_string())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
         VALUES ($1, '123456789012', 'e08-c06-aws', $2)",
    )
    .bind(account_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
         VALUES ($1, $2, ARRAY['create', 'start', 'stop', 'reboot', 'delete', 'rotate_ip'], 'active', $3)",
    )
    .bind(user_id.0)
    .bind(account_id)
    .bind(admin_id.0)
    .execute(&mut *tx)
    .await?;
    for (iid, cname) in [(inst1, "e08-c06-1"), (inst2, "e08-c06-2")] {
        sqlx::query(
            "INSERT INTO instances (
                id, cloud_account_id, tenant_user_id, aws_account_id, region,
                cloud_name, display_alias, arn, resource_generation, platform,
                blueprint_id, bundle_id, ownership_status, power_state, lifecycle_state,
                destroy_protected
             ) VALUES (
                $1, $2, $3, '123456789012', 'us-east-1',
                $4, $4, $5, 1, 'linux',
                'ubuntu_24_04', 'nano_3_0', 'assigned', 'running', 'active',
                false
             )",
        )
        .bind(iid)
        .bind(account_id)
        .bind(user_id.0)
        .bind(cname)
        .bind(format!(
            "arn:aws:lightsail:us-east-1:123456789012:Instance/{iid}"
        ))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let repo = C06Repo::with_pools(pools.app.clone(), pools.system.clone());
    let queue = PgJobQueue::new(repo);

    let make_req = |iid: Uuid, action: &str, lane: JobPriorityLane| EnqueueJobRequest {
        batch_id: None,
        tenant_user_id: Some(user_id),
        actor_user_id: Some(user_id),
        cloud_account_id: Some(AccountId(account_id)),
        instance_id: Some(InstanceId(iid)),
        target_resource_generation: Some(1),
        policy_version: None,
        action_type: action.to_string(),
        priority_lane: lane,
        priority: 100,
        trigger_source: TriggerSource::Api,
        dedupe_key: None,
        request_id: Some(RequestId::new().0),
        max_attempts: 3,
        deadline_at: None,
        input_ref: json!({
            "mutex_resource_type": "instance",
            "mutex_resource_id": iid.to_string(),
        }),
    };

    let bg = queue
        .enqueue(make_req(inst1, "noop", JobPriorityLane::BackgroundCollect))
        .await?;
    let prot = queue
        .enqueue(make_req(
            inst2,
            "fail_once",
            JobPriorityLane::ProtectionCritical,
        ))
        .await?;

    let completed = Arc::new(AtomicUsize::new(0));
    let worker = JobWorker::new(
        "e08-c06-worker",
        queue.clone(),
        Arc::new(MutexProbeExecutor {
            completed: Arc::clone(&completed),
        }),
    );
    let shutdown = CancellationToken::new();

    assert!(worker.run_once(&shutdown).await?);
    let prot_mid = queue.find_job_system(prot.id).await?.unwrap();
    assert_eq!(prot_mid.entity.status, JobState::Retrying);

    assert!(worker.run_once(&shutdown).await?);
    let bg_done = queue.find_job_system(bg.id).await?.unwrap();
    assert_eq!(bg_done.entity.status, JobState::Succeeded);

    sqlx::query("UPDATE jobs SET next_run_at = now() WHERE id = $1")
        .bind(prot.id.0)
        .execute(&admin_pool)
        .await?;
    assert!(worker.run_once(&shutdown).await?);
    let prot_done = queue.find_job_system(prot.id).await?.unwrap();
    assert_eq!(prot_done.entity.status, JobState::Succeeded);
    assert_eq!(completed.load(Ordering::SeqCst), 2);

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d10_cf01_ddns_dns_rules_native_port() -> anyhow::Result<()> {
    assert_eq!(
        normalize_and_validate_fqdn(" Web01.DDNS.Example.Test. ")?,
        "web01.ddns.example.test"
    );
    assert!(normalize_and_validate_fqdn("*.test").is_err());

    let policy = ZoneGrantPolicy {
        zone_name: "example.test".to_string(),
        zone_enabled: true,
        zone_allowed_suffixes: vec!["ddns".to_string()],
        zone_max_records: Some(10),
        grant_status: GrantStatus::Active,
        grant_allowed_suffixes: vec!["ddns".to_string()],
        grant_max_records: 5,
        allowed_operations: vec![
            "create".to_string(),
            "update".to_string(),
            "delete".to_string(),
        ],
    };
    verify_zone_grant(
        &policy,
        "host.ddns.example.test",
        DnsOperation::Create,
        0,
        0,
    )?;
    assert!(verify_zone_grant(
        &policy,
        "host.other.example.test",
        DnsOperation::Create,
        0,
        0
    )
    .is_err());

    let cf_mock = MockCloudflareServer::start().await;
    cf_mock.set_expected_token(Some("cf-e08-native-tok".to_string()));
    cf_mock.seed_zone(CloudflareZone {
        id: "cf-zone-1".to_string(),
        name: "example.test".to_string(),
        status: "active".to_string(),
    });
    cf_mock.seed_record(CloudflareDnsRecord {
        id: "rec-unmanaged-a-1".to_string(),
        zone_id: "cf-zone-1".to_string(),
        zone_name: "example.test".to_string(),
        name: "taken.ddns.example.test".to_string(),
        record_type: "A".to_string(),
        content: "198.51.100.99".to_string(),
        ttl: 120,
        proxied: false,
    });
    cf_mock.seed_record(CloudflareDnsRecord {
        id: "rec-cname-1".to_string(),
        zone_id: "cf-zone-1".to_string(),
        zone_name: "example.test".to_string(),
        name: "cname.ddns.example.test".to_string(),
        record_type: "CNAME".to_string(),
        content: "other.example.net".to_string(),
        ttl: 120,
        proxied: false,
    });

    let cfg = CloudflareDnsConfig::new("cf-e08-native-tok")
        .with_base_url(cf_mock.base_url())
        .with_egress_validator(
            PolicyEgressValidator::new()
                .with_test_loopback_allowed(true)
                .with_test_http_allowed(true),
        );
    let provider = CloudflareDnsProvider::new(cfg)?;
    let orch = DnsOrchestrator::new();

    let existing = provider
        .query_records("cf-zone-1", "taken.ddns.example.test", &[DnsRecordType::A])
        .await?;
    let conflict = detect_record_conflicts(
        "taken.ddns.example.test",
        DnsRecordType::A,
        &["203.0.113.10".to_string()],
        &existing,
        &[],
        false,
        false,
    );
    assert!(conflict.has_conflict);
    let cname_sync = provider
        .upsert_record_members(&DnsUpsertRequest {
            zone: "example.test".to_string(),
            fqdn: "cname.ddns.example.test".to_string(),
            record_type: DnsRecordType::A,
            desired_values: vec!["203.0.113.10".to_string()],
            ttl: 120,
            proxied: false,
            expected_version: None,
        })
        .await?;
    assert_eq!(cname_sync.status, DnsSyncState::ConflictExternal);

    let cname_err = provider
        .upsert_record(&CloudflareUpsertRecordRequest {
            zone: "example.test".to_string(),
            fqdn: "cname.ddns.example.test".to_string(),
            record_type: CloudflareRecordType::A,
            content: "203.0.113.10".to_string(),
            ttl: 120,
            proxied: None,
            expected_record_id: None,
            expected_content: None,
        })
        .await
        .expect_err("CNAME conflict must fail");
    assert_eq!(cname_err.code, ErrorCode::ResourceConflict);

    let upsert = orch
        .reconcile_binding(
            &provider,
            &ReconcileBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "node1.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                ttl: 120,
                proxied: false,
                ipv4: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                ipv6_addresses: vec!["2001:db8::10".parse()?],
                managed_records: Vec::new(),
                expected_version: None,
                dualstack_policy: DualstackMissingIpPolicy::Reject422,
                rollback_on_partial_failure: false,
                conflict_resolution: ConflictResolutionMode::StrictReject,
                preserve_shared_recordset: false,
                retry_policy: DnsRetryPolicy {
                    max_attempts: 2,
                    base_delay: Duration::ZERO,
                    max_delay: Duration::ZERO,
                },
            },
        )
        .await?;
    assert_eq!(upsert.binding_status, DnsBindingStatus::Synced);
    let snap = cf_mock.records_snapshot();
    assert!(snap
        .iter()
        .any(|r| r.name == "node1.ddns.example.test" && r.record_type == "A"));
    assert!(snap
        .iter()
        .any(|r| r.name == "node1.ddns.example.test" && r.record_type == "AAAA"));

    let wd = orch
        .withdraw_binding(
            &provider,
            &WithdrawBindingRequest {
                zone: "example.test".to_string(),
                fqdn: "node1.ddns.example.test".to_string(),
                record_mode: DnsRecordMode::Dualstack,
                managed_records: vec![
                    ManagedRecordExpectation {
                        record_type: DnsRecordType::A,
                        provider_record_id: None,
                        expected_value: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                        last_known_value: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
                        is_managed: true,
                    },
                    ManagedRecordExpectation {
                        record_type: DnsRecordType::AAAA,
                        provider_record_id: None,
                        expected_value: Some("2001:db8::10".parse()?),
                        last_known_value: Some("2001:db8::10".parse()?),
                        is_managed: true,
                    },
                ],
                preserve_shared_recordset: false,
                expected_version: None,
                retry_policy: DnsRetryPolicy::default(),
            },
        )
        .await?;
    assert_eq!(wd.binding_status, DnsBindingStatus::Withdrawn);
    let snap_after = cf_mock.records_snapshot();
    assert!(!snap_after
        .iter()
        .any(|r| r.name == "node1.ddns.example.test"));
    assert!(snap_after
        .iter()
        .any(|r| r.name == "taken.ddns.example.test"));
    Ok(())
}

#[tokio::test]
async fn e08_cf01_notifier_web_regression_port() -> anyhow::Result<()> {
    let tg = MockTelegramServer::start().await;
    let bot_tok = ["987654321", ":E08_TG_BOT_SECRET"].concat();
    tg.set_expected_token(Some(bot_tok.clone()));

    let validator = PolicyEgressValidator::new()
        .with_test_loopback_allowed(true)
        .with_test_http_allowed(true);

    let tg_cfg = TelegramConfig::new(&bot_tok, "-1001234567890")
        .with_base_url(Some(tg.base_url().to_string()))
        .with_parse_mode(TelegramParseMode::MarkdownV2);
    let tg_adapter = TelegramAdapter::with_egress_validator(tg_cfg, validator.clone())?;
    assert_eq!(tg_adapter.kind(), NotificationChannelKind::Telegram);

    let escaped = escape_markdown_v2("node_1 *warn* [us-east] >90%");
    assert!(escaped.contains(r"\_"));
    assert!(escaped.contains(r"\*"));
    assert!(escaped.contains(r"\["));
    assert_eq!(
        redact_bot_token(
            &format!("https://api.telegram.org/bot{bot_tok}/send"),
            Some(&bot_tok)
        ),
        "https://api.telegram.org/bot[REDACTED]/send"
    );

    let msg = NotificationMessage {
        event_id: "evt_e08_01".to_string(),
        delivery_id: "del_e08_01".to_string(),
        dedup_key: "dedup_e08_01".to_string(),
        timestamp: utc(2026, 12, 31, 12, 0, 0),
        category: "traffic.threshold".to_string(),
        severity: NotificationSeverity::Critical,
        title: "Instance _prod_ [us-east]".to_string(),
        summary: "Traffic >90%".to_string(),
        beneficiary_user_id: None,
        resource: Some(json!({"instance_name": "prod"})),
        details: json!({"percent": 92.5}),
        action_url: None,
    };
    let receipt = tg_adapter.send(&msg).await?;
    assert!(receipt.accepted);
    let chunks = format_telegram_chunks(
        &msg,
        TelegramParseMode::MarkdownV2,
        Default::default(),
        4,
        Some(&bot_tok),
    );
    assert!(!chunks.is_empty());

    let bark = MockBarkServer::start().await;
    let bark_key = "bark_e08_device_key_99";
    let bark_cfg = BarkChannelConfig::with_server_url(bark.base_url(), bark_key);
    let bark_ch = BarkChannel::new(bark_cfg, Arc::new(validator))?;
    assert_eq!(bark_ch.kind(), NotificationChannelKind::Bark);
    let bark_rcpt = bark_ch.send(&msg).await?;
    assert!(bark_rcpt.accepted);
    let bark_reqs = bark.recorded_requests();
    assert_eq!(bark_reqs.len(), 1);
    assert!(!bark_reqs[0].path.contains(bark_key));

    let traffic_view = read_utf8("web/src/traffic/views/TrafficOverviewView.vue");
    assert!(traffic_view.contains("TrafficTrendChart"));
    let traffic_chart = read_utf8("web/src/charts/TrafficTrendChart.vue");
    assert!(traffic_chart.contains("connectNulls: false"));
    let countdowns_view = read_utf8("web/src/traffic/views/TrafficCountdownsView.vue");
    assert!(countdowns_view.contains("reasonCode"));
    assert!(countdowns_view.contains("PROTECTION_LOCKED"));
    let login_view = read_utf8("web/src/access/views/LoginView.vue");
    assert!(!login_view.to_ascii_lowercase().contains("turnstile"));
    Ok(())
}

#[test]
fn b12_cf01_purge_workers_and_idle_sdks() {
    let root = repo_root();
    let out = Command::new("python3")
        .arg(root.join("compliance/audit_deps.py"))
        .args(["--require-docker", "--json"])
        .current_dir(&root)
        .output()
        .expect("execute compliance/audit_deps.py --require-docker --json");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "audit_deps.py --require-docker failed:\nstdout={stdout}\nstderr={stderr}"
    );
    let report: Value = serde_json::from_str(&stdout).expect("audit JSON report");
    assert_eq!(report["passed"].as_bool(), Some(true));
    assert_eq!(report["error_count"].as_u64(), Some(0));
    for check in ["licenses", "deps", "source", "docker", "outbound"] {
        assert_eq!(report["checks"][check]["passed"].as_bool(), Some(true));
    }
}

#[tokio::test]
async fn e08_cf01_cloudflare_disabled_e2e() -> anyhow::Result<()> {
    let initial_time = Utc::now() - ChronoDuration::seconds(40);
    let env = E08AppEnv::start_with_dns(initial_time, false).await?;

    let (st_hz, hz_body) = ApiSession::new(env.base_url.clone())?
        .req(Method::GET, "/healthz", &[], None)
        .await?;
    assert_eq!(st_hz, StatusCode::OK);
    assert_eq!(hz_body["checks"]["dns"], "disabled");

    let mut admin = ApiSession::new(env.base_url.clone())?;
    let admin_pw = "AdminPass!2026#E08";
    admin
        .bootstrap_and_login_super_admin(&env, "e08admin", "e08admin@cloudpilot.test", admin_pw)
        .await?;

    let ak = synthetic_ak();
    let sk = synthetic_sk();
    let m1_digest = canonical_request_digest(
        "account.create",
        None,
        &json!({
            "alias": "e08-m1",
            "group_name": "prod-e08",
            "tags": null,
            "credential": {
                "kind": "access_key",
                "label": "e08-ak",
                "access_key_id": ak,
                "role_arn": "",
                "source_credential_id": "",
                "session_name": "",
                "session_duration_seconds": 3600,
                "has_secret": true,
                "has_external_id": false,
            }
        }),
    )?;
    let m1_conf = admin
        .issue_confirmation("account.create", vec![], m1_digest)
        .await?;
    let (st_acc, acc_body) = admin
        .req(
            Method::POST,
            "/api/v1/accounts",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), m1_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e08-m1-create"),
            ],
            Some(json!({
                "alias": "e08-m1",
                "group_name": "prod-e08",
                "credential": {
                    "kind": "access_key",
                    "label": "e08-ak",
                    "access_key_id": ak,
                    "secret_access_key": sk,
                },
            })),
        )
        .await?;
    assert_eq!(st_acc, StatusCode::CREATED);
    let account_id = acc_body["id"].as_str().unwrap().to_string();

    let (st_sync, _) = admin
        .req(
            Method::POST,
            &format!("/api/v1/accounts/{account_id}/sync"),
            &[],
            Some(json!({ "full_reconcile": true })),
        )
        .await?;
    assert!(st_sync == StatusCode::ACCEPTED || st_sync == StatusCode::OK);
    env.drain_jobs().await?;

    let mut user_sess = admin
        .create_member_with_grant(&env, &account_id, "e08_cf_member", "MemberPass!2026#E08")
        .await?;
    let (st_ci, ci_body) = user_sess
        .req(
            Method::POST,
            "/api/v1/instances",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e08-inst-create")],
            Some(json!({
                "account_id": account_id,
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "e08-box",
                "alias_prefix": "e08-box",
                "count": 1,
                "generate_new_key": true,
                "ip_address_type": "dualstack",
                "protection_locked": true
            })),
        )
        .await?;
    anyhow::ensure!(
        st_ci == StatusCode::ACCEPTED,
        "POST /instances failed {st_ci}: {ci_body}"
    );
    env.drain_jobs().await?;

    let (st_list, list_body) = admin
        .req(Method::GET, "/api/v1/instances", &[], None)
        .await?;
    assert_eq!(st_list, StatusCode::OK);
    let inst = list_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| {
            it["cloud_name"]
                .as_str()
                .unwrap_or("")
                .starts_with("e08-box")
        })
        .unwrap()
        .clone();
    let inst_id = inst["id"].as_str().unwrap().to_string();
    let inst_cname = inst["cloud_name"].as_str().unwrap().to_string();
    let inst_gen = inst["generation"].as_i64().unwrap_or(1);

    let inst_uuid = InstanceId(Uuid::parse_str(&inst_id)?);
    let unlock_params =
        canonical_protection_confirmation_params(inst_uuid, Some(false), Some(false));
    let unlock_conf = admin
        .issue_confirmation(
            "unlock_protection",
            vec![json!({ "resource_type": "instance", "resource_id": inst_id, "generation": inst_gen })],
            canonical_params_digest_str(&unlock_params)?,
        )
        .await?;
    let (st_up, _) = admin
        .req(
            Method::PATCH,
            &format!("/api/v1/instances/{inst_id}/protection"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), unlock_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e08-unlock-1"),
            ],
            Some(json!({ "protection_locked": false, "auto_destroy_authorized": false })),
        )
        .await?;
    assert_eq!(st_up, StatusCode::OK);

    env.sim_aws.set_metric_mode(
        "123456789012",
        "us-east-1",
        &inst_cname,
        "NetworkIn",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 500_000_000.0,
        },
    );
    env.sim_aws.set_metric_mode(
        "123456789012",
        "us-east-1",
        &inst_cname,
        "NetworkOut",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 2_000_000_000.0,
        },
    );
    env.sim_clock.advance_seconds(300);
    let (st_tk, _) = admin
        .req(
            Method::POST,
            "/api/v1/system/orchestration/tick",
            &[],
            Some(json!({ "batch_limit": 20 })),
        )
        .await?;
    assert_eq!(st_tk, StatusCode::OK);

    let (st_tr, tr_body) = admin
        .req(
            Method::GET,
            &format!("/api/v1/traffic/instances/{inst_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_tr, StatusCode::OK, "traffic check failed: {tr_body}");

    let (st_stop, _) = admin
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/stop"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e08-stop-1")],
            Some(json!({ "expected_generation": inst_gen })),
        )
        .await?;
    assert!(st_stop == StatusCode::ACCEPTED || st_stop == StatusCode::OK);
    env.drain_jobs().await?;

    let destroy_body = json!({
        "expected_generation": inst_gen,
        "snapshot_before_destroy": false,
        "cleanup_dns": true,
        "cleanup_static_ip": false,
        "release_static_ip": true,
        "reason": "e08 cf disabled e2e"
    });
    let d_params = cp_domain::compute::destroy::canonical_destroy_confirmation_params(
        inst_uuid,
        false,
        true,
        false,
        true,
        &[],
        false,
    );
    let d_conf = admin
        .issue_confirmation(
            "destroy",
            vec![json!({ "resource_type": "instance", "resource_id": inst_id, "generation": inst_gen })],
            canonical_params_digest_str(&d_params)?,
        )
        .await?;
    let (st_del, del_body) = admin
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/destroy"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), d_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e08-destroy-1"),
            ],
            Some(destroy_body),
        )
        .await?;
    anyhow::ensure!(
        st_del == StatusCode::ACCEPTED || st_del == StatusCode::OK,
        "POST /destroy failed {st_del}: {del_body}"
    );
    env.drain_jobs().await?;

    let (st_au, _) = admin
        .req(Method::GET, "/api/v1/logs/audit", &[], None)
        .await?;
    assert_eq!(st_au, StatusCode::OK);
    assert_eq!(
        env.cf_mock.recorded_requests().len(),
        0,
        "Cloudflare outbound requests must be strictly 0 when disabled"
    );

    let tmp = TempDir::new()?;
    let log_path = tmp.path().join("outbound.log");
    std::fs::write(
        &log_path,
        "POST https://lightsail.us-east-1.amazonaws.com/ 200\n",
    )?;
    let root = repo_root();
    let audit_out = Command::new("python3")
        .arg(root.join("compliance/audit_deps.py"))
        .args(["--check", "outbound", "--outbound-log"])
        .arg(&log_path)
        .current_dir(&root)
        .output()?;
    assert!(audit_out.status.success());

    env.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn e08_cf01_cloudflare_enabled_and_no_live_purge() -> anyhow::Result<()> {
    let initial_time = Utc::now() - ChronoDuration::seconds(40);
    let env = E08AppEnv::start_with_dns(initial_time, true).await?;

    let (st_hz, hz_body) = ApiSession::new(env.base_url.clone())?
        .req(Method::GET, "/healthz", &[], None)
        .await?;
    assert_eq!(st_hz, StatusCode::OK);
    assert_eq!(hz_body["checks"]["dns"], "enabled");

    env.cf_mock.seed_zone(CloudflareZone {
        id: "cf-zone-e08".to_string(),
        name: "e08.example.test".to_string(),
        status: "active".to_string(),
    });
    env.cf_mock.seed_record(CloudflareDnsRecord {
        id: "legacy-cf-rec-1".to_string(),
        zone_id: "cf-zone-e08".to_string(),
        zone_name: "e08.example.test".to_string(),
        name: "legacy.e08.example.test".to_string(),
        record_type: "A".to_string(),
        content: "198.51.100.250".to_string(),
        ttl: 120,
        proxied: false,
    });

    let mut admin = ApiSession::new(env.base_url.clone())?;
    let admin_pw = "AdminPass!2026#E08";
    admin
        .bootstrap_and_login_super_admin(&env, "e08admin2", "e08admin2@cloudpilot.test", admin_pw)
        .await?;

    let p_body = json!({
        "name": "E08 Cloudflare",
        "kind": "cloudflare",
        "endpoint_url": env.cf_mock.base_url(),
        "credentials": { "api_token": "cf-e08-secret-token-123456" },
        "enabled": true,
    });
    let p_conf = admin
        .issue_confirmation(
            "create_dns_provider",
            vec![],
            canonical_params_digest_str(&p_body)?,
        )
        .await?;
    let (st_p, p_res) = admin
        .req(
            Method::POST,
            "/api/v1/dns/providers",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), p_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e08-cf-prov"),
            ],
            Some(p_body),
        )
        .await?;
    assert_eq!(
        st_p,
        StatusCode::CREATED,
        "dns provider create failed: {p_res}"
    );
    let pid = p_res["id"].as_str().unwrap().to_string();

    let (st_pt, pt_res) = admin
        .req(
            Method::POST,
            &format!("/api/v1/dns/providers/{pid}/test"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e08-cf-prov-test")],
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_pt, StatusCode::OK);
    assert_eq!(pt_res["ok"], true);

    let z_body = json!({
        "provider_id": pid,
        "zone_name": "e08.example.test",
        "allowed_suffixes": [],
        "max_records": 50,
        "enabled": true,
    });
    let z_conf = admin
        .issue_confirmation(
            "create_dns_zone",
            vec![],
            canonical_request_digest("create_dns_zone", None, &z_body)?,
        )
        .await?;
    let (st_z, z_res) = admin
        .req(
            Method::POST,
            "/api/v1/dns/zones",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), z_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e08-cf-zone"),
            ],
            Some(z_body),
        )
        .await?;
    assert_eq!(st_z, StatusCode::CREATED, "zone create failed: {z_res}");

    for rel in ["Dockerfile", "compose.yaml"] {
        let content = read_utf8(rel).to_ascii_lowercase();
        assert!(!content.contains("api.cloudflare.com"));
        assert!(!content.contains("dns_records"));
    }
    let scripts_dir = repo_root().join("scripts");
    if scripts_dir.is_dir() {
        for entry in std::fs::read_dir(scripts_dir)? {
            let p = entry?.path();
            if p.is_file() {
                let text = std::fs::read_to_string(&p)?.to_ascii_lowercase();
                assert!(!text.contains("api.cloudflare.com"));
            }
        }
    }
    assert!(
        env.cf_mock
            .records_snapshot()
            .iter()
            .any(|r| r.id == "legacy-cf-rec-1"),
        "historical unmanaged Cloudflare record must remain untouched"
    );

    env.shutdown().await?;
    Ok(())
}
