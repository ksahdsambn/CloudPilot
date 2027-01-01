//! Stage B task B08 (`QA-01`) Deterministic Simulator & Contract Mock Suite tests.

use chrono::{Duration, NaiveDate, NaiveDateTime, TimeZone, Timelike, Utc};
use cp_core::*;
use cp_sim::chrono_tz;
use cp_sim::lettre::message::Mailbox;
use cp_sim::lettre::transport::smtp::authentication::Credentials;
use cp_sim::lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use cp_sim::reqwest;
use cp_sim::*;
use std::collections::BTreeMap;

fn test_ctx(region: &str) -> CloudCallContext {
    CloudCallContext {
        account_id: AccountId::new_v4(),
        aws_account_id: AwsAccountId("111122223333".to_string()),
        region: region.to_string(),
        credential_id: CredentialId::new_v4(),
        credential_version: 1,
        request_id: RequestId::new(),
    }
}

fn sample_instance_spec(
    name: &str,
    az: &str,
    blueprint: &str,
    bundle: &str,
) -> CreateLightsailInstanceSpec {
    CreateLightsailInstanceSpec {
        instance_name: name.to_string(),
        availability_zone: az.to_string(),
        blueprint_id: blueprint.to_string(),
        bundle_id: bundle.to_string(),
        key_pair_name: None,
        user_data: None,
        ip_address_type: IpAddressType::Dualstack,
        tags: BTreeMap::from([("ManagedBy".to_string(), "CloudPilot".to_string())]),
    }
}

// ============================================================================
// 1. SimClock Tests (UTC month boundaries + DST transitions)
// ============================================================================

#[test]
fn sim_clock_utc_month_boundaries_and_leap_years() {
    let clock = SimClock::from_ymd_hms(2026, 1, 31, 23, 59, 50).unwrap();
    assert_eq!(
        clock.utc_billing_month(),
        NaiveDate::from_ymd_opt(2026, 1, 1).unwrap()
    );

    let feb1 = clock.jump_to_next_utc_month_boundary();
    assert_eq!(feb1, Utc.with_ymd_and_hms(2026, 2, 1, 0, 0, 0).unwrap());
    assert_eq!(
        clock.utc_billing_month(),
        NaiveDate::from_ymd_opt(2026, 2, 1).unwrap()
    );

    clock.advance_days(27);
    let mar1 = clock.jump_to_next_utc_month_boundary();
    assert_eq!(mar1, Utc.with_ymd_and_hms(2026, 3, 1, 0, 0, 0).unwrap());

    let leap_clock = SimClock::from_ymd_hms(2024, 2, 28, 12, 0, 0).unwrap();
    leap_clock.advance_days(1);
    assert_eq!(
        leap_clock.utc_date(),
        NaiveDate::from_ymd_opt(2024, 2, 29).unwrap()
    );
    let leap_mar1 = leap_clock.jump_to_next_utc_month_boundary();
    assert_eq!(
        leap_mar1,
        Utc.with_ymd_and_hms(2024, 3, 1, 0, 0, 0).unwrap()
    );

    let dec_clock = SimClock::from_ymd_hms(2026, 12, 31, 23, 0, 0).unwrap();
    let jan1 = dec_clock.jump_to_next_utc_month_boundary();
    assert_eq!(jan1, Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap());

    dec_clock.advance_hours(5);
    let jan2 = dec_clock.jump_to_next_utc_day_boundary();
    assert_eq!(jan2, Utc.with_ymd_and_hms(2027, 1, 2, 0, 0, 0).unwrap());
}

#[test]
fn sim_clock_dst_spring_forward_and_fall_back_transitions() {
    let ny: chrono_tz::Tz = "America/New_York".parse().unwrap();
    let clock = SimClock::from_ymd_hms(2026, 3, 8, 6, 59, 0).unwrap();

    let gap_local =
        NaiveDateTime::parse_from_str("2026-03-08 02:30:00", "%Y-%m-%d %H:%M:%S").unwrap();
    let err = clock
        .jump_to_local(ny, gap_local, DstAmbiguousPreference::Earliest)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationError);

    let skipped = clock
        .jump_to_local_skipping_gap(ny, gap_local, DstAmbiguousPreference::Earliest)
        .unwrap();
    assert_eq!(skipped, Utc.with_ymd_and_hms(2026, 3, 8, 7, 0, 0).unwrap());
    assert_eq!(clock.now_in_tz(ny).hour(), 3);

    let fold_local =
        NaiveDateTime::parse_from_str("2026-11-01 01:30:00", "%Y-%m-%d %H:%M:%S").unwrap();
    let earliest = clock
        .jump_to_local(ny, fold_local, DstAmbiguousPreference::Earliest)
        .unwrap();
    let latest = clock
        .jump_to_local(ny, fold_local, DstAmbiguousPreference::Latest)
        .unwrap();
    assert_eq!(latest - earliest, Duration::hours(1));
    assert_eq!(
        earliest,
        Utc.with_ymd_and_hms(2026, 11, 1, 5, 30, 0).unwrap()
    );
    assert_eq!(latest, Utc.with_ymd_and_hms(2026, 11, 1, 6, 30, 0).unwrap());
    assert!(clock
        .jump_to_local(ny, fold_local, DstAmbiguousPreference::Reject)
        .is_err());
}

// ============================================================================
// 2. SimAwsSuite Tests (Pagination, Metrics, Lifecycle, StaticIP, STS, Faults)
// ============================================================================

#[tokio::test]
async fn aws_multi_region_pagination_and_page_fault_isolation() {
    let sim = SimAwsSuite::new(Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap());
    sim.set_page_size(2);

    let ctx_us = test_ctx("us-east-1");
    let ctx_syd = test_ctx("ap-southeast-2");

    for i in 1..=5 {
        let name = format!("cp-us-{i}");
        sim.create_instances(
            &ctx_us,
            &sample_instance_spec(&name, "us-east-1a", "ubuntu_24_04", "nano_3_0"),
        )
        .await
        .unwrap();
    }
    sim.create_instances(
        &ctx_syd,
        &sample_instance_spec("cp-syd-1", "ap-southeast-2a", "ubuntu_24_04", "nano_3_0"),
    )
    .await
    .unwrap();

    sim.clear_recorded_calls();

    let us_instances = sim.get_instances(&ctx_us).await.unwrap();
    assert_eq!(us_instances.len(), 5);
    assert_eq!(us_instances[0].monthly_transfer_gb, Some(1024));

    let syd_instances = sim.get_instances(&ctx_syd).await.unwrap();
    assert_eq!(syd_instances.len(), 1);
    assert_eq!(syd_instances[0].monthly_transfer_gb, Some(512));

    let calls = sim.recorded_calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].page, Some(1));
    assert_eq!(calls[1].page, Some(2));
    assert_eq!(calls[2].page, Some(3));
    assert_eq!(calls[3].page, Some(1));

    let bundles = sim.get_bundles(&ctx_syd).await.unwrap();
    assert_eq!(bundles.len(), 4);
    assert_eq!(
        bundles
            .iter()
            .find(|b| b.bundle_id == "nano_3_0")
            .unwrap()
            .transfer_per_month_gb,
        512
    );
    let blueprints = sim.get_blueprints(&ctx_us).await.unwrap();
    assert_eq!(blueprints.len(), 3);

    sim.clear_recorded_calls();
    sim.inject_scoped_fault(
        FaultTarget::operation("GetInstances")
            .with_region("us-east-1")
            .with_page(2),
        SimFault::Throttle,
    );
    let err = sim.get_instances(&ctx_us).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::ProviderThrottled);
    assert_eq!(sim.get_instances(&ctx_syd).await.unwrap().len(), 1);

    let seq = sim.recorded_calls();
    assert_eq!(seq[0].outcome, RecordedCallOutcome::Succeeded);
    assert_eq!(seq[1].outcome, RecordedCallOutcome::Throttled);
    assert_eq!(seq[2].outcome, RecordedCallOutcome::Succeeded);
}

#[tokio::test]
async fn aws_metric_modes_all_variants() {
    let sim = SimAwsSuite::new(Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap());
    let ctx = test_ctx("us-west-2");
    sim.create_instances(
        &ctx,
        &sample_instance_spec("cp-m1", "us-west-2a", "ubuntu_24_04", "nano_3_0"),
    )
    .await
    .unwrap();

    let start = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let end = Utc.with_ymd_and_hms(2026, 6, 1, 10, 20, 0).unwrap();

    sim.set_metric_mode(
        &ctx.aws_account_id.0,
        "us-west-2",
        "cp-m1",
        "NetworkOut",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 2_500_000.0,
        },
    );
    let pts = sim
        .get_instance_metric_data(&ctx, "cp-m1", "NetworkOut", start, end, 300)
        .await
        .unwrap();
    assert_eq!(pts.len(), 4);
    assert_eq!(pts[0].sum, Some(2_500_000.0));

    sim.set_metric_mode(
        &ctx.aws_account_id.0,
        "us-west-2",
        "cp-m1",
        "NetworkOut",
        MetricSeriesMode::Delayed {
            bytes_per_bucket: 1_000.0,
            omit_trailing_buckets: 2,
        },
    );
    let delayed = sim
        .get_instance_metric_data(&ctx, "cp-m1", "NetworkOut", start, end, 300)
        .await
        .unwrap();
    assert_eq!(delayed.len(), 2);

    sim.set_metric_mode(
        &ctx.aws_account_id.0,
        "us-west-2",
        "cp-m1",
        "NetworkOut",
        MetricSeriesMode::Partial {
            bytes_per_bucket: 1_000.0,
            drop_every_nth: 2,
        },
    );
    let partial = sim
        .get_instance_metric_data(&ctx, "cp-m1", "NetworkOut", start, end, 300)
        .await
        .unwrap();
    assert_eq!(partial.len(), 2);

    sim.set_metric_mode(
        &ctx.aws_account_id.0,
        "us-west-2",
        "cp-m1",
        "NetworkOut",
        MetricSeriesMode::Missing,
    );
    assert!(sim
        .get_instance_metric_data(&ctx, "cp-m1", "NetworkOut", start, end, 300)
        .await
        .unwrap()
        .is_empty());

    sim.set_metric_mode(
        &ctx.aws_account_id.0,
        "us-west-2",
        "cp-m1",
        "NetworkOut",
        MetricSeriesMode::NegativeAnomaly {
            normal_bytes: 500.0,
            anomaly_value: -42.0,
        },
    );
    let neg = sim
        .get_instance_metric_data(&ctx, "cp-m1", "NetworkOut", start, end, 300)
        .await
        .unwrap();
    assert_eq!(neg[0].sum, Some(-42.0));

    sim.set_metric_mode(
        &ctx.aws_account_id.0,
        "us-west-2",
        "cp-m1",
        "NetworkOut",
        MetricSeriesMode::Stale {
            bytes_per_bucket: 100.0,
            stale_offset_seconds: 3600,
        },
    );
    let stale = sim
        .get_instance_metric_data(&ctx, "cp-m1", "NetworkOut", start, end, 300)
        .await
        .unwrap();
    assert_eq!(stale[0].timestamp, start - Duration::hours(1));
}
#[tokio::test]
async fn aws_lifecycle_static_ip_snapshot_ports_and_access_details() {
    let sim = SimAwsSuite::new(Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap());
    sim.set_windows_pending_password_age_minutes(15);
    let ctx = test_ctx("us-east-1");

    sim.create_instances(
        &ctx,
        &sample_instance_spec("cp-linux-1", "us-east-1a", "ubuntu_24_04", "nano_3_0"),
    )
    .await
    .unwrap();
    let initial_ip = sim
        .get_instance(&ctx, "cp-linux-1")
        .await
        .unwrap()
        .unwrap()
        .public_ipv4
        .unwrap();

    sim.stop_instance(&ctx, "cp-linux-1").await.unwrap();
    assert_eq!(
        sim.get_instance_state(&ctx, "cp-linux-1").await.unwrap(),
        InstancePowerState::Stopped
    );
    sim.start_instance(&ctx, "cp-linux-1").await.unwrap();
    let rotated_ip = sim
        .get_instance(&ctx, "cp-linux-1")
        .await
        .unwrap()
        .unwrap()
        .public_ipv4
        .unwrap();
    assert_ne!(initial_ip, rotated_ip);

    sim.allocate_static_ip(&ctx, "cp-sip-1").await.unwrap();
    sim.attach_static_ip(&ctx, "cp-sip-1", "cp-linux-1")
        .await
        .unwrap();
    let attached_inst = sim.get_instance(&ctx, "cp-linux-1").await.unwrap().unwrap();
    assert!(attached_inst.is_static_ip);
    assert_eq!(
        sim.release_static_ip(&ctx, "cp-sip-1")
            .await
            .unwrap_err()
            .code,
        ErrorCode::ResourceConflict
    );
    sim.detach_static_ip(&ctx, "cp-sip-1").await.unwrap();
    sim.release_static_ip(&ctx, "cp-sip-1").await.unwrap();

    sim.put_instance_public_ports(
        &ctx,
        "cp-linux-1",
        &[LightsailPortInfo {
            protocol: "tcp".to_string(),
            from_port: 443,
            to_port: 443,
            cidrs: vec!["0.0.0.0/0".to_string()],
            cidr_list_aliases: Vec::new(),
        }],
    )
    .await
    .unwrap();
    let ports = sim
        .get_instance_port_states(&ctx, "cp-linux-1")
        .await
        .unwrap();
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].from_port, 443);

    sim.create_instance_snapshot(&ctx, "cp-linux-1", "cp-snap-1", &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(
        sim.inspect_snapshots_direct(&ctx.aws_account_id.0, "us-east-1")
            .len(),
        1
    );
    sim.delete_instance_snapshot(&ctx, "cp-snap-1")
        .await
        .unwrap();
    assert!(sim
        .inspect_snapshots_direct(&ctx.aws_account_id.0, "us-east-1")
        .is_empty());

    let ssh = sim
        .get_instance_access_details(&ctx, "cp-linux-1", "ssh")
        .await
        .unwrap();
    assert_eq!(ssh.protocol, "ssh");
    assert!(ssh.private_key.is_some());

    let mut win_spec = sample_instance_spec(
        "cp-win-1",
        "us-east-1a",
        "windows_server_2022",
        "micro_win_3_0",
    );
    win_spec.key_pair_name = Some("LightsailDefaultKeyPair".to_string());
    sim.create_instances(&ctx, &win_spec).await.unwrap();

    let pending_rdp = sim
        .get_instance_access_details(&ctx, "cp-win-1", "rdp")
        .await
        .unwrap();
    assert_eq!(
        pending_rdp.password.as_deref().map(|s| s.as_str()),
        Some("")
    );

    sim.clock.advance_minutes(16);
    let default_rdp = sim
        .get_instance_access_details(&ctx, "cp-win-1", "rdp")
        .await
        .unwrap();
    assert!(default_rdp.password.as_ref().is_some_and(|p| !p.is_empty()));

    sim.set_windows_access_mode(
        &ctx.aws_account_id.0,
        "us-east-1",
        "cp-win-1",
        WindowsAccessMode::CustomKeyPair {
            key_pair_name: "user-rsa-key".to_string(),
            ciphertext: "BASE64_RSA_CIPHERTEXT".to_string(),
        },
    );
    let custom_rdp = sim
        .get_instance_access_details(&ctx, "cp-win-1", "rdp")
        .await
        .unwrap();
    assert!(custom_rdp.password.is_none());
    assert_eq!(
        custom_rdp.password_ciphertext.as_deref(),
        Some("BASE64_RSA_CIPHERTEXT")
    );
    assert_eq!(custom_rdp.key_pair_name.as_deref(), Some("user-rsa-key"));

    sim.reboot_instance(&ctx, "cp-linux-1").await.unwrap();
    sim.delete_instance(&ctx, "cp-linux-1", true).await.unwrap();
    assert!(sim
        .get_instance(&ctx, "cp-linux-1")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn aws_sts_assume_role_external_id_ttl_and_billing_route53() {
    let sim = SimAwsSuite::new(Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap());
    let ctx = test_ctx("us-east-1");
    let role_arn = "arn:aws:iam::111122223333:role/CloudPilotRole";
    sim.configure_role(role_arn, Some("ext-secret-123".to_string()), true);

    let err = sim
        .assume_role(&ctx, role_arn, Some("wrong"), "cp-sess", 900, None)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProviderAccessDenied);

    let sess = sim
        .assume_role(&ctx, role_arn, Some("ext-secret-123"), "cp-sess", 900, None)
        .await
        .unwrap();
    assert!(sim.is_session_valid(&sess));
    sim.clock.advance_seconds(901);
    assert!(!sim.is_session_valid(&sess));

    sim.set_credits_mode(
        &ctx.aws_account_id.0,
        CreditsSimulatorMode::Available(vec![BillingCreditItem {
            credit_source_id: "cred-1".to_string(),
            credit_name: "AWS Activate".to_string(),
            balance_type: "CREDIT".to_string(),
            remaining_amount: Some(Money::new(150_000_000, 6, Currency::USD).unwrap()),
            payer_account_id: ctx.aws_account_id.clone(),
            expires_at: None,
        }]),
    );
    let (credits, st) = sim.get_credits(&ctx).await.unwrap();
    assert_eq!(st, CostDataStatus::Available);
    assert_eq!(credits.len(), 1);

    sim.set_credits_mode(&ctx.aws_account_id.0, CreditsSimulatorMode::Empty);
    let (empty_credits, st2) = sim.get_credits(&ctx).await.unwrap();
    assert_eq!(st2, CostDataStatus::Empty);
    assert!(empty_credits.is_empty());

    sim.set_credits_mode(
        &ctx.aws_account_id.0,
        CreditsSimulatorMode::PermissionDenied,
    );
    assert_eq!(
        sim.get_credits(&ctx).await.unwrap_err().code,
        ErrorCode::ProviderAccessDenied
    );

    let d1 = NaiveDate::from_ymd_opt(2026, 6, 1).unwrap();
    let d2 = NaiveDate::from_ymd_opt(2026, 6, 30).unwrap();
    sim.set_cost_mode(
        &ctx.aws_account_id.0,
        CostSimulatorMode::Available {
            rows: vec![CostQueryRow {
                period_start: d1,
                period_end: d2,
                service_name: "Amazon Lightsail".to_string(),
                amount: Some(Money::new(12_500_000, 6, Currency::USD).unwrap()),
                status: CostDataStatus::Available,
            }],
            forecast: Some(Money::new(25_000_000, 6, Currency::USD).unwrap()),
        },
    );
    let rows = sim
        .get_cost_and_usage(&ctx, d1, d2, "MONTHLY")
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    sim.set_budgets_mode(
        &ctx.aws_account_id.0,
        BudgetsSimulatorMode::Available(vec![AwsBudgetItem {
            budget_name: "monthly-cap".to_string(),
            limit_amount: Some(Money::new(100_000_000, 6, Currency::USD).unwrap()),
            actual_spend: Some(Money::new(12_500_000, 6, Currency::USD).unwrap()),
            forecasted_spend: Some(Money::new(25_000_000, 6, Currency::USD).unwrap()),
        }]),
    );
    let (budgets, bst) = sim.describe_budgets(&ctx).await.unwrap();
    assert_eq!(bst, CostDataStatus::Available);
    assert_eq!(budgets.len(), 1);

    sim.seed_hosted_zone(
        &ctx.aws_account_id.0,
        Route53HostedZone {
            id: "Z123".to_string(),
            name: "example.test.".to_string(),
            is_private: false,
        },
    );
    let chg = sim
        .upsert_record_set(
            &ctx,
            "Z123",
            &Route53RecordSet {
                name: "vm1.example.test.".to_string(),
                record_type: DnsRecordType::A,
                ttl: 60,
                values: vec!["198.51.100.5".to_string()],
            },
        )
        .await
        .unwrap();
    assert_eq!(sim.get_change_status(&ctx, &chg).await.unwrap(), "PENDING");
    assert_eq!(sim.get_change_status(&ctx, &chg).await.unwrap(), "INSYNC");
}

#[tokio::test]
async fn aws_timeout_after_cloud_commit_outage_and_call_sequence() {
    let sim = SimAwsSuite::new(Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap());
    let ctx = test_ctx("us-east-1");

    sim.inject_fault("CreateInstances", SimFault::TimeoutAfterCloudCommit);
    let err = sim
        .create_instances(
            &ctx,
            &sample_instance_spec("cp-ghost", "us-east-1a", "ubuntu_24_04", "nano_3_0"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProviderTimeout);

    assert!(sim
        .inspect_instance_direct(&ctx.aws_account_id.0, "us-east-1", "cp-ghost")
        .is_some());
    assert!(sim.get_instance(&ctx, "cp-ghost").await.unwrap().is_some());
    let ops = sim
        .get_operations_for_resource(&ctx, "cp-ghost")
        .await
        .unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].operation_type, "CreateInstances");

    sim.trigger_outage_60s();
    assert_eq!(
        sim.get_instances(&ctx).await.unwrap_err().code,
        ErrorCode::ProviderTimeout
    );
    sim.clock.advance_seconds(30);
    assert_eq!(
        sim.get_caller_identity(&ctx).await.unwrap_err().code,
        ErrorCode::ProviderTimeout
    );
    sim.clock.advance_seconds(30);
    assert!(sim.get_caller_identity(&ctx).await.is_ok());

    sim.assert_call_sequence(&[
        ("lightsail", "CreateInstances"),
        ("lightsail", "GetInstance"),
        ("lightsail", "GetOperationsForResource"),
        ("lightsail", "GetInstances"),
        ("sts", "GetCallerIdentity"),
        ("sts", "GetCallerIdentity"),
    ]);
    let calls = sim.recorded_calls();
    assert_eq!(
        calls[0].outcome,
        RecordedCallOutcome::TimeoutAfterCloudCommit
    );
    assert_eq!(calls[3].outcome, RecordedCallOutcome::Outage);
    assert_eq!(calls[5].outcome, RecordedCallOutcome::Succeeded);
}

// ============================================================================
// 3. DNS & Messaging HTTP/SMTP Contract Mock Server Tests
// ============================================================================

#[tokio::test]
async fn dns_mock_servers_contract_and_fault_injection() {
    let client = reqwest::Client::new();

    let cf = MockCloudflareServer::start().await;
    cf.set_expected_token(Some("cf-secret".to_string()));
    cf.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(3),
        body: None,
    });
    let r429 = client
        .get(format!("{}/client/v4/zones", cf.base_url()))
        .bearer_auth("cf-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r429.status(), 429);
    assert_eq!(r429.headers().get("retry-after").unwrap(), "3");

    let create_a = client
        .post(format!(
            "{}/client/v4/zones/cf-zone-1/dns_records",
            cf.base_url()
        ))
        .bearer_auth("cf-secret")
        .json(&serde_json::json!({"type": "A", "name": "node1.example.test", "content": "198.51.100.10", "ttl": 60, "proxied": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(create_a.status(), 200);
    assert_eq!(cf.records_snapshot().len(), 1);
    assert_eq!(cf.recorded_requests().len(), 2);

    let ali = MockAlidnsServer::start().await;
    let add = client
        .post(format!(
            "{}/?Action=AddDomainRecord&DomainName=example.test&RR=node1&Type=A&Value=198.51.100.20",
            ali.base_url()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(add.status(), 200);
    let list: serde_json::Value = client
        .get(format!(
            "{}/?Action=DescribeDomainRecords&DomainName=example.test",
            ali.base_url()
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["TotalCount"], 1);

    let pod = MockDnspodServer::start().await;
    let pod_create = client
        .post(pod.base_url())
        .header("X-TC-Action", "CreateRecord")
        .json(&serde_json::json!({
            "Domain": "example.test",
            "SubDomain": "node1",
            "RecordType": "AAAA",
            "Value": "2001:db8::1",
            "TTL": 600
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pod_create.status(), 200);
    assert_eq!(pod.records_snapshot().len(), 1);

    let wh = MockDnsWebhookServer::start(Some("dns-wh-secret".to_string())).await;
    let req_body = serde_json::to_vec(&DnsWebhookMutateRequest {
        schema_version: "1.0".to_string(),
        request_id: "req_1".to_string(),
        idempotency_key: "idem-dns-1".to_string(),
        timestamp: "2026-06-01T12:00:00Z".to_string(),
        action: "upsert".to_string(),
        zone: "example.test".to_string(),
        fqdn: "app.example.test".to_string(),
        record_type: "A".to_string(),
        ttl: Some(60),
        desired_values: vec!["198.51.100.30".to_string()],
        expected_version: None,
        expected_old_values: None,
    })
    .unwrap();
    let sig = sign_hmac_sha256("dns-wh-secret", &req_body);

    let bad = client
        .post(format!("{}/mutate", wh.base_url()))
        .header("Content-Type", "application/json")
        .header("X-CloudPilot-Signature", "sha256=0000")
        .body(req_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 401);

    let ok = client
        .post(format!("{}/mutate", wh.base_url()))
        .header("Content-Type", "application/json")
        .header("Idempotency-Key", "idem-dns-1")
        .header("X-CloudPilot-Signature", sig.clone())
        .body(req_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let ok_json: DnsWebhookMutateResponse = ok.json().await.unwrap();
    assert_eq!(ok_json.status, "applied");
    assert_eq!(ok_json.new_version.as_deref(), Some("v1"));

    let replay = client
        .post(format!("{}/mutate", wh.base_url()))
        .header("Content-Type", "application/json")
        .header("Idempotency-Key", "idem-dns-1")
        .header("X-CloudPilot-Signature", sig)
        .body(req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 200);
    let replay_json: DnsWebhookMutateResponse = replay.json().await.unwrap();
    assert_eq!(replay_json.status, "noop");

    let conflict_body = serde_json::to_vec(&DnsWebhookMutateRequest {
        schema_version: "1.0".to_string(),
        request_id: "req_2".to_string(),
        idempotency_key: "idem-dns-1".to_string(),
        timestamp: "2026-06-01T12:00:05Z".to_string(),
        action: "upsert".to_string(),
        zone: "example.test".to_string(),
        fqdn: "app.example.test".to_string(),
        record_type: "A".to_string(),
        ttl: Some(60),
        desired_values: vec!["198.51.100.99".to_string()],
        expected_version: None,
        expected_old_values: None,
    })
    .unwrap();
    let conflict_sig = sign_hmac_sha256("dns-wh-secret", &conflict_body);
    let conflict_resp = client
        .post(format!("{}/mutate", wh.base_url()))
        .header("Content-Type", "application/json")
        .header("Idempotency-Key", "idem-dns-1")
        .header("X-CloudPilot-Signature", conflict_sig)
        .body(conflict_body)
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), 409);

    let captured = wh.recorded_requests();
    assert_eq!(captured[0].hmac_verified, Some(false));
    assert_eq!(captured[1].hmac_verified, Some(true));
    assert_eq!(captured[1].idempotency_key.as_deref(), Some("idem-dns-1"));
}

#[tokio::test]
async fn messaging_http_and_smtp_mock_servers() {
    let client = reqwest::Client::new();

    let tg = MockTelegramServer::start().await;
    tg.set_expected_token(Some("123:ABC".to_string()));
    let tg_ok = client
        .post(format!("{}/bot123:ABC/sendMessage", tg.base_url()))
        .json(&serde_json::json!({"chat_id": -1001, "message_thread_id": 7, "text": "Traffic warning"}))
        .send()
        .await
        .unwrap();
    assert_eq!(tg_ok.status(), 200);
    assert_eq!(tg.recorded_requests().len(), 1);

    let bark = MockBarkServer::start().await;
    bark.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: None,
    });
    let bark_503 = client
        .post(format!("{}/push", bark.base_url()))
        .json(&serde_json::json!({"device_key": "dev1", "title": "Alert", "body": "Quota 90%"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bark_503.status(), 503);
    let bark_ok = client
        .post(format!("{}/push", bark.base_url()))
        .json(&serde_json::json!({"device_key": "dev1", "title": "Alert", "body": "Quota 90%"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bark_ok.status(), 200);

    let discord = MockDiscordServer::start().await;
    let too_long = "x".repeat(2001);
    let disc_400 = client
        .post(format!("{}/api/webhooks/111/tok", discord.base_url()))
        .json(&serde_json::json!({"content": too_long}))
        .send()
        .await
        .unwrap();
    assert_eq!(disc_400.status(), 400);
    let disc_204 = client
        .post(format!("{}/api/webhooks/111/tok", discord.base_url()))
        .json(&serde_json::json!({"content": "Instance stopped cleanly"}))
        .send()
        .await
        .unwrap();
    assert_eq!(disc_204.status(), 204);

    let nwh = MockNotificationWebhookServer::start(Some("msg-secret".to_string())).await;
    let payload_bytes = serde_json::to_vec(&NotificationWebhookPayload {
        schema_version: "1.0".to_string(),
        event_id: "evt_1".to_string(),
        delivery_id: "del_1".to_string(),
        dedup_key: "dedup_1".to_string(),
        timestamp: "2026-06-01T12:00:00Z".to_string(),
        category: "traffic".to_string(),
        severity: "critical".to_string(),
        title: "Breaker tripped".to_string(),
        summary: "Instance cp-1 stopped".to_string(),
        beneficiary_user_id: None,
        resource: None,
        details: Some(serde_json::json!({"percent": 95})),
        action_url: None,
    })
    .unwrap();
    let ts = "1780315200";
    let mut signed_msg = Vec::new();
    signed_msg.extend_from_slice(ts.as_bytes());
    signed_msg.push(b'.');
    signed_msg.extend_from_slice(&payload_bytes);
    let n_sig = sign_hmac_sha256("msg-secret", &signed_msg);

    let n_resp = client
        .post(format!("{}/webhook", nwh.base_url()))
        .header("Content-Type", "application/json")
        .header("Idempotency-Key", "idem-msg-1")
        .header("X-CloudPilot-Timestamp", ts)
        .header("X-CloudPilot-Signature", n_sig)
        .body(payload_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(n_resp.status(), 200);
    let ack: NotificationWebhookAckResponse = n_resp.json().await.unwrap();
    assert!(ack.accepted);
    assert_eq!(ack.receipt_id, "rcpt-del_1");
    let n_req = &nwh.recorded_requests()[0];
    assert_eq!(n_req.hmac_verified, Some(true));
    assert_eq!(n_req.idempotency_key.as_deref(), Some("idem-msg-1"));

    let smtp = MockSmtpServer::start().await;
    let mailer: AsyncSmtpTransport<Tokio1Executor> =
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("127.0.0.1")
            .port(smtp.port())
            .credentials(Credentials::new(
                "cp-sender".to_string(),
                "cp-pass".to_string(),
            ))
            .build();

    let email = Message::builder()
        .from(
            "CloudPilot <noreply@example.test>"
                .parse::<Mailbox>()
                .unwrap(),
        )
        .to("Admin <admin@example.test>".parse::<Mailbox>().unwrap())
        .subject("CloudPilot Test Alert")
        .body("Instance cp-1 reached 90% traffic quota.".to_string())
        .unwrap();

    mailer.send(email.clone()).await.unwrap();
    let captured = smtp.captured_emails();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].mail_from, "noreply@example.test");
    assert_eq!(captured[0].rcpt_to, vec!["admin@example.test"]);
    assert_eq!(captured[0].auth_username.as_deref(), Some("cp-sender"));
    assert_eq!(
        captured[0].subject.as_deref(),
        Some("CloudPilot Test Alert")
    );
    assert!(captured[0].body.contains("90% traffic quota"));

    smtp.inject_fault(SmtpFault::PermanentReject550);
    assert!(mailer.send(email).await.is_err());
}
#[tokio::test]
async fn aws_service_quotas_ip_type_sticky_and_webhook_version_conflict() {
    let sim = SimAwsSuite::new(Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap());
    let ctx = test_ctx("us-east-1");

    // ServiceQuotasClient
    let quotas = sim.list_service_quotas(&ctx, "lightsail").await.unwrap();
    assert!(!quotas.is_empty());
    let sip_q = sim
        .get_service_quota(&ctx, "lightsail", "L-BBF0F260")
        .await
        .unwrap();
    assert_eq!(sip_q.value, Some(5.0));

    // SetIpAddressType + sticky dynamic IP edge case
    sim.create_instances(
        &ctx,
        &sample_instance_spec("cp-sticky", "us-east-1a", "ubuntu_24_04", "nano_3_0"),
    )
    .await
    .unwrap();
    let orig_v4 = sim
        .get_instance(&ctx, "cp-sticky")
        .await
        .unwrap()
        .unwrap()
        .public_ipv4
        .unwrap();
    sim.set_sticky_dynamic_ip(&ctx.aws_account_id.0, "us-east-1", "cp-sticky", true);
    sim.stop_instance(&ctx, "cp-sticky").await.unwrap();
    sim.start_instance(&ctx, "cp-sticky").await.unwrap();
    let after_v4 = sim
        .get_instance(&ctx, "cp-sticky")
        .await
        .unwrap()
        .unwrap()
        .public_ipv4
        .unwrap();
    assert_eq!(orig_v4, after_v4);

    sim.set_ip_address_type(&ctx, "cp-sticky", IpAddressType::Ipv6)
        .await
        .unwrap();
    let v6_only = sim.get_instance(&ctx, "cp-sticky").await.unwrap().unwrap();
    assert!(v6_only.public_ipv4.is_none());
    assert!(!v6_only.ipv6_addresses.is_empty());

    // CostExplorer PermissionDenied + Delayed forecast
    sim.set_cost_mode(&ctx.aws_account_id.0, CostSimulatorMode::PermissionDenied);
    assert_eq!(
        sim.get_cost_forecast(
            &ctx,
            NaiveDate::from_ymd_opt(2026, 6, 1).unwrap(),
            NaiveDate::from_ymd_opt(2026, 6, 30).unwrap(),
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::ProviderAccessDenied
    );

    // DNS Webhook optimistic version conflict (expected_version = "v99") + /query
    let client = reqwest::Client::new();
    let wh = MockDnsWebhookServer::start(None).await;
    wh.seed_record(DnsWebhookRecord {
        record_id: "wh-seed-1".to_string(),
        fqdn: "db.example.test".to_string(),
        record_type: "A".to_string(),
        value: "198.51.100.1".to_string(),
        ttl: 60,
        version: "v1".to_string(),
        managed_tag: Some("cloudpilot".to_string()),
    });

    let q_resp: DnsWebhookQueryResponse = client
        .post(format!("{}/query", wh.base_url()))
        .json(&DnsWebhookQueryRequest {
            schema_version: "1.0".to_string(),
            request_id: "q1".to_string(),
            timestamp: "2026-06-01T12:00:00Z".to_string(),
            zone: "example.test".to_string(),
            fqdn: "db.example.test".to_string(),
            record_types: vec!["A".to_string()],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_resp.records.len(), 1);

    let ver_conflict = client
        .post(format!("{}/mutate", wh.base_url()))
        .json(&DnsWebhookMutateRequest {
            schema_version: "1.0".to_string(),
            request_id: "m1".to_string(),
            idempotency_key: "idem-ver-conflict".to_string(),
            timestamp: "2026-06-01T12:00:01Z".to_string(),
            action: "upsert".to_string(),
            zone: "example.test".to_string(),
            fqdn: "db.example.test".to_string(),
            record_type: "A".to_string(),
            ttl: Some(60),
            desired_values: vec!["198.51.100.2".to_string()],
            expected_version: Some("v99".to_string()),
            expected_old_values: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ver_conflict.status(), 409);
    let vc_json: DnsWebhookMutateResponse = ver_conflict.json().await.unwrap();
    assert_eq!(vc_json.status, "conflict");
    assert_eq!(
        vc_json.conflict_reason.as_deref(),
        Some("expected_version_mismatch")
    );
}
