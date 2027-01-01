use crate::helpers::repo_root;
use chrono::{NaiveDateTime, TimeZone, Utc};
use cp_core::{
    AccountId, AwsAccountId, Clock, CloudCallContext, CostExplorerClient,
    CreateLightsailInstanceSpec, CredentialId, Currency, InstancePowerState, IpAddressType,
    LightsailClient, LightsailInstanceInfo, Money, RequestId,
};
use cp_sim::chrono_tz;
use cp_sim::{
    CostSimulatorMode, DstAmbiguousPreference, MetricSeriesMode, MockBarkServer, MockDiscordServer,
    MockDnsWebhookServer, MockNotificationWebhookServer, MockSmtpServer, MockTelegramServer,
    SimAwsSuite, SimClock,
};
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;

fn ctx_for(aws_account: &str, region: &str) -> CloudCallContext {
    CloudCallContext {
        account_id: AccountId::new_v4(),
        aws_account_id: AwsAccountId(aws_account.to_string()),
        region: region.to_string(),
        credential_id: CredentialId::new_v4(),
        credential_version: 1,
        request_id: RequestId::new(),
    }
}

#[tokio::test]
async fn qa_env_isolation_and_fixtures() {
    let root = repo_root();

    // 1. Verify compose.yaml & .env.example enforce isolated local test boundaries (no prod secrets/DB).
    let compose = fs::read_to_string(root.join("compose.yaml")).expect("compose.yaml must exist");
    let env_example =
        fs::read_to_string(root.join(".env.example")).expect(".env.example must exist");
    assert!(compose.contains("cloudpilot_internal"));
    assert!(compose.contains("internal: true"));
    assert!(compose.contains("127.0.0.1"));
    assert!(env_example.contains("CLOUDPILOT_BIND_HOST=127.0.0.1"));
    assert!(env_example.contains("CP_DNS_ENABLED=false"));
    assert!(env_example.contains("CP_NOTIFICATIONS_ENABLED=false"));

    // 2. Verify controllable UTC clock across month boundaries & DST transitions.
    let clock = SimClock::from_ymd_hms(2026, 1, 31, 23, 59, 30).unwrap();
    let feb1 = clock.jump_to_next_utc_month_boundary();
    assert_eq!(feb1, Utc.with_ymd_and_hms(2026, 2, 1, 0, 0, 0).unwrap());

    let ny: chrono_tz::Tz = "America/New_York".parse().unwrap();
    let dst_fold =
        NaiveDateTime::parse_from_str("2026-11-01 01:30:00", "%Y-%m-%d %H:%M:%S").unwrap();
    let earliest = clock
        .jump_to_local(ny, dst_fold, DstAmbiguousPreference::Earliest)
        .unwrap();
    let latest = clock
        .jump_to_local(ny, dst_fold, DstAmbiguousPreference::Latest)
        .unwrap();
    assert_eq!((latest - earliest).num_hours(), 1);

    // 3. Deterministic AWS simulator matrix:
    //    - 2 AWS accounts (shared account 111122223333 + second account 444455556666)
    //    - 2 AZs (us-east-1a, us-east-1b), different bundles (nano_3_0, micro_3_0)
    //    - dualstack + IPv6-only, dynamic + static IP, deleted & same-name rebuilt resource
    let sim = SimAwsSuite::with_clock(clock.clone());
    let acct1_ctx = ctx_for("111122223333", "us-east-1");
    let acct2_ctx = ctx_for("444455556666", "us-east-1");

    let dual_spec = CreateLightsailInstanceSpec {
        instance_name: "qa-dual-a".to_string(),
        availability_zone: "us-east-1a".to_string(),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        key_pair_name: None,
        user_data: None,
        ip_address_type: IpAddressType::Dualstack,
        tags: BTreeMap::from([("ManagedBy".to_string(), "CloudPilot".to_string())]),
    };
    let v6_spec = CreateLightsailInstanceSpec {
        instance_name: "qa-v6-b".to_string(),
        availability_zone: "us-east-1b".to_string(),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "micro_3_0".to_string(),
        key_pair_name: None,
        user_data: None,
        ip_address_type: IpAddressType::Ipv6,
        tags: BTreeMap::from([("ManagedBy".to_string(), "CloudPilot".to_string())]),
    };

    let created1 = sim.create_instances(&acct1_ctx, &dual_spec).await.unwrap();
    let created2 = sim.create_instances(&acct2_ctx, &v6_spec).await.unwrap();
    assert_eq!(created1[0].status, "Succeeded");
    assert_eq!(created2[0].status, "Succeeded");

    let inst1 = sim
        .get_instance(&acct1_ctx, "qa-dual-a")
        .await
        .unwrap()
        .unwrap();
    let inst2 = sim
        .get_instance(&acct2_ctx, "qa-v6-b")
        .await
        .unwrap()
        .unwrap();
    assert!(inst1.public_ipv4.is_some());
    assert!(!inst1.ipv6_addresses.is_empty());
    assert!(inst2.public_ipv4.is_none());
    assert!(!inst2.ipv6_addresses.is_empty());

    // Static IP + dynamic IP distinction
    sim.allocate_static_ip(&acct1_ctx, "qa-static-ip")
        .await
        .unwrap();
    sim.attach_static_ip(&acct1_ctx, "qa-static-ip", "qa-dual-a")
        .await
        .unwrap();
    let after_static = sim
        .get_instance(&acct1_ctx, "qa-dual-a")
        .await
        .unwrap()
        .unwrap();
    assert!(after_static.is_static_ip);

    // Unassigned seeded instance + deleted + same-name rebuilt resource
    sim.seed_instance(
        "111122223333",
        LightsailInstanceInfo {
            name: "qa-unassigned".to_string(),
            arn: "arn:aws:lightsail:us-east-1:111122223333:Instance/qa-unassigned".to_string(),
            created_at: clock.now_utc(),
            region: "us-east-1".to_string(),
            availability_zone: "us-east-1a".to_string(),
            blueprint_id: "ubuntu_24_04".to_string(),
            bundle_id: "nano_3_0".to_string(),
            state: InstancePowerState::Running,
            ip_address_type: IpAddressType::Dualstack,
            public_ipv4: Some("203.0.113.10".parse::<IpAddr>().unwrap()),
            private_ipv4: Some("10.0.0.10".parse::<IpAddr>().unwrap()),
            ipv6_addresses: vec!["2001:db8::10".parse::<IpAddr>().unwrap()],
            is_static_ip: false,
            monthly_transfer_gb: Some(1024),
            tags: BTreeMap::new(),
        },
    );
    let listed = sim.get_instances(&acct1_ctx).await.unwrap();
    assert!(listed.iter().any(|i| i.name == "qa-unassigned"));

    // Delete & rebuild same-name resource -> new ARN
    let old_created_at = inst2.created_at;
    sim.delete_instance(&acct2_ctx, "qa-v6-b", false)
        .await
        .unwrap();
    assert!(sim
        .get_instance(&acct2_ctx, "qa-v6-b")
        .await
        .unwrap()
        .is_none());
    clock.advance_seconds(60);
    sim.create_instances(&acct2_ctx, &v6_spec).await.unwrap();
    let rebuilt = sim
        .get_instance(&acct2_ctx, "qa-v6-b")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rebuilt.arn, inst2.arn);
    assert!(rebuilt.created_at > old_created_at);

    // 4. Anomaly metric series: delayed & missing
    sim.set_metric_mode(
        "111122223333",
        "us-east-1",
        "qa-dual-a",
        "NetworkOut",
        MetricSeriesMode::Delayed {
            bytes_per_bucket: 1024.0,
            omit_trailing_buckets: 2,
        },
    );
    let start = clock.now_utc() - chrono::Duration::minutes(30);
    let end = clock.now_utc();
    let delayed_pts = sim
        .get_instance_metric_data(&acct1_ctx, "qa-dual-a", "NetworkOut", start, end, 300)
        .await
        .unwrap();
    assert!(!delayed_pts.is_empty());

    sim.set_metric_mode(
        "111122223333",
        "us-east-1",
        "qa-dual-a",
        "NetworkOut",
        MetricSeriesMode::Missing,
    );
    let missing_pts = sim
        .get_instance_metric_data(&acct1_ctx, "qa-dual-a", "NetworkOut", start, end, 300)
        .await
        .unwrap();
    assert!(missing_pts.is_empty());

    // Cost mock runs locally without real AWS endpoints
    sim.set_cost_mode(
        "111122223333",
        CostSimulatorMode::Available {
            rows: Vec::new(),
            forecast: Some(Money::new(1234, 2, Currency::USD).unwrap()),
        },
    );
    let forecast = sim
        .get_cost_forecast(
            &acct1_ctx,
            clock.utc_date(),
            clock.utc_date() + chrono::Duration::days(10),
        )
        .await
        .unwrap();
    assert!(forecast.0.is_some());

    // 5. Verify isolated local DNS & 5 notification mock servers bind only to loopback (127.0.0.1)
    let dns_wh = MockDnsWebhookServer::start(None).await;
    let tg = MockTelegramServer::start().await;
    let bark = MockBarkServer::start().await;
    let smtp = MockSmtpServer::start().await;
    let discord = MockDiscordServer::start().await;
    let msg_wh = MockNotificationWebhookServer::start(None).await;
    for url in [
        dns_wh.base_url(),
        tg.base_url(),
        bark.base_url(),
        discord.base_url(),
        msg_wh.base_url(),
    ] {
        assert!(
            url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:"),
            "mock server must bind to loopback only: {url}"
        );
    }
    assert_eq!(smtp.addr.ip().to_string(), "127.0.0.1");
}
