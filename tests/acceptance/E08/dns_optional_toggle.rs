use crate::common::{ApiSession, E08AppEnv};
use chrono::{Duration as ChronoDuration, Utc};
use cloudpilot::runtime::RuntimeConfig;
use cp_core::InstanceId;
use cp_domain::compute::destroy::canonical_protection_confirmation_params;
use cp_http::common::{
    canonical_params_digest_str, canonical_request_digest, IDEMPOTENCY_KEY_HEADER,
    X_CONFIRMATION_TOKEN_HEADER,
};
use cp_sim::aws::MetricSeriesMode;
use cp_sim::dns_mocks::CloudflareZone;
use cp_sim::reqwest::{Method, StatusCode};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn dns_optional_toggle() -> anyhow::Result<()> {
    // Verify RuntimeConfig parses CP_DNS_ENABLED=false and CP_DNS_ENABLED=true cleanly.
    let cfg_off = RuntimeConfig::from_lookup(|k| match k {
        "CP_DNS_ENABLED" => Some("false".to_string()),
        _ => None,
    })?;
    assert!(!cfg_off.dns_enabled);
    let cfg_on = RuntimeConfig::from_lookup(|k| match k {
        "CP_DNS_ENABLED" => Some("true".to_string()),
        _ => None,
    })?;
    assert!(cfg_on.dns_enabled);

    // 1. Boot with DNS disabled (dns_enabled = false).
    let initial_time = Utc::now() - ChronoDuration::seconds(40);
    let env_off = E08AppEnv::start_with_dns(initial_time, false).await?;

    let mut admin = ApiSession::new(env_off.base_url.clone())?;
    let (st_hz, hz_body) = admin.req(Method::GET, "/healthz", &[], None).await?;
    assert_eq!(st_hz, StatusCode::OK);
    assert_eq!(hz_body["checks"]["dns"], "disabled");

    let admin_pw = "AdminPass!2026#DnsOff";
    admin
        .bootstrap_and_login_super_admin(
            &env_off,
            "dns_off_admin",
            "dnsoff@cloudpilot.test",
            admin_pw,
        )
        .await?;

    let (st_info, info_body) = admin
        .req(Method::GET, "/api/v1/system/info", &[], None)
        .await?;
    assert_eq!(st_info, StatusCode::OK);
    assert_eq!(info_body["dns_enabled"], false);

    // Core compute + metering + start/stop + destroy flows succeed with DNS disabled.
    let ak = ["AKIA", "E08DNSOFF0000001"].concat();
    let sk = ["SimSecretKey", "!DnsOff2026"].concat();
    let m1_digest = canonical_request_digest(
        "account.create",
        None,
        &json!({
            "alias": "e08-dnsoff-m1",
            "group_name": "prod",
            "tags": null,
            "credential": {
                "kind": "access_key",
                "label": "ak",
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
                (IDEMPOTENCY_KEY_HEADER.as_str(), "dnsoff-acc-1"),
            ],
            Some(json!({
                "alias": "e08-dnsoff-m1",
                "group_name": "prod",
                "credential": {
                    "kind": "access_key",
                    "label": "ak",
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
    anyhow::ensure!(st_sync == StatusCode::ACCEPTED || st_sync == StatusCode::OK);
    env_off.drain_jobs().await?;

    let mut user_sess = admin
        .create_member_with_grant(
            &env_off,
            &account_id,
            "e08_dns_member",
            "MemberPass!2026#Dns",
        )
        .await?;
    let (st_ci, ci_body) = user_sess
        .req(
            Method::POST,
            "/api/v1/instances",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "dnsoff-inst-1")],
            Some(json!({
                "account_id": account_id,
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "dnsoff-box",
                "alias_prefix": "dnsoff-box",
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
    env_off.drain_jobs().await?;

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
                .starts_with("dnsoff-box")
        })
        .unwrap()
        .clone();
    let inst_id = inst["id"].as_str().unwrap().to_string();
    let inst_cname = inst["cloud_name"].as_str().unwrap().to_string();
    let inst_gen = inst["generation"].as_i64().unwrap_or(1);

    // Collect traffic metrics & verify.
    env_off.sim_aws.set_metric_mode(
        "123456789012",
        "us-east-1",
        &inst_cname,
        "NetworkIn",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 200_000_000.0,
        },
    );
    env_off.sim_aws.set_metric_mode(
        "123456789012",
        "us-east-1",
        &inst_cname,
        "NetworkOut",
        MetricSeriesMode::Normal {
            bytes_per_bucket: 800_000_000.0,
        },
    );
    env_off.sim_clock.advance_seconds(300);
    let (st_tk, _) = admin
        .req(
            Method::POST,
            "/api/v1/system/orchestration/tick",
            &[],
            Some(json!({ "batch_limit": 20 })),
        )
        .await?;
    assert_eq!(st_tk, StatusCode::OK);
    let (st_tr, _) = admin
        .req(
            Method::GET,
            &format!("/api/v1/traffic/instances/{inst_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_tr, StatusCode::OK);

    // Stop, start, unlock protection, and destroy.
    let (st_stop, _) = admin
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/stop"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "dnsoff-stop")],
            Some(json!({ "expected_generation": inst_gen })),
        )
        .await?;
    assert!(st_stop == StatusCode::ACCEPTED || st_stop == StatusCode::OK);
    env_off.drain_jobs().await?;

    let (st_start, _) = admin
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_id}/start"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "dnsoff-start")],
            Some(json!({ "expected_generation": inst_gen })),
        )
        .await?;
    assert!(st_start == StatusCode::ACCEPTED || st_start == StatusCode::OK);
    env_off.drain_jobs().await?;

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
                (IDEMPOTENCY_KEY_HEADER.as_str(), "dnsoff-unlock"),
            ],
            Some(json!({ "protection_locked": false, "auto_destroy_authorized": false })),
        )
        .await?;
    assert_eq!(st_up, StatusCode::OK);

    let destroy_body = json!({
        "expected_generation": inst_gen,
        "snapshot_before_destroy": false,
        "cleanup_dns": true,
        "cleanup_static_ip": false,
        "release_static_ip": true,
        "reason": "dnsoff test"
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
                (IDEMPOTENCY_KEY_HEADER.as_str(), "dnsoff-destroy"),
            ],
            Some(destroy_body),
        )
        .await?;
    anyhow::ensure!(
        st_del == StatusCode::ACCEPTED || st_del == StatusCode::OK,
        "POST /destroy failed {st_del}: {del_body}"
    );
    env_off.drain_jobs().await?;

    assert!(env_off.cf_mock.recorded_requests().is_empty());
    env_off.shutdown().await?;

    // 2. Toggle DNS back ON (dns_enabled = true) and verify DNS readiness & provider test succeeds.
    let env_on = E08AppEnv::start_with_dns(Utc::now() - ChronoDuration::seconds(40), true).await?;
    env_on.cf_mock.seed_zone(CloudflareZone {
        id: "cf-zone-toggle".to_string(),
        name: "toggle.example.test".to_string(),
        status: "active".to_string(),
    });
    let mut admin_on = ApiSession::new(env_on.base_url.clone())?;
    let (st_hz_on, hz_on) = admin_on.req(Method::GET, "/healthz", &[], None).await?;
    assert_eq!(st_hz_on, StatusCode::OK);
    assert_eq!(hz_on["checks"]["dns"], "enabled");

    admin_on
        .bootstrap_and_login_super_admin(&env_on, "dns_on_admin", "dnson@cloudpilot.test", admin_pw)
        .await?;

    let (st_info_on, info_on) = admin_on
        .req(Method::GET, "/api/v1/system/info", &[], None)
        .await?;
    assert_eq!(st_info_on, StatusCode::OK);
    assert_eq!(info_on["dns_enabled"], true);

    let p_body = json!({
        "name": "Toggle CF",
        "kind": "cloudflare",
        "endpoint_url": env_on.cf_mock.base_url(),
        "credentials": { "api_token": "cf-e08-secret-token-123456" },
        "enabled": true,
    });
    let p_conf = admin_on
        .issue_confirmation(
            "create_dns_provider",
            vec![],
            canonical_params_digest_str(&p_body)?,
        )
        .await?;
    let (st_p, p_res) = admin_on
        .req(
            Method::POST,
            "/api/v1/dns/providers",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), p_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e08-toggle-prov"),
            ],
            Some(p_body),
        )
        .await?;
    assert_eq!(st_p, StatusCode::CREATED);
    let pid = p_res["id"].as_str().unwrap();
    let (st_pt, pt_res) = admin_on
        .req(
            Method::POST,
            &format!("/api/v1/dns/providers/{pid}/test"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e08-toggle-prov-test")],
            Some(json!({})),
        )
        .await?;
    assert_eq!(st_pt, StatusCode::OK);
    assert_eq!(pt_res["ok"], true);

    env_on.shutdown().await?;
    Ok(())
}
