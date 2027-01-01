//! Stage D task D36 Full-Stack Live `AppRuntime` Integrated API E2E (`UI-01`, `API-01`, `CF`, `TRF`, `SCH`, `DNS`, `MSG`, `COST`, `OPS`).
//!
//! Boots a real `cloudpilot` `AppRuntime` backed by:
//! - Real `postgres:17-alpine` with 4 least-privilege roles & Forced RLS
//! - `SimAwsSuite` (Lightsail, STS, ServiceQuotas, Route53, CostExplorer, Budgets, Billing)
//! - All 5 `dns_mocks` (`Cloudflare`, `Alidns`, `Dnspod`, `DnsWebhook`, plus `Route53`)
//! - All 5 `messaging_mocks` (`Telegram`, `Bark`, `Smtp`, `Discord`, `NotificationWebhook`)
//! - `SimClock` (zero sleep/wait/backoff loops!)
//!
//! Exercises ALL 6 cross-module loops end-to-end via real HTTP API calls (`D01`–`D34` live routes).

mod harness;

use chrono::{Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use cp_core::{Clock, CostDataStatus, CostQueryRow, Route53HostedZone};
use cp_domain::authz::default_actions_for_can_create;
use cp_domain::compute::destroy::canonical_protection_confirmation_params;
use cp_domain::orchestration::ownership::{
    canonical_ownership_transfer_params, canonical_ownership_transfer_scope,
    ACTION_OWNERSHIP_TRANSFER,
};
use cp_http::common::{
    canonical_params_digest_str, canonical_request_digest, IDEMPOTENCY_KEY_HEADER,
    X_CONFIRMATION_TOKEN_HEADER,
};
use cp_providers::messaging::core::NotificationEventInput;
use cp_sim::aws::{
    BudgetsSimulatorMode, CostSimulatorMode, CreditsSimulatorMode, MetricSeriesMode,
};
use cp_sim::dns_mocks::{CloudflareZone, DnsWebhookRecord};
use cp_sim::reqwest::{Method, StatusCode};
use harness::{totp_code_at, ApiSession, D36Env, SseReader};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;
use uuid::Uuid;

#[test]
fn d36_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[tokio::test]
async fn d36_full_stack_all_6_cross_module_loops_live_runtime_e2e() -> anyhow::Result<()> {
    // Start 40s behind Utc::now() so after +35s TOTP step advance, SimClock aligns with wall clock
    // for Loop 1 C04/C03/C02 reauth & confirmation checks.
    let initial_time = Utc::now() - ChronoDuration::seconds(40);
    let env = D36Env::start(initial_time).await?;

    // ========================================================================
    // LOOP 1: Bootstrap + TOTP MFA + Mode 1/Mode 2 AWS Accounts + 9-Category Perms + Sync + Claim + Account Delete
    // ========================================================================
    let admin_username = "d36admin";
    let admin_password = "AdminPass!2026#D36";
    let mut admin_api = ApiSession::new(env.base_url.clone())?;

    let (st_bs, bs_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/auth/bootstrap",
            &[],
            Some(json!({
                "bootstrap_token": env.bootstrap_token,
                "username": admin_username,
                "email": "d36admin@cloudpilot.test",
                "password": admin_password,
                "display_name": "D36 Super Admin",
                "timezone": "UTC"
            })),
        )
        .await?;
    anyhow::ensure!(
        st_bs == StatusCode::CREATED,
        "bootstrap failed {st_bs}: {bs_body}"
    );

    let (st_totp_setup, totp_setup) = admin_api
        .req(
            Method::POST,
            "/api/v1/auth/mfa/totp/setup",
            &[],
            Some(json!({})),
        )
        .await?;
    anyhow::ensure!(
        st_totp_setup == StatusCode::OK,
        "totp setup failed {st_totp_setup}: {totp_setup}"
    );
    let totp_secret = totp_setup["secret_base32"]
        .as_str()
        .or_else(|| totp_setup["secret"].as_str())
        .ok_or_else(|| anyhow::anyhow!("missing secret in {totp_setup}"))?
        .to_string();
    let setup_token = totp_setup["setup_token"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing setup_token in {totp_setup}"))?
        .to_string();

    let totp_code1 = totp_code_at(&totp_secret, env.sim_clock.now_utc())?;
    let (st_totp_conf, totp_conf_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/auth/mfa/totp/confirm",
            &[],
            Some(json!({
                "setup_token": setup_token,
                "code": totp_code1
            })),
        )
        .await?;
    anyhow::ensure!(
        st_totp_conf == StatusCode::OK,
        "totp confirm failed {st_totp_conf}: {totp_conf_body}"
    );

    // Re-login with password + TOTP MFA challenge + reauth (advance SimClock 35s to next TOTP window so anti-replay accepts fresh code)
    env.sim_clock.advance_seconds(35);
    let mut admin_api = ApiSession::new(env.base_url.clone())?;
    admin_api
        .login_password_and_optional_totp(
            admin_username,
            admin_password,
            Some(&totp_secret),
            env.sim_clock.now_utc(),
        )
        .await?;
    admin_api.reauth_password(admin_password).await?;

    // Onboard Mode 1 (AccessKey) AWS account
    let mode1_cred = json!({
        "kind": "access_key",
        "label": "d36-ak",
        "access_key_id": "AKIAEXAMPLE00000001",
        "secret_access_key": "SimSecretKey!2026D36",
    });
    let mode1_digest = canonical_request_digest(
        "account.create",
        None,
        &json!({
            "alias": "d36-mode1-ak",
            "group_name": "prod-d36",
            "tags": { "env": "d36" },
            "credential": {
                "kind": "access_key",
                "label": "d36-ak",
                "access_key_id": "AKIAEXAMPLE00000001",
                "role_arn": "",
                "source_credential_id": "",
                "session_name": "",
                "session_duration_seconds": 3600,
                "has_secret": true,
                "has_external_id": false,
            }
        }),
    )?;
    let mode1_conf = admin_api
        .issue_confirmation("account.create", vec![], mode1_digest)
        .await?;
    let (st_m1, m1_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/accounts",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), mode1_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-create-m1"),
            ],
            Some(json!({
                "alias": "d36-mode1-ak",
                "group_name": "prod-d36",
                "tags": { "env": "d36" },
                "credential": mode1_cred,
            })),
        )
        .await?;
    anyhow::ensure!(
        st_m1 == StatusCode::CREATED,
        "mode1 create failed {st_m1}: {m1_body}"
    );
    let mode1_account_id = m1_body["id"].as_str().unwrap().to_string();

    // Onboard Mode 2 (AssumeRole) AWS account
    let mode2_digest = canonical_request_digest(
        "account.create",
        None,
        &json!({
            "alias": "d36-mode2-role",
            "group_name": "prod-d36",
            "tags": { "env": "d36" },
            "credential": {
                "kind": "assume_role",
                "label": "d36-role",
                "access_key_id": "",
                "role_arn": env.mode2_role_arn,
                "source_credential_id": "",
                "session_name": "cloudpilot-d36",
                "session_duration_seconds": 3600,
                "has_secret": false,
                "has_external_id": true,
            }
        }),
    )?;
    let mode2_conf = admin_api
        .issue_confirmation("account.create", vec![], mode2_digest)
        .await?;
    let (st_m2, m2_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/accounts",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), mode2_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-create-m2"),
            ],
            Some(json!({
                "alias": "d36-mode2-role",
                "group_name": "prod-d36",
                "tags": { "env": "d36" },
                "credential": {
                    "kind": "assume_role",
                    "label": "d36-role",
                    "role_arn": env.mode2_role_arn,
                    "external_id": env.mode2_ext_id,
                    "session_name": "cloudpilot-d36",
                    "session_duration_seconds": 3600,
                },
            })),
        )
        .await?;
    anyhow::ensure!(
        st_m2 == StatusCode::CREATED,
        "mode2 create failed {st_m2}: {m2_body}"
    );
    let mode2_account_id = m2_body["id"].as_str().unwrap().to_string();

    // Test disposable Mode 2 account (333344445555) + DELETE /api/v1/accounts/{id} (cross-module C04 parity check)
    let tmp_role_arn = "arn:aws:iam::333344445555:role/CloudPilotD36Tmp";
    let tmp_digest = canonical_request_digest(
        "account.create",
        None,
        &json!({
            "alias": "d36-temp-del",
            "group_name": "tmp",
            "tags": null,
            "credential": {
                "kind": "assume_role",
                "label": "",
                "access_key_id": "",
                "role_arn": tmp_role_arn,
                "source_credential_id": "",
                "session_name": "cloudpilot-tmp",
                "session_duration_seconds": 3600,
                "has_secret": false,
                "has_external_id": true,
            }
        }),
    )?;
    let tmp_conf = admin_api
        .issue_confirmation("account.create", vec![], tmp_digest)
        .await?;
    let (st_tmp, tmp_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/accounts",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), tmp_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-create-tmp"),
            ],
            Some(json!({
                "alias": "d36-temp-del",
                "group_name": "tmp",
                "credential": {
                    "kind": "assume_role",
                    "role_arn": tmp_role_arn,
                    "external_id": "d36-tmp-ext",
                    "session_name": "cloudpilot-tmp",
                    "session_duration_seconds": 3600,
                }
            })),
        )
        .await?;
    anyhow::ensure!(
        st_tmp == StatusCode::CREATED,
        "tmp account create failed {st_tmp}: {tmp_body}"
    );
    let tmp_acc_id = tmp_body["id"].as_str().unwrap().to_string();

    let del_acc_digest = canonical_request_digest("account.delete", Some(&tmp_acc_id), &json!({}))?;
    let del_acc_conf = admin_api
        .issue_confirmation("account.delete", vec![], del_acc_digest)
        .await?;
    let (st_del_acc, del_acc_body) = admin_api
        .req(
            Method::DELETE,
            &format!("/api/v1/accounts/{tmp_acc_id}"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), del_acc_conf.as_str())],
            None,
        )
        .await?;
    anyhow::ensure!(
        st_del_acc == StatusCode::OK && del_acc_body["deleted"] == true,
        "DELETE /api/v1/accounts/{tmp_acc_id} failed {st_del_acc}: {del_acc_body}"
    );
    let (st_after_del, _) = admin_api
        .req(
            Method::GET,
            &format!("/api/v1/accounts/{tmp_acc_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_after_del, StatusCode::NOT_FOUND);

    // Check 9-category permissions on Mode 1 & Mode 2
    for acc_id in [&mode1_account_id, &mode2_account_id] {
        let (st_perm, perm_body) = admin_api
            .req(
                Method::GET,
                &format!("/api/v1/accounts/{acc_id}/permissions"),
                &[],
                None,
            )
            .await?;
        anyhow::ensure!(
            st_perm == StatusCode::OK,
            "perms failed {st_perm}: {perm_body}"
        );
        let cats = perm_body["categories"]
            .as_array()
            .or_else(|| perm_body["checks"].as_array())
            .ok_or_else(|| anyhow::anyhow!("missing permission categories in {perm_body}"))?;
        assert!(
            cats.len() >= 9,
            "expected >= 9 permission categories, got {}",
            cats.len()
        );
    }

    // Create User A (member), User B (member), and User R (readonly)
    let user_a_pw = "UserAPass!2026#D36";
    let user_b_pw = "UserBPass!2026#D36";
    let user_r_pw = "UserRPass!2026#D36";

    let (st_ua, ua_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/users",
            &[],
            Some(json!({
                "username": "d36_user_a",
                "email": "d36_a@cloudpilot.test",
                "password": user_a_pw,
                "display_name": "D36 User A",
                "role": "member",
                "timezone": "UTC",
            })),
        )
        .await?;
    anyhow::ensure!(
        st_ua == StatusCode::CREATED,
        "create user_a failed {st_ua}: {ua_body}"
    );
    let user_a_id = ua_body["id"].as_str().unwrap().to_string();

    let (st_ub, ub_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/users",
            &[],
            Some(json!({
                "username": "d36_user_b",
                "email": "d36_b@cloudpilot.test",
                "password": user_b_pw,
                "display_name": "D36 User B",
                "role": "member",
                "timezone": "UTC",
            })),
        )
        .await?;
    anyhow::ensure!(
        st_ub == StatusCode::CREATED,
        "create user_b failed {st_ub}: {ub_body}"
    );
    let user_b_id = ub_body["id"].as_str().unwrap().to_string();

    let (st_ur, ur_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/users",
            &[],
            Some(json!({
                "username": "d36_user_ro",
                "email": "d36_ro@cloudpilot.test",
                "password": user_r_pw,
                "display_name": "D36 Readonly",
                "role": "readonly",
                "timezone": "UTC",
            })),
        )
        .await?;
    anyhow::ensure!(
        st_ur == StatusCode::CREATED,
        "create user_ro failed {st_ur}: {ur_body}"
    );
    let user_ro_id = ur_body["id"].as_str().unwrap().to_string();

    // Configure quotas & account grants
    for (uid, accs, max_inst) in [
        (&user_a_id, vec![mode1_account_id.clone()], 5),
        (
            &user_b_id,
            vec![mode1_account_id.clone(), mode2_account_id.clone()],
            5,
        ),
        (&user_ro_id, vec![mode1_account_id.clone()], 1),
    ] {
        let q_body = json!({
            "allowed_account_ids": accs,
            "allowed_regions": ["us-east-1", "us-west-2"],
            "max_instances": max_inst,
            "daily_create_limit": 10,
            "daily_ip_rotation_limit": 20,
            "max_ddns_records": 20,
            "allow_destroy": true,
            "allow_auto_destroy": true,
        });
        let q_conf = admin_api
            .issue_confirmation(
                "update_user_quotas",
                vec![json!({ "resource_type": "user", "resource_id": uid, "generation": 1 })],
                canonical_params_digest_str(&q_body)?,
            )
            .await?;
        let (st_q, q_res) = admin_api
            .req(
                Method::PUT,
                &format!("/api/v1/users/{uid}/quotas"),
                &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), q_conf.as_str())],
                Some(q_body),
            )
            .await?;
        anyhow::ensure!(st_q == StatusCode::OK, "put quota failed {st_q}: {q_res}");
    }

    for (acc_id, uid, reg, can_create) in [
        (&mode1_account_id, &user_a_id, "us-east-1", true),
        (&mode1_account_id, &user_b_id, "us-east-1", true),
        (&mode2_account_id, &user_b_id, "us-west-2", true),
        (&mode1_account_id, &user_ro_id, "us-east-1", false),
    ] {
        let target = format!("{acc_id}/{uid}");
        let digest_params = json!({
            "allowed_regions": [reg],
            "can_create": can_create,
            "allowed_actions": default_actions_for_can_create(can_create),
            "allowed_bundles": Value::Null,
            "allowed_blueprints": Value::Null,
            "expires_at": Value::Null,
        });
        let g_dig = canonical_request_digest("put_account_grant", Some(&target), &digest_params)?;
        let g_conf = admin_api
            .issue_confirmation(
                "put_account_grant",
                vec![
                    json!({ "resource_type": "account", "resource_id": acc_id, "generation": 1 }),
                    json!({ "resource_type": "user", "resource_id": uid, "generation": 1 }),
                ],
                g_dig,
            )
            .await?;
        let (st_g, g_res) = admin_api
            .req(
                Method::PUT,
                &format!("/api/v1/accounts/{acc_id}/grants/{uid}"),
                &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), g_conf.as_str())],
                Some(json!({ "allowed_regions": [reg], "can_create": can_create })),
            )
            .await?;
        anyhow::ensure!(st_g == StatusCode::OK, "put grant failed {st_g}: {g_res}");
    }

    // Trigger sync on Mode 1 & Mode 2 and drain jobs deterministically
    for acc_id in [&mode1_account_id, &mode2_account_id] {
        let (st_s, s_body) = admin_api
            .req(
                Method::POST,
                &format!("/api/v1/accounts/{acc_id}/sync"),
                &[],
                Some(json!({ "full_reconcile": true })),
            )
            .await?;
        anyhow::ensure!(
            st_s == StatusCode::ACCEPTED || st_s == StatusCode::OK,
            "sync failed {st_s}: {s_body}"
        );
    }
    env.drain_jobs().await?;

    let (st_un, un_body) = admin_api
        .req(
            Method::GET,
            "/api/v1/unassigned-resources?limit=50",
            &[],
            None,
        )
        .await?;
    anyhow::ensure!(
        st_un == StatusCode::OK,
        "unassigned list failed {st_un}: {un_body}"
    );
    let unassigned_items = un_body["items"].as_array().unwrap();
    let m1_unassigned = unassigned_items
        .iter()
        .find(|it| it["cloud_name"] == "d36-unassigned-m1")
        .ok_or_else(|| anyhow::anyhow!("missing d36-unassigned-m1 in {un_body}"))?;
    let m1_unassigned_id = m1_unassigned["id"].as_str().unwrap().to_string();

    let (st_cl, cl_body) = admin_api
        .req(
            Method::POST,
            &format!("/api/v1/unassigned-resources/{m1_unassigned_id}/claim"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-claim-m1")],
            Some(json!({
                "owner_user_id": user_b_id,
                "alias": "bob-claimed-box",
                "protection_locked": true,
            })),
        )
        .await?;
    anyhow::ensure!(st_cl == StatusCode::OK, "claim failed {st_cl}: {cl_body}");
    let bob_claimed_inst_id = cl_body["id"].as_str().unwrap().to_string();

    // Log in User A, User B, and User R sessions
    let mut user_a_api = ApiSession::new(env.base_url.clone())?;
    user_a_api
        .login_password_and_optional_totp("d36_user_a", user_a_pw, None, env.sim_clock.now_utc())
        .await?;
    let mut user_b_api = ApiSession::new(env.base_url.clone())?;
    user_b_api
        .login_password_and_optional_totp("d36_user_b", user_b_pw, None, env.sim_clock.now_utc())
        .await?;
    let mut user_ro_api = ApiSession::new(env.base_url.clone())?;
    user_ro_api
        .login_password_and_optional_totp("d36_user_ro", user_r_pw, None, env.sim_clock.now_utc())
        .await?;

    // ========================================================================
    // LOOP 4 SETUP (C08 egress allowlist + Telegram channel for User A)
    // ========================================================================
    let allow_private_body = json!({
        "cidr": "10.20.30.0/24",
        "purpose": "notification_webhook",
        "description": "D36 RFC1918 relay egress allowlist"
    });
    let (st_al, al_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/system/egress-allowlist",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-allow-10-20-30")],
            Some(allow_private_body),
        )
        .await?;
    anyhow::ensure!(
        st_al == StatusCode::CREATED || st_al == StatusCode::OK,
        "allowlist add failed {st_al}: {al_body}"
    );

    user_a_api.reauth_password(user_a_pw).await?;
    let tg_ch_body = json!({
        "name": "D36 Telegram",
        "kind": "telegram",
        "enabled": true,
        "config": {
            "bot_token": "123456:d36_tg_secret_token_abc",
            "chat_id": "99001122",
            "api_base_url": env.tg_mock.base_url(),
        }
    });
    let tg_conf = user_a_api
        .issue_confirmation(
            "notification_channel.create",
            vec![],
            canonical_params_digest_str(&tg_ch_body)?,
        )
        .await?;
    let (st_tg, tg_res) = user_a_api
        .req(
            Method::POST,
            "/api/v1/notifications/channels",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), tg_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-ch-tg"),
            ],
            Some(tg_ch_body),
        )
        .await?;
    anyhow::ensure!(
        st_tg == StatusCode::CREATED,
        "tg channel failed {st_tg}: {tg_res}"
    );
    let tg_ch_id = tg_res["id"].as_str().unwrap().to_string();

    let (st_tg_test, tg_test_res) = user_a_api
        .req(
            Method::POST,
            &format!("/api/v1/notifications/channels/{tg_ch_id}/test"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-ch-tg-test")],
            Some(json!({})),
        )
        .await?;
    anyhow::ensure!(
        st_tg_test == StatusCode::OK,
        "tg test failed {st_tg_test}: {tg_test_res}"
    );

    let (st_tg_sub, tg_sub_res) = user_a_api
        .req(
            Method::POST,
            "/api/v1/notifications/rules",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-sub-tg")],
            Some(json!({
                "channel_id": tg_ch_id,
                "categories": ["traffic.*", "countdown.*", "instance.*"],
                "min_severity": "info",
                "timezone": "UTC",
                "urgent_bypass_quiet_hours": true,
                "enabled": true,
            })),
        )
        .await?;
    anyhow::ensure!(
        st_tg_sub == StatusCode::OK || st_tg_sub == StatusCode::CREATED,
        "tg sub failed {st_tg_sub}: {tg_sub_res}"
    );

    // ========================================================================
    // LOOP 2: Instance Create -> 300s Metering -> 3-Level Pool Ledger -> Traffic Rule Trip
    //         -> Pre-Notice -> Countdown -> Cancel/Extend vs Destroy + Tombstone
    // ========================================================================
    let (st_c1, c1_body) = user_a_api
        .req(
            Method::POST,
            "/api/v1/instances",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-create-inst-1")],
            Some(json!({
                "account_id": mode1_account_id,
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "d36-alpha",
                "alias_prefix": "d36-alpha",
                "count": 2,
                "generate_new_key": true,
                "ip_address_type": "dualstack",
                "protection_locked": true
            })),
        )
        .await?;
    anyhow::ensure!(
        st_c1 == StatusCode::ACCEPTED,
        "create instances failed {st_c1}: {c1_body}"
    );
    env.drain_jobs().await?;

    let (st_list_a, list_a_body) = user_a_api
        .req(Method::GET, "/api/v1/instances?limit=20", &[], None)
        .await?;
    anyhow::ensure!(
        st_list_a == StatusCode::OK,
        "list user_a instances failed {st_list_a}: {list_a_body}"
    );
    let insts_a = list_a_body["items"].as_array().unwrap();
    assert_eq!(
        insts_a.len(),
        2,
        "expected 2 instances for User A: {list_a_body}"
    );
    let inst1_id = insts_a[0]["id"].as_str().unwrap().to_string();
    let inst1_cloud_name = insts_a[0]["cloud_name"].as_str().unwrap().to_string();
    let inst1_gen = insts_a[0]["generation"].as_i64().unwrap_or(1);
    let inst2_id = insts_a[1]["id"].as_str().unwrap().to_string();
    let inst2_cloud_name = insts_a[1]["cloud_name"].as_str().unwrap().to_string();
    let inst2_gen = insts_a[1]["generation"].as_i64().unwrap_or(1);

    let inst2_uuid = cp_core::InstanceId(Uuid::parse_str(&inst2_id)?);
    let unlock_params =
        canonical_protection_confirmation_params(inst2_uuid, Some(false), Some(true));
    let unlock_conf = admin_api
        .issue_confirmation(
            "unlock_protection",
            vec![json!({
                "resource_type": "instance",
                "resource_id": inst2_id,
                "generation": inst2_gen,
            })],
            canonical_params_digest_str(&unlock_params)?,
        )
        .await?;
    let (st_u2, u2_body) = admin_api
        .req(
            Method::PATCH,
            &format!("/api/v1/instances/{inst2_id}/protection"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), unlock_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-unlock-2"),
            ],
            Some(json!({ "protection_locked": false, "auto_destroy_authorized": true })),
        )
        .await?;
    anyhow::ensure!(
        st_u2 == StatusCode::OK,
        "unlock inst2 failed {st_u2}: {u2_body}"
    );

    let inst1_uuid = cp_core::InstanceId(Uuid::parse_str(&inst1_id)?);
    let unlock_params_1 =
        canonical_protection_confirmation_params(inst1_uuid, Some(false), Some(true));
    let unlock_conf_1 = admin_api
        .issue_confirmation(
            "unlock_protection",
            vec![json!({
                "resource_type": "instance",
                "resource_id": inst1_id,
                "generation": inst1_gen,
            })],
            canonical_params_digest_str(&unlock_params_1)?,
        )
        .await?;
    let (st_u1, u1_body) = admin_api
        .req(
            Method::PATCH,
            &format!("/api/v1/instances/{inst1_id}/protection"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), unlock_conf_1.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-unlock-1"),
            ],
            Some(json!({ "protection_locked": false, "auto_destroy_authorized": true })),
        )
        .await?;
    anyhow::ensure!(
        st_u1 == StatusCode::OK,
        "unlock inst1 failed {st_u1}: {u1_body}"
    );

    for (iid, idx) in [(&inst1_id, 1), (&inst2_id, 2)] {
        let rule_payload = json!({
            "scope_type": "instance",
            "scope_id": iid,
            "auto_destroy_enabled": true,
            "countdown_minutes": 30,
            "snapshot_before_destroy": true,
            "consecutive_required": 3,
            "stale_after_seconds": 900,
            "enabled": true,
            "tiers": [
                {
                    "tier_order": 1,
                    "threshold_kind": "absolute_bytes",
                    "threshold_value": 20_000_000_000_i64,
                    "action_mode": "snapshot_then_destroy",
                    "enabled": true
                }
            ]
        });
        let rule_conf = user_a_api
            .issue_confirmation(
                cp_http::routes::d28::ACTION_TRAFFIC_RULE_CREATE,
                vec![],
                canonical_params_digest_str(&rule_payload)?,
            )
            .await?;
        let (st_r, r_body) = user_a_api
            .req(
                Method::POST,
                "/api/v1/traffic/rules",
                &[
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), rule_conf.as_str()),
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &format!("d36-rule-{idx}")),
                ],
                Some(rule_payload),
            )
            .await?;
        anyhow::ensure!(
            st_r == StatusCode::CREATED || st_r == StatusCode::OK,
            "create traffic rule failed {st_r}: {r_body}"
        );
    }

    for cname in [&inst1_cloud_name, &inst2_cloud_name] {
        env.sim_aws.set_metric_mode(
            "123456789012",
            "us-east-1",
            cname,
            "NetworkIn",
            MetricSeriesMode::Normal {
                bytes_per_bucket: 1_000_000_000.0,
            },
        );
        env.sim_aws.set_metric_mode(
            "123456789012",
            "us-east-1",
            cname,
            "NetworkOut",
            MetricSeriesMode::Normal {
                bytes_per_bucket: 10_000_000_000.0,
            },
        );
    }

    env.sim_clock.advance_seconds(300);
    let tg_before_trip = env.tg_mock.recorded_requests().len();
    for step in 1..=4 {
        if step > 1 {
            env.sim_clock.advance_seconds(300);
        }
        let (st_t, t_body) = admin_api
            .req(
                Method::POST,
                "/api/v1/system/orchestration/tick",
                &[],
                Some(json!({ "batch_limit": 20 })),
            )
            .await?;
        anyhow::ensure!(
            st_t == StatusCode::OK,
            "tick {step} failed {st_t}: {t_body}"
        );
        if t_body["countdowns_staged"].as_u64().unwrap_or(0) > 0 {
            break;
        }
    }

    let (st_tr, tr_body) = user_a_api
        .req(
            Method::GET,
            &format!("/api/v1/traffic/instances/{inst1_id}"),
            &[],
            None,
        )
        .await?;
    anyhow::ensure!(
        st_tr == StatusCode::OK,
        "get traffic failed {st_tr}: {tr_body}"
    );

    let (st_pools, pools_body) = admin_api
        .req(Method::GET, "/api/v1/traffic/pools", &[], None)
        .await?;
    anyhow::ensure!(
        st_pools == StatusCode::OK,
        "get pools failed {st_pools}: {pools_body}"
    );
    let pools_arr = pools_body["items"].as_array().unwrap();
    assert!(!pools_arr.is_empty());
    assert!(
        pools_arr
            .iter()
            .any(|p| p["used_bytes"].as_i64().unwrap_or(0) > 20_000_000_000),
        "expected shared pool with >20GB used_bytes: {pools_body}"
    );

    let (st_me_sum, me_sum_body) = user_a_api
        .req(Method::GET, "/api/v1/traffic/me/summary", &[], None)
        .await?;
    anyhow::ensure!(
        st_me_sum == StatusCode::OK,
        "traffic me/summary failed {st_me_sum}: {me_sum_body}"
    );

    assert!(
        env.tg_mock.recorded_requests().len() > tg_before_trip,
        "D30 pre-destruction notice must hit MockTelegramServer"
    );

    let (st_cds, cds_body) = user_a_api
        .req(Method::GET, "/api/v1/traffic/countdowns", &[], None)
        .await?;
    anyhow::ensure!(
        st_cds == StatusCode::OK,
        "list countdowns failed {st_cds}: {cds_body}"
    );
    let cds = cds_body["items"].as_array().unwrap();
    let cd1 = cds
        .iter()
        .find(|c| c["instance_id"] == inst1_id)
        .ok_or_else(|| anyhow::anyhow!("missing countdown for inst1 in {cds_body}"))?;
    let cd1_id = cd1["id"].as_str().unwrap().to_string();
    let cd1_ver = cd1["version"].as_i64().unwrap_or(1);

    let (st_ext, ext_body) = user_a_api
        .req(
            Method::POST,
            &format!("/api/v1/traffic/countdowns/{cd1_id}/extend"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-cd1-extend")],
            Some(json!({
                "extend_minutes": 15,
                "expected_version": cd1_ver,
                "reason": "operator inspection"
            })),
        )
        .await?;
    anyhow::ensure!(
        st_ext == StatusCode::OK,
        "extend countdown failed {st_ext}: {ext_body}"
    );

    let (st_can, can_body) = user_a_api
        .req(
            Method::POST,
            &format!("/api/v1/traffic/countdowns/{cd1_id}/cancel"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-cd1-cancel")],
            Some(json!({
                "expected_version": ext_body["version"].as_i64().unwrap_or(cd1_ver + 1),
                "reason": "false alarm"
            })),
        )
        .await?;
    anyhow::ensure!(
        st_can == StatusCode::OK,
        "cancel countdown failed {st_can}: {can_body}"
    );

    env.sim_clock.advance_minutes(20);
    let (st_t4, t4_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/system/orchestration/tick",
            &[],
            Some(json!({ "batch_limit": 20 })),
        )
        .await?;
    anyhow::ensure!(st_t4 == StatusCode::OK, "tick 4 failed {st_t4}: {t4_body}");
    assert!(
        t4_body["countdowns_processed"].as_u64().unwrap_or(0) >= 1,
        "expected inst2 countdown processed: {t4_body}"
    );
    assert!(
        env.sim_aws
            .inspect_instance_direct("123456789012", "us-east-1", &inst2_cloud_name)
            .is_none(),
        "inst2 must be deleted from SimAwsSuite"
    );
    let inst2_deleted: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM instances WHERE id = $1")
            .bind(Uuid::parse_str(&inst2_id)?)
            .fetch_one(&env.admin_pool)
            .await?;
    assert!(
        inst2_deleted.is_some(),
        "inst2 tombstone deleted_at must be set"
    );

    let (st_rl, rl_body) = admin_api
        .req(
            Method::PATCH,
            &format!("/api/v1/instances/{inst1_id}/protection"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-relock-1")],
            Some(json!({ "protection_locked": true, "auto_destroy_authorized": false })),
        )
        .await?;
    anyhow::ensure!(
        st_rl == StatusCode::OK,
        "relock inst1 failed {st_rl}: {rl_body}"
    );

    // ========================================================================
    // LOOP 3: Dynamic IP Rotation -> DNS A/AAAA Update across Providers + Conflict Check
    // ========================================================================
    admin_api.reauth_password(admin_password).await?;
    env.cf_mock.seed_zone(CloudflareZone {
        id: "cf-zone-d36".to_string(),
        name: "d36.example.test".to_string(),
        status: "active".to_string(),
    });
    env.alidns_mock.seed_domain("ali.example.test");
    env.dnspod_mock.seed_domain("dp.example.test");
    env.sim_aws.seed_hosted_zone(
        "123456789012",
        Route53HostedZone {
            id: "/hostedzone/ZD36R53".to_string(),
            name: "r53.example.test.".to_string(),
            is_private: false,
        },
    );

    let dns_specs = [
        (
            "cloudflare",
            "D36 Cloudflare",
            Some(env.cf_mock.base_url().to_string()),
            json!({ "api_token": "cf-d36-secret-token-123456" }),
            "d36.example.test",
            Some("cf-zone-d36".to_string()),
        ),
        (
            "alidns",
            "D36 AliDNS",
            Some(env.alidns_mock.base_url().to_string()),
            json!({ "access_key_id": "LTAI5tD36KeyId123", "access_key_secret": "AliSecretValueD36" }),
            "ali.example.test",
            None,
        ),
        (
            "dnspod",
            "D36 DNSPod",
            Some(env.dnspod_mock.base_url().to_string()),
            json!({ "secret_id": "AKIDD36SecretId123", "secret_key": "DnspodSecretKeyD36" }),
            "dp.example.test",
            None,
        ),
        (
            "custom_webhook",
            "D36 DNS Webhook",
            Some(env.dns_webhook_mock.base_url().to_string()),
            json!({ "hmac_secret": "d36-dns-wh-hmac-secret-999" }),
            "wh.example.test",
            None,
        ),
        (
            "route53",
            "D36 Route53",
            None,
            json!({ "aws_account_id": "123456789012", "region": "us-east-1" }),
            "r53.example.test",
            Some("/hostedzone/ZD36R53".to_string()),
        ),
    ];

    let mut zone_ids = BTreeMap::new();
    for (idx, (kind, name, ep, creds, zone_name, _ext_zone)) in dns_specs.into_iter().enumerate() {
        let p_body = json!({
            "name": name,
            "kind": kind,
            "endpoint_url": ep,
            "credentials": creds,
            "enabled": true,
        });
        let p_dig = canonical_request_digest("create_dns_provider", None, &p_body)?;
        let p_conf = admin_api
            .issue_confirmation("create_dns_provider", vec![], p_dig)
            .await?;
        let (st_p, p_res) = admin_api
            .req(
                Method::POST,
                "/api/v1/dns/providers",
                &[
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), p_conf.as_str()),
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &format!("d36-dnsp-{idx}")),
                ],
                Some(p_body),
            )
            .await?;
        anyhow::ensure!(
            st_p == StatusCode::CREATED,
            "dns provider {kind} failed {st_p}: {p_res}"
        );
        let pid = p_res["id"].as_str().unwrap().to_string();

        let (st_pt, pt_res) = admin_api
            .req(
                Method::POST,
                &format!("/api/v1/dns/providers/{pid}/test"),
                &[(
                    IDEMPOTENCY_KEY_HEADER.as_str(),
                    &format!("d36-dnsp-test-{idx}"),
                )],
                Some(json!({})),
            )
            .await?;
        anyhow::ensure!(
            st_pt == StatusCode::OK && pt_res["ok"] == true,
            "dns provider {kind} test failed {st_pt}: {pt_res}"
        );

        let z_body = json!({
            "provider_id": pid,
            "zone_name": zone_name,
            "allowed_suffixes": [],
            "max_records": 50,
            "enabled": true,
        });
        let z_dig = canonical_request_digest("create_dns_zone", None, &z_body)?;
        let z_conf = admin_api
            .issue_confirmation("create_dns_zone", vec![], z_dig)
            .await?;
        let (st_z, z_res) = admin_api
            .req(
                Method::POST,
                "/api/v1/dns/zones",
                &[
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), z_conf.as_str()),
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &format!("d36-dnsz-{idx}")),
                ],
                Some(z_body),
            )
            .await?;
        anyhow::ensure!(
            st_z == StatusCode::CREATED,
            "dns zone {zone_name} failed {st_z}: {z_res}"
        );
        let zid = z_res["id"].as_str().unwrap().to_string();

        for (uid, tag) in [(&user_a_id, "a"), (&user_b_id, "b")] {
            let g_body = json!({
                "allowed_suffixes": [],
                "allowed_operations": ["create", "update", "delete"],
                "max_records": 20,
            });
            let g_conf = admin_api
                .issue_confirmation(
                    "put_dns_zone_grant",
                    vec![json!({
                        "resource_type": "user",
                        "resource_id": uid,
                        "generation": 1,
                    })],
                    canonical_params_digest_str(&g_body)?,
                )
                .await?;
            let (st_zg, zg_res) = admin_api
                .req(
                    Method::PUT,
                    &format!("/api/v1/dns/zones/{zid}/grants/{uid}"),
                    &[
                        (X_CONFIRMATION_TOKEN_HEADER.as_str(), g_conf.as_str()),
                        (
                            IDEMPOTENCY_KEY_HEADER.as_str(),
                            &format!("d36-dnszg-{idx}-{tag}"),
                        ),
                    ],
                    Some(g_body),
                )
                .await?;
            anyhow::ensure!(
                st_zg == StatusCode::OK,
                "dns zone grant {tag} failed {st_zg}: {zg_res}"
            );
        }
        zone_ids.insert(kind, zid);
    }

    env.dns_webhook_mock.seed_record(DnsWebhookRecord {
        record_id: "wh-unmanaged-d36".to_string(),
        fqdn: "taken.wh.example.test".to_string(),
        record_type: "A".to_string(),
        value: "198.51.100.77".to_string(),
        ttl: 60,
        version: "v1".to_string(),
        managed_tag: None,
    });
    let wh_zid = zone_ids.get("custom_webhook").unwrap();
    let (st_conf, conf_body) = user_a_api
        .req(
            Method::POST,
            "/api/v1/dns/bindings",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-dns-conflict")],
            Some(json!({
                "zone_id": wh_zid,
                "instance_id": inst1_id,
                "fqdn": "taken.wh.example.test",
                "record_mode": "a_only",
                "ttl": 60,
            })),
        )
        .await?;
    assert_eq!(
        st_conf,
        StatusCode::CONFLICT,
        "expected DNS conflict: {conf_body}"
    );
    assert!(
        conf_body["code"] == "RESOURCE_CONFLICT" || conf_body["code"] == "DNS_CONFLICT_DETECTED",
        "unexpected conflict body: {conf_body}"
    );

    let mut binding_ids = Vec::new();
    for (kind, fqdn) in [
        ("cloudflare", "box.d36.example.test"),
        ("alidns", "box.ali.example.test"),
        ("dnspod", "box.dp.example.test"),
        ("custom_webhook", "box.wh.example.test"),
        ("route53", "box.r53.example.test"),
    ] {
        let zid = zone_ids.get(kind).unwrap();
        let (st_b, b_res) = user_a_api
            .req(
                Method::POST,
                "/api/v1/dns/bindings",
                &[(IDEMPOTENCY_KEY_HEADER.as_str(), &format!("d36-bind-{kind}"))],
                Some(json!({
                    "zone_id": zid,
                    "instance_id": inst1_id,
                    "fqdn": fqdn,
                    "record_mode": "dualstack",
                    "ttl": 60,
                })),
            )
            .await?;
        anyhow::ensure!(
            st_b == StatusCode::CREATED,
            "create binding {kind} failed {st_b}: {b_res}"
        );
        binding_ids.push(b_res["id"].as_str().unwrap().to_string());
    }

    let old_ip = insts_a[0]["public_ipv4"].as_str().unwrap().to_string();
    let (st_rot, rot_body) = user_a_api
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst1_id}/rotate-ip"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-rotate-ip-1")],
            Some(json!({ "expected_generation": inst1_gen, "reason": "d36 e2e rotation" })),
        )
        .await?;
    anyhow::ensure!(
        st_rot == StatusCode::ACCEPTED || st_rot == StatusCode::OK,
        "rotate-ip failed {st_rot}: {rot_body}"
    );
    env.drain_jobs().await?;
    if let Some(jid) = rot_body["job_id"].as_str() {
        let (st_j, j_body) = user_a_api
            .req(Method::GET, &format!("/api/v1/jobs/{jid}"), &[], None)
            .await?;
        anyhow::ensure!(
            st_j == StatusCode::OK && j_body["status"] == "succeeded",
            "rotate-ip job {jid} did not succeed ({st_j}): {j_body}"
        );
    }

    let (st_i1_after, i1_after) = user_a_api
        .req(
            Method::GET,
            &format!("/api/v1/instances/{inst1_id}"),
            &[],
            None,
        )
        .await?;
    anyhow::ensure!(st_i1_after == StatusCode::OK);
    let new_ip = i1_after["public_ipv4"].as_str().unwrap().to_string();
    assert_ne!(new_ip, old_ip, "IP rotation must assign a new public IPv4");

    assert!(
        env.cf_mock
            .records_snapshot()
            .iter()
            .any(|r| r.name == "box.d36.example.test"
                && r.record_type == "A"
                && r.content == new_ip),
        "Cloudflare A record not updated to {new_ip}"
    );
    assert!(
        env.alidns_mock
            .records_snapshot()
            .iter()
            .any(|r| r.rr == "box" && r.record_type == "A" && r.value == new_ip),
        "AliDNS A record not updated to {new_ip}"
    );
    assert!(
        env.dnspod_mock
            .records_snapshot()
            .iter()
            .any(|r| r.name == "box" && r.record_type == "A" && r.value == new_ip),
        "DNSPod A record not updated to {new_ip}"
    );
    assert!(
        env.dns_webhook_mock
            .records_snapshot()
            .iter()
            .any(|r| r.fqdn == "box.wh.example.test" && r.record_type == "A" && r.value == new_ip),
        "Webhook DNS A record not updated to {new_ip}"
    );

    // ========================================================================
    // LOOP 4: 5-Channel Notification Dispatch + Quiet Hours + Critical Bypass +
    //         Tenant-Filtered SSE Stream + API-Token Revocation SSE Close
    // ========================================================================
    let now_qh = env.sim_clock.now_utc();
    let qh_start = now_qh.format("%H:%M").to_string();
    let qh_end_dt = now_qh + ChronoDuration::minutes(10);
    let qh_end = qh_end_dt.format("%H:%M").to_string();

    user_a_api.reauth_password(user_a_pw).await?;
    for (idx, kind, name, cfg_val) in [
        (
            1,
            "bark",
            "D36 Bark",
            json!({ "server_url": env.bark_mock.base_url(), "device_key": "d36_bark_key" }),
        ),
        (
            2,
            "email",
            "D36 Email",
            json!({
                "smtp_host": "127.0.0.1",
                "smtp_port": env.smtp_mock.port(),
                "tls_mode": "none",
                "from": "alerts@cloudpilot.test",
                "to": ["d36_a@cloudpilot.test"],
                "username": "smtp_user",
                "password": "smtp_secret_password"
            }),
        ),
        (
            3,
            "discord",
            "D36 Discord",
            json!({ "webhook_url": format!("{}/api/webhooks/111/d36_disc", env.discord_mock.base_url()) }),
        ),
        (
            4,
            "custom_webhook",
            "D36 Webhook",
            json!({ "url": format!("{}/webhook", env.notif_webhook_mock.base_url()), "signing_secret": "whsec_d36_notif_secret_123" }),
        ),
    ] {
        let ch_body = json!({
            "name": name,
            "kind": kind,
            "enabled": true,
            "config": cfg_val,
        });
        let ch_conf = user_a_api
            .issue_confirmation(
                "notification_channel.create",
                vec![],
                canonical_params_digest_str(&ch_body)?,
            )
            .await?;
        let (st_ch, ch_res) = user_a_api
            .req(
                Method::POST,
                "/api/v1/notifications/channels",
                &[
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), ch_conf.as_str()),
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &format!("d36-ch-{idx}")),
                ],
                Some(ch_body),
            )
            .await?;
        anyhow::ensure!(
            st_ch == StatusCode::CREATED,
            "create channel {kind} failed {st_ch}: {ch_res}"
        );
        let ch_id = ch_res["id"].as_str().unwrap().to_string();

        let (st_sub, sub_res) = user_a_api
            .req(
                Method::POST,
                "/api/v1/notifications/rules",
                &[(IDEMPOTENCY_KEY_HEADER.as_str(), &format!("d36-sub-{idx}"))],
                Some(json!({
                    "channel_id": ch_id,
                    "categories": ["d36.*"],
                    "min_severity": "info",
                    "quiet_hours_start": qh_start,
                    "quiet_hours_end": qh_end,
                    "timezone": "UTC",
                    "urgent_bypass_quiet_hours": true,
                    "enabled": true,
                })),
            )
            .await?;
        anyhow::ensure!(
            st_sub == StatusCode::OK || st_sub == StatusCode::CREATED,
            "create sub {kind} failed {st_sub}: {sub_res}"
        );
    }

    let (st_tgs2, tgs2_res) = user_a_api
        .req(
            Method::POST,
            "/api/v1/notifications/rules",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-sub-tg-qh")],
            Some(json!({
                "channel_id": tg_ch_id,
                "categories": ["d36.*", "traffic.*", "countdown.*", "instance.*"],
                "min_severity": "info",
                "quiet_hours_start": qh_start,
                "quiet_hours_end": qh_end,
                "timezone": "UTC",
                "urgent_bypass_quiet_hours": true,
                "enabled": true,
            })),
        )
        .await?;
    anyhow::ensure!(
        st_tgs2 == StatusCode::OK || st_tgs2 == StatusCode::CREATED,
        "update tg sub failed {st_tgs2}: {tgs2_res}"
    );

    let d33_svc = &env.runtime.services.as_ref().unwrap().d33_deps.service;
    let user_a_uuid = cp_core::UserId(Uuid::parse_str(&user_a_id)?);
    let non_crit_ev = NotificationEventInput {
        event_id: Uuid::new_v4().to_string(),
        category: "d36.info_notice".to_string(),
        severity: cp_core::NotificationSeverity::Info,
        title: "Non-Critical D36".to_string(),
        summary: "Should defer during quiet hours".to_string(),
        tenant_user_id: Some(user_a_uuid),
        include_system_fault: false,
        resource: None,
        details: json!({ "note": "quiet-hours-check" }),
        action_url: None,
        max_attempts: 3,
    };
    let rep_nc = d33_svc.emit_notification_event(&non_crit_ev).await?;
    assert!(
        rep_nc.deferred_quiet_hours >= 4,
        "expected quiet-hours deferral: {rep_nc:?}"
    );

    let tg_before_crit = env.tg_mock.recorded_requests().len();
    let bark_before_crit = env.bark_mock.recorded_requests().len();
    let smtp_before_crit = env.smtp_mock.captured_emails().len();
    let discord_before_crit = env.discord_mock.recorded_requests().len();
    let webhook_before_crit = env.notif_webhook_mock.recorded_requests().len();

    let crit_ev = NotificationEventInput {
        event_id: Uuid::new_v4().to_string(),
        category: "d36.critical_alert".to_string(),
        severity: cp_core::NotificationSeverity::Critical,
        title: "Critical D36 Alert".to_string(),
        summary: "Urgent alert with secret password=leakme".to_string(),
        tenant_user_id: Some(user_a_uuid),
        include_system_fault: false,
        resource: None,
        details: json!({ "aws_secret_access_key": "SUPERSECRETKEY12345" }),
        action_url: None,
        max_attempts: 3,
    };
    let rep_crit = d33_svc.emit_notification_event(&crit_ev).await?;
    assert_eq!(
        rep_crit.enqueued_immediate, 5,
        "critical bypass must enqueue all 5 channels"
    );

    let (st_disp, disp_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/notifications/outbox/dispatch",
            &[],
            Some(json!({ "limit": 20 })),
        )
        .await?;
    anyhow::ensure!(
        st_disp == StatusCode::OK,
        "outbox dispatch failed {st_disp}: {disp_body}"
    );
    assert_eq!(
        disp_body["failed"].as_u64().unwrap_or(0),
        0,
        "outbox dispatch reported failures: {disp_body}"
    );
    assert_eq!(
        disp_body["suppressed"].as_u64().unwrap_or(0),
        0,
        "outbox dispatch reported suppressions: {disp_body}"
    );

    // AppRuntime runs a 1s background outbox worker (`event_orch.run_cycle`) that may
    // already deliver (or hold in `'sending'` mid-flight) some or all of the 5 critical
    // rows before `POST /api/v1/notifications/outbox/dispatch` claims them. Verify via
    // `/api/v1/notifications/history` and all 5 mock sinks that all 5 channels delivered
    // the critical alert cleanly with secrets redacted.
    let crit_deliveries = wait_for_event_deliveries(&mut user_a_api, &crit_ev.event_id, 5).await?;
    let crit_channels: std::collections::BTreeSet<&str> = crit_deliveries
        .iter()
        .filter_map(|item| item["channel_id"].as_str())
        .collect();
    assert_eq!(
        crit_channels.len(),
        5,
        "expected 5 distinct channel deliveries for critical event {}: {crit_deliveries:?}",
        crit_ev.event_id
    );
    for item in &crit_deliveries {
        assert_eq!(item["title"].as_str(), Some("Critical D36 Alert"));
        assert!(
            item["receipt_id"].as_str().is_some(),
            "missing receipt_id on critical delivery: {item}"
        );
    }

    let tg_reqs = env.tg_mock.recorded_requests();
    assert!(
        tg_reqs[tg_before_crit..].iter().any(|r| {
            let txt = String::from_utf8_lossy(&r.body_bytes);
            r.path.ends_with("/sendMessage")
                && r.status_returned == 200
                && txt.contains("Critical D36 Alert")
                && !txt.contains("leakme")
                && !txt.contains("SUPERSECRETKEY12345")
        }),
        "Telegram mock missing redacted Critical D36 Alert: {:?}",
        &tg_reqs[tg_before_crit..]
    );
    let bark_reqs = env.bark_mock.recorded_requests();
    assert!(
        bark_reqs[bark_before_crit..].iter().any(|r| {
            let txt = String::from_utf8_lossy(&r.body_bytes);
            r.path == "/push"
                && r.status_returned == 200
                && txt.contains("Critical D36 Alert")
                && !txt.contains("leakme")
                && !txt.contains("SUPERSECRETKEY12345")
        }),
        "Bark mock missing redacted Critical D36 Alert: {:?}",
        &bark_reqs[bark_before_crit..]
    );
    let smtp_emails = env.smtp_mock.captured_emails();
    assert!(
        smtp_emails[smtp_before_crit..].iter().any(|e| {
            e.subject.as_deref() == Some("Critical D36 Alert")
                && !e.raw_data.contains("leakme")
                && !e.raw_data.contains("SUPERSECRETKEY12345")
        }),
        "SMTP mock missing redacted Critical D36 Alert: {:?}",
        &smtp_emails[smtp_before_crit..]
    );
    let discord_reqs = env.discord_mock.recorded_requests();
    assert!(
        discord_reqs[discord_before_crit..].iter().any(|r| {
            let txt = String::from_utf8_lossy(&r.body_bytes);
            r.path.starts_with("/api/webhooks/")
                && r.method == "POST"
                && (r.status_returned == 200 || r.status_returned == 204)
                && txt.contains("Critical D36 Alert")
                && !txt.contains("leakme")
                && !txt.contains("SUPERSECRETKEY12345")
        }),
        "Discord mock missing redacted Critical D36 Alert: {:?}",
        &discord_reqs[discord_before_crit..]
    );
    let webhook_reqs = env.notif_webhook_mock.recorded_requests();
    assert!(
        webhook_reqs[webhook_before_crit..].iter().any(|r| {
            let txt = String::from_utf8_lossy(&r.body_bytes);
            r.path == "/webhook"
                && r.status_returned == 200
                && r.hmac_verified == Some(true)
                && txt.contains("Critical D36 Alert")
                && !txt.contains("leakme")
                && !txt.contains("SUPERSECRETKEY12345")
        }),
        "NotificationWebhook mock missing redacted Critical D36 Alert: {:?}",
        &webhook_reqs[webhook_before_crit..]
    );

    env.sim_clock.advance_minutes(20);
    let (st_disp2, disp2_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/notifications/outbox/dispatch",
            &[],
            Some(json!({ "limit": 20 })),
        )
        .await?;
    anyhow::ensure!(
        st_disp2 == StatusCode::OK,
        "post-quiet dispatch failed {st_disp2}: {disp2_body}"
    );
    assert_eq!(
        disp2_body["failed"].as_u64().unwrap_or(0),
        0,
        "post-quiet dispatch reported failures: {disp2_body}"
    );
    assert_eq!(
        disp2_body["suppressed"].as_u64().unwrap_or(0),
        0,
        "post-quiet dispatch reported suppressions: {disp2_body}"
    );
    let nc_deliveries = wait_for_event_deliveries(
        &mut user_a_api,
        &non_crit_ev.event_id,
        rep_nc.deferred_quiet_hours,
    )
    .await?;
    assert!(
        nc_deliveries.len() >= 4,
        "expected post-quiet delivery of deferred notifications: {nc_deliveries:?}"
    );

    let (st_tok, tok_body) = user_a_api
        .req(
            Method::POST,
            "/api/v1/api-tokens",
            &[],
            Some(json!({
                "name": "d36-sse-tok",
                "scopes": ["read"],
                "expires_at": (env.sim_clock.now_utc() + ChronoDuration::days(7)).to_rfc3339(),
            })),
        )
        .await?;
    anyhow::ensure!(
        st_tok == StatusCode::CREATED,
        "create api token failed {st_tok}: {tok_body}"
    );
    let tok_id = tok_body["token"]["id"].as_str().unwrap().to_string();
    let tok_secret = tok_body["plaintext_secret"].as_str().unwrap().to_string();

    let sse_a_client = ApiSession::with_bearer(env.base_url.clone(), tok_secret.clone())?;
    let sse_a_resp = sse_a_client.open_sse("/api/v1/events/stream", None).await?;
    assert_eq!(sse_a_resp.status(), StatusCode::OK);
    let mut sse_a = SseReader::new(sse_a_resp);

    let sse_b_resp = user_b_api.open_sse("/api/v1/events/stream", None).await?;
    assert_eq!(sse_b_resp.status(), StatusCode::OK);
    let mut sse_b = SseReader::new(sse_b_resp);

    let ping_a = sse_a.next_frame(Duration::from_secs(5)).await?.unwrap();
    assert_eq!(ping_a.event.as_deref(), Some("ping"));
    let ping_b = sse_b.next_frame(Duration::from_secs(5)).await?.unwrap();
    assert_eq!(ping_b.event.as_deref(), Some("ping"));

    let sse_pub = d33_svc.sse_publisher();
    let mode1_acc_uuid = cp_core::AccountId(Uuid::parse_str(&mode1_account_id)?);
    sse_pub.publish_instance_updated(
        Some(user_a_uuid),
        Some(mode1_acc_uuid),
        inst1_uuid.0,
        inst1_gen,
        "running",
        Some(new_ip.as_str()),
        &[],
    );

    let mut got_inst_a = false;
    for _ in 0..50 {
        if let Some(frame) = sse_a.next_frame(Duration::from_secs(5)).await? {
            if frame.event.as_deref() == Some("instance.updated")
                && frame.data["payload"]["instance_id"] == inst1_id
            {
                assert!(
                    frame.id.is_some(),
                    "SSE event must carry id for Last-Event-ID replay"
                );
                got_inst_a = true;
                break;
            }
        }
    }
    assert!(
        got_inst_a,
        "User A SSE stream must receive tenant instance.updated"
    );

    let user_b_uuid = cp_core::UserId(Uuid::parse_str(&user_b_id)?);
    let bob_inst_uuid = Uuid::parse_str(&bob_claimed_inst_id)?;
    sse_pub.publish_instance_updated(
        Some(user_b_uuid),
        Some(mode1_acc_uuid),
        bob_inst_uuid,
        1,
        "running",
        None,
        &[],
    );
    let mut got_inst_b = false;
    for _ in 0..50 {
        if let Some(frame_b) = sse_b.next_frame(Duration::from_secs(5)).await? {
            if frame_b.event.as_deref() == Some("instance.updated") {
                assert_ne!(
                    frame_b.data["payload"]["instance_id"], inst1_id,
                    "User B SSE stream must never receive User A instance event"
                );
                if frame_b.data["payload"]["instance_id"] == bob_claimed_inst_id {
                    got_inst_b = true;
                    break;
                }
            }
        }
    }
    assert!(
        got_inst_b,
        "User B SSE stream must receive User B instance.updated"
    );

    let (st_rev, rev_body) = user_a_api
        .req(
            Method::POST,
            &format!("/api/v1/api-tokens/{tok_id}/revoke"),
            &[],
            Some(json!({})),
        )
        .await?;
    anyhow::ensure!(
        st_rev == StatusCode::OK,
        "revoke api token failed {st_rev}: {rev_body}"
    );

    let mut saw_revoked = false;
    for _ in 0..50 {
        match sse_a.next_frame(Duration::from_secs(5)).await? {
            Some(f) if f.event.as_deref() == Some("session.revoked") => {
                saw_revoked = true;
                break;
            }
            Some(_) => continue,
            None => break,
        }
    }
    assert!(
        saw_revoked,
        "revoked API token SSE stream must emit session.revoked"
    );
    assert!(
        sse_a.next_frame(Duration::from_secs(5)).await?.is_none(),
        "SSE stream must terminate cleanly after session.revoked"
    );

    // ========================================================================
    // LOOP 5: Ownership Transfer (D31) Cascade + Immediate Old-Owner 404 +
    //         Global Search Isolation + /api/v1/overview Role Scoping + Cost/Budgets (D22)
    // ========================================================================
    let cur_day = NaiveDate::from_ymd_opt(
        env.sim_clock.now_utc().date_naive().year(),
        env.sim_clock.now_utc().date_naive().month(),
        1,
    )
    .unwrap();
    env.sim_aws.set_cost_mode(
        "123456789012",
        CostSimulatorMode::Available {
            rows: vec![CostQueryRow {
                period_start: cur_day,
                period_end: cur_day + ChronoDuration::days(1),
                service_name: "Amazon Lightsail".to_string(),
                amount: Some(cp_providers::cost::money_from_decimal_str(
                    "42.50",
                    cp_core::Currency::USD,
                )?),
                status: CostDataStatus::Available,
            }],
            forecast: Some(cp_providers::cost::money_from_decimal_str(
                "85.00",
                cp_core::Currency::USD,
            )?),
        },
    );
    env.sim_aws.set_credits_mode(
        "123456789012",
        CreditsSimulatorMode::Available(vec![cp_core::BillingCreditItem {
            credit_source_id: "cred-d36-1".to_string(),
            credit_name: "D36 AWS Credit".to_string(),
            balance_type: "credit".to_string(),
            remaining_amount: Some(cp_providers::cost::money_from_decimal_str(
                "80.00",
                cp_core::Currency::USD,
            )?),
            payer_account_id: cp_core::AwsAccountId("123456789012".to_string()),
            expires_at: Some(env.sim_clock.now_utc() + ChronoDuration::days(30)),
        }]),
    );
    env.sim_aws
        .set_budgets_mode("123456789012", BudgetsSimulatorMode::Empty);

    let (st_cr, cr_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/cost/refresh",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-cost-refresh")],
            Some(json!({})),
        )
        .await?;
    anyhow::ensure!(
        st_cr == StatusCode::OK || st_cr == StatusCode::ACCEPTED,
        "cost refresh failed {st_cr}: {cr_body}"
    );

    let budget_limit =
        cp_providers::cost::money_from_decimal_str("150.00", cp_core::Currency::USD)?;
    let (st_cb, cb_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/cost/budgets",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-cost-budget")],
            Some(json!({
                "name": "D36 Global Budget",
                "scope_type": "global",
                "limit_amount": budget_limit,
                "alert_percentages": [80, 100],
                "pause_create_on_exceeded": false,
            })),
        )
        .await?;
    anyhow::ensure!(
        st_cb == StatusCode::CREATED || st_cb == StatusCode::OK,
        "create budget failed {st_cb}: {cb_body}"
    );

    let (st_cs, cs_body) = admin_api
        .req(Method::GET, "/api/v1/cost/summary", &[], None)
        .await?;
    anyhow::ensure!(
        st_cs == StatusCode::OK,
        "cost summary failed {st_cs}: {cs_body}"
    );
    let (st_cc, cc_body) = admin_api
        .req(Method::GET, "/api/v1/cost/credits", &[], None)
        .await?;
    anyhow::ensure!(
        st_cc == StatusCode::OK,
        "cost credits failed {st_cc}: {cc_body}"
    );

    admin_api.reauth_password(admin_password).await?;
    let (st_prev, prev_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/ownership-transfers/preview",
            &[],
            Some(json!({
                "instance_ids": [inst1_id],
                "target_user_id": user_b_id,
                "mode": "in_place_retain",
            })),
        )
        .await?;
    anyhow::ensure!(
        st_prev == StatusCode::OK,
        "transfer preview failed {st_prev}: {prev_body}"
    );

    let tr_scope = canonical_ownership_transfer_scope(&[(inst1_uuid, inst1_gen)]);
    let tr_params = canonical_ownership_transfer_params(
        user_b_uuid,
        cp_core::OwnershipTransferMode::InPlaceRetain,
        None,
        Some("d36 handover"),
    );
    let tr_conf = admin_api
        .issue_confirmation(
            ACTION_OWNERSHIP_TRANSFER,
            tr_scope
                .iter()
                .map(|r| json!({ "resource_type": "instance", "resource_id": r.resource_id, "generation": r.generation }))
                .collect(),
            canonical_params_digest_str(&tr_params)?,
        )
        .await?;
    let (st_tr_exec, tr_exec_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/ownership-transfers",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), tr_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-transfer-1"),
            ],
            Some(json!({
                "instance_ids": [inst1_id],
                "target_user_id": user_b_id,
                "mode": "in_place_retain",
                "reason": "d36 handover",
            })),
        )
        .await?;
    anyhow::ensure!(
        st_tr_exec == StatusCode::OK,
        "transfer exec failed {st_tr_exec}: {tr_exec_body}"
    );

    let (st_old_404, _) = user_a_api
        .req(
            Method::GET,
            &format!("/api/v1/instances/{inst1_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(
        st_old_404,
        StatusCode::NOT_FOUND,
        "old owner must immediately receive 404"
    );

    let (st_new_200, _) = user_b_api
        .req(
            Method::GET,
            &format!("/api/v1/instances/{inst1_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(
        st_new_200,
        StatusCode::OK,
        "new owner must immediately receive 200"
    );

    let (st_sa, sa_body) = user_a_api
        .req(Method::GET, "/api/v1/search?q=d36-alpha", &[], None)
        .await?;
    assert_eq!(st_sa, StatusCode::OK);
    assert!(
        !sa_body["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == inst1_id),
        "old owner must have 0 search hits for transferred instance: {sa_body}"
    );

    let (st_sb, sb_body) = user_b_api
        .req(Method::GET, "/api/v1/search?q=d36-alpha", &[], None)
        .await?;
    assert_eq!(st_sb, StatusCode::OK);
    assert!(
        sb_body["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == inst1_id),
        "new owner must see transferred instance in global search: {sb_body}"
    );

    let (st_sadm, sadm_body) = admin_api
        .req(Method::GET, "/api/v1/search?q=d36_user_b", &[], None)
        .await?;
    assert_eq!(st_sadm, StatusCode::OK);
    assert!(
        sadm_body["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "user" && r["title"] == "d36_user_b"),
        "super_admin search must find users via D31 index: {sadm_body}"
    );

    let (st_ov_adm, ov_adm) = admin_api
        .req(Method::GET, "/api/v1/overview?scope=global", &[], None)
        .await?;
    assert_eq!(
        st_ov_adm,
        StatusCode::OK,
        "admin global overview failed: {ov_adm}"
    );
    assert_eq!(ov_adm["scope"], "global");

    let (st_ov_b_forb, _) = user_b_api
        .req(Method::GET, "/api/v1/overview?scope=global", &[], None)
        .await?;
    assert_eq!(
        st_ov_b_forb,
        StatusCode::FORBIDDEN,
        "member must get 403 on scope=global"
    );

    let (st_ov_ro_forb, _) = user_ro_api
        .req(Method::GET, "/api/v1/overview?scope=global", &[], None)
        .await?;
    assert_eq!(
        st_ov_ro_forb,
        StatusCode::FORBIDDEN,
        "readonly must get 403 on scope=global"
    );

    let (st_ov_b_pers, ov_b) = user_b_api
        .req(Method::GET, "/api/v1/overview?scope=personal", &[], None)
        .await?;
    assert_eq!(
        st_ov_b_pers,
        StatusCode::OK,
        "member personal overview failed: {ov_b}"
    );
    assert!(ov_b["instance_counts"]["total"].as_i64().unwrap_or(0) >= 2);

    // ========================================================================
    // LOOP 6: Backup/Verify/Restore + Maintenance Mode + Reconciliation (C09/D32) +
    //         Scheduled Tasks (D09) + Snapshot & Retention (D06)
    // ========================================================================
    let (st_sch, sch_body) = user_b_api
        .req(
            Method::POST,
            "/api/v1/schedules",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-sched-1")],
            Some(json!({
                "name": "d36-reboot-sched",
                "kind": "cron",
                "action": "reboot",
                "cron_expr": "0 * * * *",
                "timezone": "UTC",
                "target_instance_ids": [inst1_id],
                "enabled": true,
            })),
        )
        .await?;
    anyhow::ensure!(
        st_sch == StatusCode::CREATED,
        "create schedule failed {st_sch}: {sch_body}"
    );
    let sched_id = sch_body["id"].as_str().unwrap().to_string();

    let (st_sch_run, sch_run_body) = user_b_api
        .req(
            Method::POST,
            &format!("/api/v1/schedules/{sched_id}/run-now"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-sched-run-1")],
            Some(json!({})),
        )
        .await?;
    anyhow::ensure!(
        st_sch_run == StatusCode::ACCEPTED || st_sch_run == StatusCode::OK,
        "schedule run-now failed {st_sch_run}: {sch_run_body}"
    );
    env.drain_jobs().await?;

    let (st_snap, snap_body) = user_b_api
        .req(
            Method::POST,
            "/api/v1/snapshots",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-snap-1")],
            Some(json!({
                "instance_id": inst1_id,
                "name": "d36-manual-snap",
            })),
        )
        .await?;
    anyhow::ensure!(
        st_snap == StatusCode::ACCEPTED
            || st_snap == StatusCode::OK
            || st_snap == StatusCode::CREATED,
        "create snapshot failed {st_snap}: {snap_body}"
    );

    let (st_spol, spol_body) = user_b_api
        .req(
            Method::POST,
            "/api/v1/snapshot-policies",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-spol-1")],
            Some(json!({
                "instance_id": inst1_id,
                "cron_expr": "0 * * * *",
                "timezone": "UTC",
                "retain_count": 1,
                "retain_days": 7,
                "enabled": true,
            })),
        )
        .await?;
    anyhow::ensure!(
        st_spol == StatusCode::CREATED || st_spol == StatusCode::OK,
        "create snapshot policy failed {st_spol}: {spol_body}"
    );

    let spol_uuid = Uuid::parse_str(spol_body["id"].as_str().unwrap())?;
    let due_time = env.sim_clock.now_utc() - ChronoDuration::minutes(1);
    sqlx::query("UPDATE snapshot_policies SET next_run_at = $2 WHERE id = $1")
        .bind(spol_uuid)
        .bind(due_time)
        .execute(&env.admin_pool)
        .await?;
    sqlx::query(
        "INSERT INTO snapshots (
            tenant_user_id, cloud_account_id, region, source_instance_id, source_resource_generation,
            cloud_name, state, is_pre_destroy, retention_days, created_at
         ) VALUES ($1, $2, 'us-east-1', $3, $4, 'd36-expired-snap', 'available', false, 7, $5)",
    )
    .bind(user_b_uuid.0)
    .bind(Uuid::parse_str(&mode1_account_id)?)
    .bind(inst1_uuid.0)
    .bind(inst1_gen)
    .bind(env.sim_clock.now_utc() - ChronoDuration::days(10))
    .execute(&env.admin_pool)
    .await?;

    let (st_t_ret, t_ret_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/system/orchestration/tick",
            &[],
            Some(json!({
                "batch_limit": 20,
                "run_cost_sync": false,
            })),
        )
        .await?;
    anyhow::ensure!(
        st_t_ret == StatusCode::OK,
        "snapshot retention tick failed {st_t_ret}: {t_ret_body}"
    );
    let expired_deleted: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
        "SELECT deleted_at FROM snapshots WHERE cloud_name = 'd36-expired-snap'",
    )
    .fetch_one(&env.admin_pool)
    .await?;
    assert!(
        expired_deleted.is_some(),
        "D06 retention must prune expired snapshot"
    );

    env.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn d36_loop6_ops_backup_verify_restore_maintenance_reconciliation_e2e() -> anyhow::Result<()>
{
    // Start 40s behind Utc::now() so after +35s TOTP step advance, SimClock sits ~5s behind wall clock
    // (satisfying both C04 confirmation token expiry and C09's Utc::now() reauth freshness check).
    let env = D36Env::start(Utc::now() - ChronoDuration::seconds(40)).await?;
    let admin_username = "d36opsadmin";
    let admin_password = "AdminPass!2026#D36Ops";
    let mut admin_api = ApiSession::new(env.base_url.clone())?;

    let (st_bs, bs_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/auth/bootstrap",
            &[],
            Some(json!({
                "bootstrap_token": env.bootstrap_token,
                "username": admin_username,
                "email": "d36ops@cloudpilot.test",
                "password": admin_password,
                "display_name": "D36 Ops Admin",
                "timezone": "UTC"
            })),
        )
        .await?;
    anyhow::ensure!(
        st_bs == StatusCode::CREATED,
        "bootstrap failed {st_bs}: {bs_body}"
    );

    let (st_totp_setup, totp_setup) = admin_api
        .req(
            Method::POST,
            "/api/v1/auth/mfa/totp/setup",
            &[],
            Some(json!({})),
        )
        .await?;
    anyhow::ensure!(
        st_totp_setup == StatusCode::OK,
        "totp setup failed {st_totp_setup}: {totp_setup}"
    );
    let totp_secret = totp_setup["secret_base32"]
        .as_str()
        .or_else(|| totp_setup["secret"].as_str())
        .unwrap()
        .to_string();
    let setup_token = totp_setup["setup_token"].as_str().unwrap().to_string();
    let code1 = totp_code_at(&totp_secret, env.sim_clock.now_utc())?;
    let (st_tc, tc_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/auth/mfa/totp/confirm",
            &[],
            Some(json!({ "setup_token": setup_token, "code": code1 })),
        )
        .await?;
    anyhow::ensure!(
        st_tc == StatusCode::OK,
        "totp confirm failed {st_tc}: {tc_body}"
    );

    env.sim_clock.advance_seconds(35);
    let mut admin_api = ApiSession::new(env.base_url.clone())?;
    admin_api
        .login_password_and_optional_totp(
            admin_username,
            admin_password,
            Some(&totp_secret),
            env.sim_clock.now_utc(),
        )
        .await?;
    admin_api.reauth_password(admin_password).await?;

    // Onboard Mode 1 account + create a member user so backup archive captures real domain state
    let mode1_digest = canonical_request_digest(
        "account.create",
        None,
        &json!({
            "alias": "d36-ops-m1",
            "group_name": "ops",
            "tags": null,
            "credential": {
                "kind": "access_key",
                "label": "",
                "access_key_id": "AKIAEXAMPLE00000009",
                "role_arn": "",
                "source_credential_id": "",
                "session_name": "",
                "session_duration_seconds": 3600,
                "has_secret": true,
                "has_external_id": false,
            }
        }),
    )?;
    let mode1_conf = admin_api
        .issue_confirmation("account.create", vec![], mode1_digest)
        .await?;
    let (st_m1, m1_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/accounts",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), mode1_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-ops-m1"),
            ],
            Some(json!({
                "alias": "d36-ops-m1",
                "group_name": "ops",
                "credential": {
                    "kind": "access_key",
                    "access_key_id": "AKIAEXAMPLE00000009",
                    "secret_access_key": "SimSecretKey!2026Ops",
                }
            })),
        )
        .await?;
    anyhow::ensure!(
        st_m1 == StatusCode::CREATED,
        "ops account failed {st_m1}: {m1_body}"
    );
    let acc_id = m1_body["id"].as_str().unwrap().to_string();

    // Backup -> Verify -> Maintenance On -> 503 check -> Restore -> Maintenance Off -> Reconciliation
    let (st_bk, bk_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/system/backups",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-ops-backup-1")],
            Some(json!({ "backup_type": "manual" })),
        )
        .await?;
    anyhow::ensure!(
        st_bk == StatusCode::ACCEPTED || st_bk == StatusCode::CREATED || st_bk == StatusCode::OK,
        "create backup failed {st_bk}: {bk_body}"
    );
    let backup_id = bk_body["backup_id"].as_str().unwrap().to_string();

    let (st_bv, bv_body) = admin_api
        .req(
            Method::POST,
            &format!("/api/v1/system/backups/{backup_id}/verify"),
            &[],
            Some(json!({})),
        )
        .await?;
    anyhow::ensure!(
        st_bv == StatusCode::ACCEPTED || st_bv == StatusCode::OK,
        "verify backup failed {st_bv}: {bv_body}"
    );

    let maint_on_params = json!({ "enabled": true, "reason": "d36 restore drill" });
    let maint_on_conf = admin_api
        .issue_confirmation(
            "system.maintenance.set",
            vec![],
            canonical_params_digest_str(&maint_on_params)?,
        )
        .await?;
    let (st_mon, mon_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/system/maintenance",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), maint_on_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-ops-maint-on"),
            ],
            Some(maint_on_params),
        )
        .await?;
    anyhow::ensure!(
        st_mon == StatusCode::OK,
        "enable maintenance failed {st_mon}: {mon_body}"
    );

    // Normal instance create blocked with 503 MAINTENANCE_MODE during maintenance
    let (st_blocked, blocked_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/instances",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "d36-ops-blocked-maint")],
            Some(json!({
                "account_id": acc_id,
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "blocked-box",
                "alias_prefix": "blocked-box",
                "generate_new_key": true,
                "count": 1,
            })),
        )
        .await?;
    assert_eq!(
        st_blocked,
        StatusCode::SERVICE_UNAVAILABLE,
        "expected 503 during maintenance: {blocked_body}"
    );

    let restore_params = json!({
        "enable_maintenance_mode": true,
        "confirm_session_revocation": true,
        "freeze_uncertain_grants": false,
    });
    let restore_conf = admin_api
        .issue_confirmation(
            "system.backup.restore",
            vec![json!({
                "resource_type": "backup",
                "resource_id": backup_id,
                "generation": 1,
            })],
            canonical_params_digest_str(&restore_params)?,
        )
        .await?;
    let (st_rst, rst_body) = admin_api
        .req(
            Method::POST,
            &format!("/api/v1/system/backups/{backup_id}/restore"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), restore_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-ops-restore-1"),
            ],
            Some(restore_params),
        )
        .await?;
    anyhow::ensure!(
        st_rst == StatusCode::OK || st_rst == StatusCode::ACCEPTED,
        "restore backup failed {st_rst}: {rst_body}"
    );

    // Verify restored target PG17 database actually contains the restored cloud account!
    let dst_pool = env.pg_restore_dst.connect_admin().await?;
    let restored_alias: String =
        sqlx::query_scalar("SELECT alias FROM cloud_accounts WHERE id = $1")
            .bind(Uuid::parse_str(&acc_id)?)
            .fetch_one(&dst_pool)
            .await?;
    dst_pool.close().await;
    assert_eq!(restored_alias, "d36-ops-m1");

    let maint_off_params = json!({ "enabled": false, "reason": "d36 drill complete" });
    let maint_off_conf = admin_api
        .issue_confirmation(
            "system.maintenance.set",
            vec![],
            canonical_params_digest_str(&maint_off_params)?,
        )
        .await?;
    let (st_moff, moff_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/system/maintenance",
            &[
                (
                    X_CONFIRMATION_TOKEN_HEADER.as_str(),
                    maint_off_conf.as_str(),
                ),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-ops-maint-off"),
            ],
            Some(maint_off_params),
        )
        .await?;
    anyhow::ensure!(
        st_moff == StatusCode::OK,
        "disable maintenance failed {st_moff}: {moff_body}"
    );

    let rec_params = json!({
        "account_ids": Value::Null,
        "include_dns": true,
        "include_jobs": true,
        "reason": "d36 post-restore reconcile",
    });
    let rec_conf = admin_api
        .issue_confirmation(
            "system.reconciliation.run",
            vec![],
            canonical_params_digest_str(&rec_params)?,
        )
        .await?;
    let (st_rec, rec_body) = admin_api
        .req(
            Method::POST,
            "/api/v1/system/reconciliation/run",
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), rec_conf.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "d36-ops-reconcile-1"),
            ],
            Some(rec_params),
        )
        .await?;
    anyhow::ensure!(
        st_rec == StatusCode::ACCEPTED || st_rec == StatusCode::OK,
        "reconciliation run failed {st_rec}: {rec_body}"
    );

    let (st_rec_st, rec_st_body) = admin_api
        .req(Method::GET, "/api/v1/system/reconciliation", &[], None)
        .await?;
    anyhow::ensure!(
        st_rec_st == StatusCode::OK,
        "reconcile status failed {st_rec_st}: {rec_st_body}"
    );

    env.shutdown().await?;
    Ok(())
}

async fn wait_for_event_deliveries(
    api: &mut ApiSession,
    event_id: &str,
    expected_count: usize,
) -> anyhow::Result<Vec<Value>> {
    for _ in 0..5000 {
        let (st, body) = api
            .req(
                Method::GET,
                "/api/v1/notifications/history?limit=50",
                &[],
                None,
            )
            .await?;
        anyhow::ensure!(
            st == StatusCode::OK,
            "list notification history failed {st}: {body}"
        );
        let items = body["items"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing items in history response: {body}"))?;
        let matching: Vec<Value> = items
            .iter()
            .filter(|item| item["event_id"].as_str() == Some(event_id))
            .cloned()
            .collect();
        for item in &matching {
            let st_str = item["status"].as_str().unwrap_or("");
            if matches!(st_str, "failed" | "suppressed") {
                anyhow::bail!("notification delivery failed/suppressed for {event_id}: {item}");
            }
        }
        let settled: Vec<Value> = matching
            .into_iter()
            .filter(|item| matches!(item["status"].as_str(), Some("accepted" | "delivered")))
            .collect();
        if settled.len() >= expected_count {
            return Ok(settled);
        }
        tokio::task::yield_now().await;
    }
    anyhow::bail!(
        "timed out waiting for {expected_count} notification deliveries for event {event_id}"
    );
}
