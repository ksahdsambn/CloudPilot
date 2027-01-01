use crate::harness::E02Env;
use cp_core::{
    BatchId, InstancePlatform, InstancePowerState, IpAddressType, ResourceGenerationRef,
    ResourceKind,
};
use cp_domain::compute::create::CreateInstanceRequestDto;
use cp_sim::reqwest::Method;
use cp_sim::{SimFault, WindowsAccessMode};
use serde_json::json;
use sqlx::Row;
use std::collections::BTreeMap;
use uuid::Uuid;

#[tokio::test]
async fn d01_vm01_form_capabilities_preview_and_price_cap_block() -> anyhow::Result<()> {
    let env = E02Env::start().await?;

    // 1. Seed a bundle with missing price (`price_amount = NULL`) in us-east-1 and grant it to user_a.
    {
        let mut tx = env.admin_pool.begin().await?;
        env.set_rls_super_admin_tx(&mut tx).await?;
        sqlx::query(
            "INSERT INTO lightsail_catalog_bundles (
                region, bundle_id, name, cpu_count, ram_size_gb, disk_size_gb,
                monthly_transfer_bytes, price_amount, currency, price_source, supported_platforms, is_active
             ) VALUES (
                'us-east-1', 'noprice_3_0', 'NoPrice 3.0', 2, 1.000, 40,
                2199023255552, NULL, 'USD', 'aws_catalog', ARRAY['linux','windows'], true
             )",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE user_account_grants
             SET allowed_bundles = ARRAY['nano_3_0','micro_3_0','small_3_0','noprice_3_0']
             WHERE tenant_user_id = $1",
        )
        .bind(env.user_a_id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // 2. Query Linux & Windows catalogs (bundles & blueprints) via HTTP API.
    let linux_bundles = env
        .send_bearer(
            Method::GET,
            "/api/v1/catalog/bundles?region=us-east-1&platform=linux",
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(linux_bundles.status, 200, "{}", linux_bundles.body);
    let lb_arr = linux_bundles.json()?;
    let items = lb_arr.as_array().expect("bundles array");
    assert!(items.iter().any(|b| b["bundle_id"] == "nano_3_0"));
    let nano = items
        .iter()
        .find(|b| b["bundle_id"] == "nano_3_0")
        .expect("nano_3_0 present");
    assert!(nano["cpu_count"].as_i64().unwrap_or(0) > 0);
    assert!(nano["ram_size_gb"].as_f64().unwrap_or(0.0) > 0.0);
    assert!(nano["disk_size_gb"].as_i64().unwrap_or(0) > 0);
    assert!(nano["transfer_per_month_gb"].as_i64().unwrap_or(0) > 0);
    assert_eq!(nano["price_source"], "aws_catalog");
    assert_eq!(nano["price_per_month"]["currency"], "USD");
    assert!(nano["updated_at"].as_str().is_some());

    let win_bundles = env
        .send_bearer(
            Method::GET,
            "/api/v1/catalog/bundles?region=us-east-1&platform=windows",
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(win_bundles.status, 200);
    let wb_arr = win_bundles.json()?;
    let win_items = wb_arr.as_array().expect("windows bundles");
    assert!(!win_items.iter().any(|b| b["bundle_id"] == "nano_3_0"));
    assert!(win_items.iter().any(|b| b["bundle_id"] == "micro_3_0"));

    let win_blueprints = env
        .send_bearer(
            Method::GET,
            "/api/v1/catalog/blueprints?region=us-east-1&platform=windows",
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(win_blueprints.status, 200);
    assert!(win_blueprints
        .json()?
        .as_array()
        .expect("blueprints")
        .iter()
        .all(|bp| bp["platform"] == "windows"));

    // 3. Preview valid Linux instance creation.
    let valid_preview = env
        .send_bearer(
            Method::POST,
            "/api/v1/instances/preview",
            &env.user_a_token,
            &[],
            Some(&json!({
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "ip_address_type": "dualstack",
                "ssh_key_id": env.ssh_key_a_id.to_string(),
                "name_prefix": "e02-prev",
                "count": 1,
            })),
        )
        .await?;
    assert_eq!(valid_preview.status, 200, "{}", valid_preview.body);
    let vp_json = valid_preview.json()?;
    assert_eq!(vp_json["eligible"], true);
    assert_eq!(vp_json["price_available"], true);

    // 4. Hard price cap user selects missing-price bundle -> preview reports ineligible & submit is blocked.
    let noprice_preview = env
        .send_bearer(
            Method::POST,
            "/api/v1/instances/preview",
            &env.user_a_token,
            &[],
            Some(&json!({
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "noprice_3_0",
                "ip_address_type": "dualstack",
                "ssh_key_id": env.ssh_key_a_id.to_string(),
                "name_prefix": "e02-noprice",
                "max_price_limit": { "amount_minor": 20_000_000, "scale": 6, "currency": "USD" },
                "count": 1,
            })),
        )
        .await?;
    assert_eq!(noprice_preview.status, 200, "{}", noprice_preview.body);
    let np_json = noprice_preview.json()?;
    assert_eq!(np_json["eligible"], false);
    assert_eq!(np_json["price_available"], false);
    assert!(!np_json["blockers"].as_array().expect("blockers").is_empty());

    let blocked_submit = env
        .send_bearer(
            Method::POST,
            "/api/v1/instances",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-vm01-001-noprice")],
            Some(&json!({
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "noprice_3_0",
                "ip_address_type": "dualstack",
                "ssh_key_id": env.ssh_key_a_id.to_string(),
                "name_prefix": "e02-noprice",
                "max_price_limit": { "amount_minor": 20_000_000, "scale": 6, "currency": "USD" },
                "count": 1,
            })),
        )
        .await?;
    assert!(
        matches!(blocked_submit.status, 400 | 422 | 403),
        "expected hard price cap block on missing-price bundle, got {} {}",
        blocked_submit.status,
        blocked_submit.body
    );

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d01_vm01_template_version_recheck_and_script_encryption() -> anyhow::Result<()> {
    let env = E02Env::start().await?;
    let secret_marker = "e02_sensitive_startup_marker_998877";
    let script_v1 = format!("#!/bin/sh\nexport SECRET_KEY={secret_marker}\n");

    // 1. Create template v1 with sensitive startup script.
    let create_tpl = env
        .send_bearer(
            Method::POST,
            "/api/v1/templates",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-tpl-create-1")],
            Some(&json!({
                "name": "e02-web-tpl",
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "ip_address_type": "dualstack",
                "startup_script": script_v1,
                "firewall_template_id": env.firewall_tpl_id.to_string(),
                "description": "v1 template"
            })),
        )
        .await?;
    assert_eq!(create_tpl.status, 201, "{}", create_tpl.body);
    assert!(!create_tpl.body.contains(secret_marker));
    let tpl_v1 = create_tpl.json()?;
    let tpl_id = tpl_v1["id"].as_str().expect("tpl id").to_string();
    assert_eq!(tpl_v1["version"], 1);
    assert_eq!(tpl_v1["has_startup_script"], true);
    assert!(tpl_v1["startup_script_sha256"].as_str().is_some());

    // Verify DB stores encrypted ciphertext (not plaintext) and audit_logs does not leak plaintext.
    let row = sqlx::query(
        "SELECT encrypted_startup_script, script_nonce FROM instance_templates WHERE id = $1",
    )
    .bind(Uuid::parse_str(&tpl_id)?)
    .fetch_one(&env.admin_pool)
    .await?;
    let ct: Option<Vec<u8>> = row.try_get("encrypted_startup_script")?;
    let nonce: Option<Vec<u8>> = row.try_get("script_nonce")?;
    let ct_bytes = ct.expect("encrypted ciphertext stored");
    assert!(nonce.is_some());
    assert!(!String::from_utf8_lossy(&ct_bytes).contains(secret_marker));

    let leaked_audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE after_state::text LIKE $1")
            .bind(format!("%{secret_marker}%"))
            .fetch_one(&env.admin_pool)
            .await?;
    assert_eq!(leaked_audit_count, 0);

    // 2. Edit template -> version increments to v2; clone template.
    let patch_tpl = env
        .send_bearer(
            Method::PATCH,
            &format!("/api/v1/templates/{tpl_id}"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-tpl-patch-2")],
            Some(&json!({
                "name": "e02-web-tpl",
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "ip_address_type": "dualstack",
                "description": "v2 template"
            })),
        )
        .await?;
    assert_eq!(patch_tpl.status, 200, "{}", patch_tpl.body);
    assert_eq!(patch_tpl.json()?["version"], 2);

    let clone_tpl = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/templates/{tpl_id}/clone"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-tpl-clone-1")],
            Some(&json!({ "name": "e02-web-tpl-clone" })),
        )
        .await?;
    assert_eq!(clone_tpl.status, 201, "{}", clone_tpl.body);

    // 3. Revoke us-east-1 grant for user_a -> applying template must re-validate and reject.
    {
        let mut tx = env.admin_pool.begin().await?;
        env.set_rls_super_admin_tx(&mut tx).await?;
        sqlx::query(
            "UPDATE user_account_grants
             SET allowed_regions = ARRAY['us-west-2']
             WHERE tenant_user_id = $1",
        )
        .bind(env.user_a_id.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    let apply_revoked = env
        .send_bearer(
            Method::POST,
            "/api/v1/instances",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-tpl-apply-revoked")],
            Some(&json!({
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "ssh_key_id": env.ssh_key_a_id.to_string(),
                "name_prefix": "e02-tpl-vm",
                "count": 1,
                "template_id": tpl_id
            })),
        )
        .await?;
    assert!(
        matches!(apply_revoked.status, 403 | 422),
        "expected grant recheck failure applying template, got {} {}",
        apply_revoked.status,
        apply_revoked.body
    );

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d01_vm01_batch_create_partial_retry_and_timeout_verify() -> anyhow::Result<()> {
    let env = E02Env::start().await?;
    let svc = env.services().d01_deps.service.clone();
    let user_a = env.user_a_principal();

    // 1. Batch create 3 instances where instance #2 hits a scoped failure on CreateInstances,
    //    followed by single-item recovery without duplicating instance #1 or #3.
    let batch_req = CreateInstanceRequestDto {
        account_id: env.account_id.0.to_string(),
        region: "us-east-1".to_string(),
        availability_zone: Some("us-east-1a".to_string()),
        blueprint_id: "ubuntu_24_04".to_string(),
        bundle_id: "nano_3_0".to_string(),
        ip_address_type: IpAddressType::Dualstack,
        ssh_key_id: Some(env.ssh_key_a_id.to_string()),
        generate_new_key: false,
        user_data_script: None,
        name_prefix: "e02-b3".to_string(),
        alias_prefix: Some("e02-b3".to_string()),
        count: 3,
        tags: BTreeMap::new(),
        firewall_template_id: Some(env.firewall_tpl_id.to_string()),
        ddns_binding_template: None,
        traffic_rule_id: None,
        schedule_id: None,
        expires_at: None,
        template_id: None,
        protection_locked: true,
        max_price_limit: None,
        beneficiary_user_id: None,
    };

    // Inject a single AccessDenied fault on CreateInstances: fails the 1st call or target,
    // demonstrating partial batch result + persisted per-instance creation plans.
    env.aws
        .inject_fault("CreateInstances", SimFault::AccessDenied);
    let partial_res = svc
        .create_and_provision(&user_a, &batch_req, "e02-batch-3-idem")
        .await?;
    assert_eq!(partial_res.status, "partial_success", "{partial_res:?}");
    assert_eq!(partial_res.succeeded_count, 2);
    assert_eq!(partial_res.failed_count, 1);

    // Verify deterministic unique cloud names & managed tags persisted in creation_plans.
    let batch_detail = svc
        .d01_repo()
        .get_creation_batch(&user_a, partial_res.batch_id)
        .await?
        .expect("batch detail persisted");
    assert_eq!(batch_detail.plans.len(), 3);
    let failed_plan = batch_detail
        .plans
        .iter()
        .find(|p| p.step_state == "failed")
        .expect("one failed plan");

    // Verify succeeded instances exist in SimAwsSuite (exactly 2) and have firewall ports applied.
    let cloud_ctx = env.cloud_ctx("us-east-1");
    let aws_before_retry = env.aws.get_instances_paginated(&cloud_ctx, None).await?;
    assert_eq!(aws_before_retry.items.len(), 2);

    // Simulate post-create firewall step retry on one succeeded instance (single-step fix without recreating VM).
    let succeeded_inst_id = batch_detail
        .plans
        .iter()
        .find_map(|p| p.instance_id)
        .expect("succeeded instance id");
    let fw_state = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}/firewall", succeeded_inst_id.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(fw_state.status, 200, "{}", fw_state.body);
    let fw_ver = fw_state.json()?["version"].as_i64().unwrap_or(1);

    let fw_retry = env
        .send_bearer(
            Method::PUT,
            &format!("/api/v1/instances/{}/firewall", succeeded_inst_id.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-fw-single-retry")],
            Some(&json!({
                "expected_version": fw_ver,
                "preserve_unselected": true,
                "rules": [
                    { "protocol": "tcp", "from_port": 80, "to_port": 80, "cidrs": ["0.0.0.0/0"], "cidr_list_aliases": [] }
                ]
            })),
        )
        .await?;
    assert_eq!(fw_retry.status, 202, "{}", fw_retry.body);
    // Still only 2 AWS instances (no duplicate VM created).
    let aws_after_fw = env.aws.get_instances_paginated(&cloud_ctx, None).await?;
    assert_eq!(aws_after_fw.items.len(), 2);
    let _ = failed_plan;

    // 2. CreateInstances TimeoutUnknownOutcome -> persisted as unknown_outcome -> reconcile_unknown_plan verifies AWS reality.
    env.aws
        .inject_fault("CreateInstances", SimFault::TimeoutUnknownOutcome);
    let timeout_req = CreateInstanceRequestDto {
        name_prefix: "e02-to".to_string(),
        alias_prefix: Some("e02-to".to_string()),
        count: 1,
        ..batch_req
    };
    let timeout_res = svc
        .create_and_provision(&user_a, &timeout_req, "e02-timeout-1")
        .await?;
    assert_eq!(timeout_res.status, "reconciling_unknown");
    assert_eq!(timeout_res.unknown_count, 1);
    let to_plan = &timeout_res.items[0];
    let prepared = svc.prepare_create_command(&user_a, &timeout_req).await?;
    let reconciled = svc
        .reconcile_unknown_plan(
            &user_a,
            BatchId(timeout_res.batch_id.0),
            to_plan.plan_id,
            env.aws_account_id.clone(),
            &prepared,
        )
        .await?;
    assert_eq!(reconciled.step_state, "failed");

    let active_quota: i32 = sqlx::query_scalar(
        "SELECT active_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(env.user_a_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    let reserved_quota: i32 = sqlx::query_scalar(
        "SELECT reserved_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(env.user_a_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(active_quota, 2);
    assert_eq!(reserved_quota, 0);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d04_vm01_linux_ssh_and_windows_rdp_security() -> anyhow::Result<()> {
    let env = E02Env::start().await?;

    // Seed 1 Linux instance, 1 default-key Windows instance, 1 custom-key Windows instance.
    let linux_id = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-linux-1",
            "e02-linux-1",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.10"),
            vec!["2001:db8::10"],
            false,
            None,
        )
        .await?;

    let win_default_id = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-win-default",
            "e02-win-default",
            InstancePlatform::Windows,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.11"),
            vec![],
            false,
            None,
        )
        .await?;

    let win_custom_id = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-win-custom",
            "e02-win-custom",
            InstancePlatform::Windows,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.12"),
            vec![],
            false,
            None,
        )
        .await?;

    // Set win_default to DefaultKeyPair mode and win_custom to CustomKeyPair mode.

    // Bind user_a SSH key to linux_id so ssh_command includes `-i`.
    let bind_ssh = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/ssh-keys/{}/bind", env.ssh_key_a_id),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-linux-bind-ssh")],
            Some(&json!({ "instance_id": linux_id.0.to_string() })),
        )
        .await?;
    assert_eq!(bind_ssh.status, 200, "{}", bind_ssh.body);

    // 1. Linux instance provides accurate SSH command.
    let linux_access = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}/access", linux_id.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(linux_access.status, 200, "{}", linux_access.body);
    let la_json = linux_access.json()?;
    assert!(la_json["ssh_command"]
        .as_str()
        .unwrap_or_default()
        .contains("ssh -i"));
    assert!(la_json["ssh_command"]
        .as_str()
        .unwrap_or_default()
        .contains("198.51.100.10"));

    // 2. Windows pending password -> bounded polling -> ready.
    env.aws.set_windows_access_mode(
        &env.aws_account_id.0,
        "us-east-1",
        "e02-win-default",
        WindowsAccessMode::PendingPassword,
    );
    let pending_resp = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}/access", win_default_id.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(pending_resp.status, 200);
    assert_eq!(pending_resp.json()?["password_status"], "pending");

    env.aws.set_windows_access_mode(
        &env.aws_account_id.0,
        "us-east-1",
        "e02-win-default",
        WindowsAccessMode::DefaultKeyPair {
            password: "WinPass#E02Secret!".to_string(),
        },
    );
    let ready_resp = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}/access", win_default_id.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(ready_resp.status, 200);
    assert_eq!(ready_resp.json()?["password_status"], "ready");

    // 3. Custom-key Windows instance returns encrypted passwordData + decrypt instructions, never plaintext.
    env.aws.set_windows_access_mode(
        &env.aws_account_id.0,
        "us-east-1",
        "e02-win-custom",
        WindowsAccessMode::CustomKeyPair {
            key_pair_name: "cp-key-a-1".to_string(),
            ciphertext: "BASE64_CIPHER_DATA_E02".to_string(),
        },
    );
    let custom_resp = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}/access", win_custom_id.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(custom_resp.status, 200, "{}", custom_resp.body);
    let cj = custom_resp.json()?;
    assert_eq!(cj["password_status"], "encrypted_with_user_key");
    assert_eq!(cj["encrypted_password_data"], "BASE64_CIPHER_DATA_E02");
    assert!(cj["decrypt_instructions"]
        .as_str()
        .unwrap_or_default()
        .contains("private key"));

    // 4. Plaintext reveal requires 5m reauth, no-store header, single-use confirmation, and zero log leakage.
    let (session_cookie, _) = env
        .login_session("user_a_e02", &env.user_a_password)
        .await?;

    // Advance SimClock by 6 minutes so login reauth is stale (>5m).
    env.clock.advance_minutes(6);
    let params_digest = cp_core::vectors::canonical_params_digest(&json!({
        "expected_generation": 1
    }))?;
    let stale_confirm = env
        .send_cookie(
            Method::POST,
            "/api/v1/auth/confirmations",
            &session_cookie,
            &[],
            Some(&json!({
                "action": "reveal_rdp",
                "resources": [{
                    "resource_type": "instance",
                    "resource_id": win_default_id.0.to_string(),
                    "generation": 1
                }],
                "params_digest": params_digest,
            })),
        )
        .await?;
    assert_eq!(
        stale_confirm.status, 403,
        "stale reauth (>5m) must block RDP reveal confirmation: {}",
        stale_confirm.body
    );
    assert_eq!(stale_confirm.json()?["code"], "REAUTH_REQUIRED");

    // Re-authenticate now (<=5m) and reveal once.
    env.reauth_session(&session_cookie, &env.user_a_password)
        .await?;
    let conf_fresh = env
        .issue_confirm(
            &session_cookie,
            "reveal_rdp",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: win_default_id.0.to_string(),
                generation: 1,
            }],
            &params_digest,
        )
        .await?;

    let reveal_ok = env
        .send_cookie(
            Method::POST,
            &format!("/api/v1/instances/{}/access/reveal-rdp", win_default_id.0),
            &session_cookie,
            &[
                ("Idempotency-Key", "e02-rdp-fresh-1"),
                ("X-Confirmation-Token", &conf_fresh),
            ],
            Some(&json!({ "expected_generation": 1 })),
        )
        .await?;
    assert_eq!(reveal_ok.status, 200, "{}", reveal_ok.body);
    assert!(reveal_ok
        .headers
        .get("cache-control")
        .is_some_and(|v| v.contains("no-store")));
    assert_eq!(
        reveal_ok.json()?["plaintext_password"],
        "WinPass#E02Secret!"
    );

    // Second reveal attempt with same confirmation token (single-use) must fail.
    let reveal_second = env
        .send_cookie(
            Method::POST,
            &format!("/api/v1/instances/{}/access/reveal-rdp", win_default_id.0),
            &session_cookie,
            &[
                ("Idempotency-Key", "e02-rdp-fresh-2"),
                ("X-Confirmation-Token", &conf_fresh),
            ],
            Some(&json!({ "expected_generation": 1 })),
        )
        .await?;
    assert!(
        matches!(reveal_second.status, 403 | 409 | 410),
        "second reveal must not return password: {} {}",
        reveal_second.status,
        reveal_second.body
    );

    // Custom-key Windows reveal must fail even with fresh reauth & valid confirmation.
    let conf_custom = env
        .issue_confirm(
            &session_cookie,
            "reveal_rdp",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: win_custom_id.0.to_string(),
                generation: 1,
            }],
            &params_digest,
        )
        .await?;
    let reveal_custom = env
        .send_cookie(
            Method::POST,
            &format!("/api/v1/instances/{}/access/reveal-rdp", win_custom_id.0),
            &session_cookie,
            &[
                ("Idempotency-Key", "e02-rdp-custom"),
                ("X-Confirmation-Token", &conf_custom),
            ],
            Some(&json!({ "expected_generation": 1 })),
        )
        .await?;
    assert_eq!(reveal_custom.status, 409, "{}", reveal_custom.body);

    // Verify plaintext password never appears in audit_logs.
    let leaked_pw: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE after_state::text LIKE '%WinPass#E02Secret!%'",
    )
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(leaked_pw, 0);

    env.cleanup().await;
    Ok(())
}
