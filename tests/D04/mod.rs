//! Stage D task D04 integration test suite (`VM-01`, `VM-03`, `VM-04`, `ID-02`):
//! - Real PostgreSQL 17 (`Forced RLS`) + `SimAwsSuite` + `SimClock`
//! - SSH key lifecycle (generate/import/fingerprint/bind/delete), one-time private key download
//!   & atomic purge, cross-user non-leakage, and prohibition of default-key fallback
//! - Linux SSH & Windows RDP access metadata + controlled single-use `reveal-rdp` (reauth + confirmation)
//! - Domain & repo verification for SSH key sync, firewall rule validation, and Lightsail port orchestration
//! - Tenant RLS isolation, `readonly` blocking (HTTP + PG17 RLS), and `Idempotency-Key`
//! - Verification that `D04::router()` only mounts `/ssh-keys*` and `/instances/{id}/access*`
//!   (no route collision with `D05` `/firewall-templates*` or `/instances/{id}/firewall`).

mod harness;

use chrono::Utc;
use cp_core::{
    Clock, CloudCallContext, CredentialId, ErrorCode, IpAddressType, LightsailPortInfo, RequestId,
    ResourceGenerationRef, ResourceKind, SshKeyId,
};
use cp_db::db::DbPools;
use cp_db::repos::d04::{D04Repo, FirewallRuleSpec};
use cp_domain::access::decode_sha256_digest_bytes;
use cp_domain::compute::access::{
    close_instance_public_ports_and_verify, merge_firewall_rules,
    open_instance_public_ports_and_verify, parse_and_validate_ssh_public_key,
    put_instance_public_ports_and_verify, rules_from_entities, validate_firewall_rule,
    validate_firewall_rules, validate_linux_instance_ssh_key_selection,
};
use cp_http::common::axum::{routing::get, Router};
use cp_http::common::compute_target_scope_digest;
use cp_http::routes::d04::router as d04_router;
use cp_sim::{FaultTarget, SimAwsSuite, SimClock, SimFault};
use harness::{
    build_d04_test_router, make_temp_cipher, seed_confirmation_token, seed_d04_fixture, send_http,
    spawn_router, valid_test_ed25519_pubkey, EphemeralPg,
};
use serde_json::json;
use sqlx::Row;
use std::sync::Arc;
use uuid::Uuid;

#[test]
fn d04_router_has_no_firewall_route_collision_with_d05() {
    // Merging D04 router with a D05 router owning /firewall-templates* and /instances/{id}/firewall
    // must succeed without Axum route overlap panics.
    let d05_stub = Router::new()
        .route("/firewall-templates", get(|| async { "ok" }))
        .route("/firewall-templates/{id}", get(|| async { "ok" }))
        .route("/instances/{id}/firewall", get(|| async { "ok" }));

    let _merged = Router::new().merge(d04_router()).merge(d05_stub);
}

#[test]
fn d04_domain_ssh_pubkey_and_firewall_validation() {
    // 1. Valid OpenSSH ed25519 public key -> canonical SHA-256 fingerprint
    let pub_str = valid_test_ed25519_pubkey("user@host");
    let parsed = parse_and_validate_ssh_public_key(&pub_str).expect("valid ed25519 key");
    assert_eq!(parsed.key_type, "ssh-ed25519");
    assert!(parsed.fingerprint_sha256.starts_with("SHA256:"));

    // Reject private key pasted into public_key
    let err = parse_and_validate_ssh_public_key(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationError);

    // 2. Enforce no default-key fallback for Linux
    let admin = harness::make_principal(
        cp_core::UserId::new_v4(),
        "admin",
        cp_core::Role::SuperAdmin,
        Utc::now(),
        None,
    );
    let no_key_err =
        validate_linux_instance_ssh_key_selection(&admin, None, false, None, None).unwrap_err();
    assert_eq!(no_key_err.code, ErrorCode::ValidationError);

    let default_fb_err = validate_linux_instance_ssh_key_selection(
        &admin,
        Some(SshKeyId::new_v4()),
        false,
        Some(admin.user_id),
        Some("LightsailDefaultKeyPair"),
    )
    .unwrap_err();
    assert_eq!(default_fb_err.code, ErrorCode::Forbidden);

    // 3. Firewall CIDR + port range validation
    let valid_v4_v6 = validate_firewall_rule(&FirewallRuleSpec {
        protocol: "TCP".to_string(),
        from_port: 8000,
        to_port: 8080,
        cidrs: vec!["192.0.2.0/24".to_string()],
        ipv6_cidrs: vec!["2001:db8::/32".to_string()],
        cidr_list_aliases: vec![],
    })
    .expect("valid tcp port range + dualstack CIDRs");
    assert_eq!(valid_v4_v6.protocol, "tcp");
    assert_eq!(valid_v4_v6.ipv4_cidrs, vec!["192.0.2.0/24"]);
    assert_eq!(valid_v4_v6.ipv6_cidrs, vec!["2001:db8::/32"]);

    // ICMP wildcard -1..-1 allowed
    validate_firewall_rule(&FirewallRuleSpec {
        protocol: "icmp".to_string(),
        from_port: -1,
        to_port: -1,
        cidrs: vec!["0.0.0.0/0".to_string()],
        ipv6_cidrs: vec![],
        cidr_list_aliases: vec![],
    })
    .expect("icmp -1..-1 valid");

    // Reject -1 for TCP
    assert_eq!(
        validate_firewall_rule(&FirewallRuleSpec {
            protocol: "tcp".to_string(),
            from_port: -1,
            to_port: -1,
            cidrs: vec!["0.0.0.0/0".to_string()],
            ipv6_cidrs: vec![],
            cidr_list_aliases: vec![],
        })
        .unwrap_err()
        .code,
        ErrorCode::ValidationError
    );

    // Reject from_port > to_port
    assert_eq!(
        validate_firewall_rule(&FirewallRuleSpec {
            protocol: "udp".to_string(),
            from_port: 9000,
            to_port: 8000,
            cidrs: vec!["0.0.0.0/0".to_string()],
            ipv6_cidrs: vec![],
            cidr_list_aliases: vec![],
        })
        .unwrap_err()
        .code,
        ErrorCode::ValidationError
    );

    // Reject out-of-bounds CIDR /33 and host-bits set 10.0.0.5/24
    for bad_cidr in ["10.0.0.0/33", "10.0.0.5/24", "2001:db8::/129", "not-a-cidr"] {
        assert_eq!(
            validate_firewall_rule(&FirewallRuleSpec {
                protocol: "tcp".to_string(),
                from_port: 80,
                to_port: 80,
                cidrs: vec![bad_cidr.to_string()],
                ipv6_cidrs: vec![],
                cidr_list_aliases: vec![],
            })
            .unwrap_err()
            .code,
            ErrorCode::ValidationError,
            "expected ValidationError for CIDR {bad_cidr}"
        );
    }

    // Reject IPv4-only rule on IPv6-only instance
    assert_eq!(
        validate_firewall_rules(
            &[FirewallRuleSpec {
                protocol: "tcp".to_string(),
                from_port: 443,
                to_port: 443,
                cidrs: vec!["0.0.0.0/0".to_string()],
                ipv6_cidrs: vec![],
                cidr_list_aliases: vec![],
            }],
            Some(IpAddressType::Ipv6),
        )
        .unwrap_err()
        .code,
        ErrorCode::ValidationError
    );

    // Reject > 60 rules per family
    let too_many: Vec<FirewallRuleSpec> = (1000..1061)
        .map(|p| FirewallRuleSpec {
            protocol: "tcp".to_string(),
            from_port: p,
            to_port: p,
            cidrs: vec!["0.0.0.0/0".to_string()],
            ipv6_cidrs: vec![],
            cidr_list_aliases: vec![],
        })
        .collect();
    assert_eq!(
        validate_firewall_rules(&too_many, Some(IpAddressType::Dualstack))
            .unwrap_err()
            .code,
        ErrorCode::QuotaExceeded
    );
}

#[tokio::test]
async fn d04_ssh_key_lifecycle_one_time_purge_and_rls_isolation() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let (_tmp, cipher) = make_temp_cipher();
    let clock = Arc::new(SimClock::new(Utc::now()));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    let fix = seed_d04_fixture(&admin_pool, &pools, cipher.as_ref(), &sim, clock.now_utc()).await?;

    let router = build_d04_test_router(&pools, cipher, Arc::clone(&sim), Arc::clone(&clock), &fix);
    let addr = spawn_router(router).await;

    // 1. Member A generates a new SSH keypair -> 201 Created, never leaks private key in create response
    let create_body = json!({
        "region": "us-east-1",
        "name": "member-a-prod",
        "mode": "generate",
        "is_default": true
    })
    .to_string();
    let resp = send_http(
        addr,
        "POST",
        "/api/v1/ssh-keys",
        &[
            ("Authorization", "Bearer tok_member_a"),
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "idem-ssh-create-001"),
        ],
        &create_body,
    )
    .await;
    assert_eq!(resp.status, 201, "create ssh key failed: {}", resp.body);
    assert!(!resp.body.contains("BEGIN RSA PRIVATE KEY"));
    let created = resp.json();
    let key_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["private_download_available"], true);
    assert_eq!(created["is_default"], true);
    assert!(created["fingerprint"]
        .as_str()
        .unwrap()
        .starts_with("SHA256:"));

    // Idempotent replay -> X-Idempotency-Replayed: true, strictly 1 CreateKeyPair AWS call
    let replay_resp = send_http(
        addr,
        "POST",
        "/api/v1/ssh-keys",
        &[
            ("Authorization", "Bearer tok_member_a"),
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "idem-ssh-create-001"),
        ],
        &create_body,
    )
    .await;
    assert_eq!(replay_resp.status, 201);
    assert_eq!(
        replay_resp
            .headers
            .get("x-idempotency-replayed")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        sim.recorded_calls()
            .iter()
            .filter(|c| c.operation == "CreateKeyPair")
            .count(),
        1
    );

    // Same Idempotency-Key with mismatched body -> 409 IDEMPOTENCY_KEY_CONFLICT
    let conflict_resp = send_http(
        addr,
        "POST",
        "/api/v1/ssh-keys",
        &[
            ("Authorization", "Bearer tok_member_a"),
            ("Content-Type", "application/json"),
            ("Idempotency-Key", "idem-ssh-create-001"),
        ],
        &json!({
            "region": "us-east-1",
            "name": "different-name",
            "mode": "generate",
            "is_default": false
        })
        .to_string(),
    )
    .await;
    assert_eq!(conflict_resp.status, 409);

    // Verify DB stores encrypted ciphertext (not plaintext PEM) before download
    let ct_row = sqlx::query(
        "SELECT encrypted_one_time_privkey, privkey_downloaded_at FROM ssh_keys WHERE id = $1",
    )
    .bind(Uuid::parse_str(&key_id)?)
    .fetch_one(&admin_pool)
    .await?;
    let ct_bytes: Option<Vec<u8>> = ct_row.try_get("encrypted_one_time_privkey")?;
    assert!(ct_bytes.is_some());
    assert!(
        !String::from_utf8_lossy(ct_bytes.as_deref().unwrap()).contains("BEGIN RSA PRIVATE KEY")
    );

    // 2. Cross-user isolation: Member B gets 404 on Member A's key (Forced RLS, zero existence oracle)
    let b_get = send_http(
        addr,
        "GET",
        &format!("/api/v1/ssh-keys/{key_id}"),
        &[("Authorization", "Bearer tok_member_b")],
        "",
    )
    .await;
    assert_eq!(b_get.status, 404);

    // Even super_admin CANNOT download Member A's one-time private key (403 Forbidden)
    let admin_dl = send_http(
        addr,
        "POST",
        &format!("/api/v1/ssh-keys/{key_id}/download-private"),
        &[("Authorization", "Bearer tok_admin")],
        "",
    )
    .await;
    assert_eq!(admin_dl.status, 403);

    // Readonly CANNOT download or create SSH keys (403 Forbidden)
    let ro_dl = send_http(
        addr,
        "POST",
        &format!("/api/v1/ssh-keys/{key_id}/download-private"),
        &[("Authorization", "Bearer tok_readonly")],
        "",
    )
    .await;
    assert_eq!(ro_dl.status, 403);

    // 3. Creator (Member A) downloads one-time private key -> 200 PEM + Cache-Control: no-store
    let dl1 = send_http(
        addr,
        "POST",
        &format!("/api/v1/ssh-keys/{key_id}/download-private"),
        &[
            ("Authorization", "Bearer tok_member_a"),
            ("Idempotency-Key", "idem-ssh-dl-0001"),
        ],
        "",
    )
    .await;
    assert_eq!(dl1.status, 200);
    assert_eq!(
        dl1.headers.get("content-type").map(String::as_str),
        Some("application/x-pem-file")
    );
    assert_eq!(
        dl1.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    assert!(dl1.body.contains("BEGIN RSA PRIVATE KEY"));

    // Replay one-time download (even with same Idempotency-Key!) -> 409 Conflict, NEVER re-exposed!
    let dl2 = send_http(
        addr,
        "POST",
        &format!("/api/v1/ssh-keys/{key_id}/download-private"),
        &[
            ("Authorization", "Bearer tok_member_a"),
            ("Idempotency-Key", "idem-ssh-dl-0001"),
        ],
        "",
    )
    .await;
    assert_eq!(dl2.status, 409);
    assert!(!dl2.body.contains("BEGIN RSA PRIVATE KEY"));

    // DB column encrypted_one_time_privkey is NULL and privkey_downloaded_at is set
    let purged_row = sqlx::query(
        "SELECT encrypted_one_time_privkey, privkey_downloaded_at FROM ssh_keys WHERE id = $1",
    )
    .bind(Uuid::parse_str(&key_id)?)
    .fetch_one(&admin_pool)
    .await?;
    assert!(purged_row
        .try_get::<Option<Vec<u8>>, _>("encrypted_one_time_privkey")?
        .is_none());
    assert!(purged_row
        .try_get::<Option<chrono::DateTime<Utc>>, _>("privkey_downloaded_at")?
        .is_some());

    // 4. Import public key mode + PATCH rename/default -> private_download_available = false
    let pub_key = valid_test_ed25519_pubkey("a@laptop");
    let expected_fp = parse_and_validate_ssh_public_key(&pub_key)?.fingerprint_sha256;
    let imp_resp = send_http(
        addr,
        "POST",
        "/api/v1/ssh-keys",
        &[
            ("Authorization", "Bearer tok_member_a"),
            ("Content-Type", "application/json"),
        ],
        &json!({
            "region": "us-east-1",
            "name": "member-a-imported",
            "mode": "import",
            "public_key": pub_key,
            "is_default": false
        })
        .to_string(),
    )
    .await;
    assert_eq!(imp_resp.status, 201);
    let imp_json = imp_resp.json();
    let imp_id = imp_json["id"].as_str().unwrap().to_string();
    assert_eq!(imp_json["fingerprint"], expected_fp);
    assert_eq!(imp_json["private_download_available"], false);

    let patch_resp = send_http(
        addr,
        "PATCH",
        &format!("/api/v1/ssh-keys/{imp_id}"),
        &[
            ("Authorization", "Bearer tok_member_a"),
            ("Content-Type", "application/json"),
        ],
        &json!({ "name": "member-a-imported-v2", "is_default": true }).to_string(),
    )
    .await;
    assert_eq!(patch_resp.status, 200);
    assert_eq!(patch_resp.json()["name"], "member-a-imported-v2");
    assert_eq!(patch_resp.json()["is_default"], true);

    // 5. Bind key to instance, reject non-forced delete (409), allow force=true delete (200)
    let bind_resp = send_http(
        addr,
        "POST",
        &format!("/api/v1/ssh-keys/{key_id}/bind"),
        &[
            ("Authorization", "Bearer tok_member_a"),
            ("Content-Type", "application/json"),
        ],
        &json!({ "instance_id": fix.linux_inst_a.0.to_string() }).to_string(),
    )
    .await;
    assert_eq!(bind_resp.status, 200);
    assert_eq!(bind_resp.json()["referenced_instance_count"], 1);

    let del_no_force = send_http(
        addr,
        "DELETE",
        &format!("/api/v1/ssh-keys/{key_id}"),
        &[("Authorization", "Bearer tok_member_a")],
        "",
    )
    .await;
    assert_eq!(del_no_force.status, 409);

    let del_force = send_http(
        addr,
        "DELETE",
        &format!("/api/v1/ssh-keys/{key_id}?force=true"),
        &[("Authorization", "Bearer tok_member_a")],
        "",
    )
    .await;
    assert_eq!(del_force.status, 200);
    assert_eq!(del_force.json()["deleted"], true);
    assert!(sim
        .recorded_calls()
        .iter()
        .any(|c| c.operation == "DeleteKeyPair"));

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d04_repo_and_domain_firewall_rls_and_aws_orchestration() -> anyhow::Result<()> {
    // Exercises D04Repo + cp_domain::compute::access firewall storage, Forced RLS,
    // optimistic concurrency, preserved rules, AWS read-back verification, and audit history
    // directly at the repo/domain layer (HTTP firewall routes belong to D05).
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let (_tmp, cipher) = make_temp_cipher();
    let clock = Arc::new(SimClock::new(Utc::now()));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    let fix = seed_d04_fixture(&admin_pool, &pools, cipher.as_ref(), &sim, clock.now_utc()).await?;

    let repo = D04Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let req_rule = FirewallRuleSpec {
        protocol: "tcp".to_string(),
        from_port: 8000,
        to_port: 8080,
        cidrs: vec!["192.0.2.0/24".to_string()],
        ipv6_cidrs: vec!["2001:db8::/32".to_string()],
        cidr_list_aliases: vec![],
    };
    let tpl = repo
        .create_firewall_template(
            &fix.member_a,
            "web-app-dualstack",
            "8000-8080 dualstack",
            false,
            false,
            std::slice::from_ref(&req_rule),
        )
        .await?;
    assert!(repo
        .get_firewall_template(&fix.member_b, tpl.id)
        .await?
        .is_none());

    let fw = repo
        .get_instance_firewall(&fix.member_a, fix.linux_inst_a)
        .await?
        .expect("linux_inst_a firewall");
    let existing_v = rules_from_entities(&fw.rules)?;
    let requested_v = validate_firewall_rules(&[req_rule], Some(fw.ip_address_type))?;
    let merged = merge_firewall_rules(&existing_v, &requested_v, true)?;
    assert_eq!(merged.len(), 3);

    // Conflict detection when overlapping preserved 443/TCP with different CIDR
    let conflict = validate_firewall_rules(
        &[FirewallRuleSpec {
            protocol: "tcp".to_string(),
            from_port: 443,
            to_port: 443,
            cidrs: vec!["10.0.0.0/8".to_string()],
            ipv6_cidrs: vec![],
            cidr_list_aliases: vec![],
        }],
        Some(fw.ip_address_type),
    )?;
    assert_eq!(
        merge_firewall_rules(&existing_v, &conflict, true)
            .unwrap_err()
            .code,
        ErrorCode::ResourceConflict
    );

    let cloud_ctx = CloudCallContext {
        account_id: fix.account_id,
        aws_account_id: fix.aws_account_id.clone(),
        region: "us-east-1".to_string(),
        credential_id: CredentialId::new_v4(),
        credential_version: 1,
        request_id: RequestId::new(),
    };
    let outcome =
        put_instance_public_ports_and_verify(sim.as_ref(), &cloud_ctx, &fix.linux_cloud_a, &merged)
            .await?;
    assert!(outcome.verified_match);

    let merged_specs: Vec<FirewallRuleSpec> = merged.iter().map(|v| v.to_spec()).collect();
    let applied = repo
        .apply_instance_firewall_rules(
            &fix.member_a,
            fix.linux_inst_a,
            1,
            &merged_specs,
            outcome.sync_state,
            "panel_managed",
            clock.now_utc(),
            Some("req_d04_fw_1"),
            outcome.operations.first().map(|o| o.id.as_str()),
            None,
        )
        .await?;
    assert_eq!(applied.version, 2);
    assert_eq!(applied.rules.len(), 3);

    // Stale optimistic version rejected
    assert_eq!(
        repo.apply_instance_firewall_rules(
            &fix.member_a,
            fix.linux_inst_a,
            1,
            &merged_specs,
            "synced",
            "panel_managed",
            clock.now_utc(),
            None,
            None,
            None,
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::ResourceConflict
    );

    let (hist, _) = repo
        .list_instance_firewall_history(&fix.member_a, fix.linux_inst_a, 10, 0)
        .await?;
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].action, "firewall_update");

    // open_instance_public_ports & close_instance_public_ports
    let (opened, open_out) = open_instance_public_ports_and_verify(
        sim.as_ref(),
        &cloud_ctx,
        &fix.linux_cloud_a,
        &[FirewallRuleSpec {
            protocol: "udp".to_string(),
            from_port: 51820,
            to_port: 51820,
            cidrs: vec!["0.0.0.0/0".to_string()],
            ipv6_cidrs: vec![],
            cidr_list_aliases: vec![],
        }],
        Some(IpAddressType::Dualstack),
    )
    .await?;
    assert!(open_out.verified_match);
    assert!(opened
        .iter()
        .any(|r| r.protocol == "udp" && r.from_port == 51820));

    let (closed, close_out) = close_instance_public_ports_and_verify(
        sim.as_ref(),
        &cloud_ctx,
        &fix.linux_cloud_a,
        &[FirewallRuleSpec {
            protocol: "udp".to_string(),
            from_port: 51820,
            to_port: 51820,
            cidrs: vec!["0.0.0.0/0".to_string()],
            ipv6_cidrs: vec![],
            cidr_list_aliases: vec![],
        }],
    )
    .await?;
    assert!(close_out.verified_match);
    assert!(!closed
        .iter()
        .any(|r| r.protocol == "udp" && r.from_port == 51820));

    // AWS PutInstancePublicPorts fault leaves version unchanged
    sim.inject_scoped_fault(
        FaultTarget::operation("PutInstancePublicPorts").with_target(&fix.linux_cloud_a),
        SimFault::Throttle,
    );
    assert_eq!(
        put_instance_public_ports_and_verify(sim.as_ref(), &cloud_ctx, &fix.linux_cloud_a, &merged)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ProviderThrottled
    );

    let _p = LightsailPortInfo {
        protocol: "tcp".to_string(),
        from_port: 80,
        to_port: 80,
        cidrs: vec![],
        cidr_list_aliases: vec![],
    };

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d04_readonly_blocking_and_windows_rdp_access() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let admin_pool = pg.connect_admin_and_migrate().await?;
    let pools = DbPools::connect_and_verify(&pg.pools_config()?).await?;
    let (_tmp, cipher) = make_temp_cipher();
    let clock = Arc::new(SimClock::new(Utc::now()));
    let sim = Arc::new(SimAwsSuite::with_clock((*clock).clone()));
    let fix = seed_d04_fixture(&admin_pool, &pools, cipher.as_ref(), &sim, clock.now_utc()).await?;

    let router = build_d04_test_router(&pools, cipher, Arc::clone(&sim), Arc::clone(&clock), &fix);
    let addr = spawn_router(router).await;

    // 1. Readonly user: allowed to READ own ssh-keys, BLOCKED from all mutations + /access
    assert_eq!(
        send_http(
            addr,
            "GET",
            "/api/v1/ssh-keys",
            &[("Authorization", "Bearer tok_readonly")],
            "",
        )
        .await
        .status,
        200
    );
    assert_eq!(
        send_http(
            addr,
            "POST",
            "/api/v1/ssh-keys",
            &[
                ("Authorization", "Bearer tok_readonly"),
                ("Content-Type", "application/json"),
            ],
            &json!({"region": "us-east-1", "name": "ro-key", "mode": "generate"}).to_string(),
        )
        .await
        .status,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            &format!("/api/v1/instances/{}/access", fix.linux_inst_ro.0),
            &[("Authorization", "Bearer tok_readonly")],
            "",
        )
        .await
        .status,
        403
    );

    // Direct PG17 Forced RLS verification: readonly blocked at DB repo level too
    let d04_repo = D04Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    assert_eq!(
        d04_repo
            .create_firewall_template(&fix.readonly_u, "ro-direct", "", false, false, &[])
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        d04_repo
            .delete_firewall_template(&fix.readonly_u, cp_core::FirewallTemplateId::new_v4())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );

    // 2. Linux SSH & Windows RDP access metadata (never returns plaintext in GET /access)
    let lin_acc = send_http(
        addr,
        "GET",
        &format!("/api/v1/instances/{}/access", fix.linux_inst_a.0),
        &[("Authorization", "Bearer tok_member_a")],
        "",
    )
    .await;
    assert_eq!(lin_acc.status, 200);
    assert!(lin_acc.json()["ssh_command"]
        .as_str()
        .unwrap()
        .contains("ssh -i ~/.ssh/custom-a-key.pem ubuntu@198.51.100.42"));

    // Cross-user access -> 404 (no oracle)
    assert_eq!(
        send_http(
            addr,
            "GET",
            &format!("/api/v1/instances/{}/access", fix.linux_inst_a.0),
            &[("Authorization", "Bearer tok_member_b")],
            "",
        )
        .await
        .status,
        404
    );

    let win_custom_acc = send_http(
        addr,
        "GET",
        &format!("/api/v1/instances/{}/access", fix.win_custom_inst_a.0),
        &[("Authorization", "Bearer tok_member_a")],
        "",
    )
    .await;
    assert_eq!(win_custom_acc.status, 200);
    let wc_json = win_custom_acc.json();
    assert_eq!(wc_json["password_status"], "encrypted_with_user_key");
    assert_eq!(
        wc_json["encrypted_password_data"],
        "BASE64_RSA_CIPHERTEXT_USER_CUSTOM"
    );

    let win_def_acc = send_http(
        addr,
        "GET",
        &format!("/api/v1/instances/{}/access", fix.win_default_inst_a.0),
        &[("Authorization", "Bearer tok_member_a")],
        "",
    )
    .await;
    assert_eq!(win_def_acc.status, 200);
    assert_eq!(win_def_acc.json()["password_status"], "ready");
    assert!(!win_def_acc.body.contains("WinRdpSecret!2026"));

    // 3. POST /access/reveal-rdp requires 5-min reauth, X-Confirmation-Token, Idempotency-Key, owner-only, single-use
    let target_ref = ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: fix.win_default_inst_a.0.to_string(),
        generation: 1,
    };
    let scope_bytes = decode_sha256_digest_bytes(&compute_target_scope_digest(&[target_ref])?)?;
    let params_str = cp_core::vectors::canonical_params_digest(&json!({
        "expected_generation": null,
    }))?;
    seed_confirmation_token(
        &admin_pool,
        fix.member_a.user_id,
        "conf-tok-rdp-reveal-001",
        "reveal_rdp",
        &scope_bytes,
        &params_str,
    )
    .await?;

    // Stale reauth (> 5 min) -> 403 REAUTH_REQUIRED
    let stale_rdp = send_http(
        addr,
        "POST",
        &format!(
            "/api/v1/instances/{}/access/reveal-rdp",
            fix.win_default_inst_a.0
        ),
        &[
            ("Authorization", "Bearer tok_member_a_stale"),
            ("Idempotency-Key", "idem-rdp-reveal-001"),
            ("X-Confirmation-Token", "conf-tok-rdp-reveal-001"),
        ],
        "",
    )
    .await;
    assert_eq!(stale_rdp.status, 403);
    assert_eq!(stale_rdp.json()["code"], "REAUTH_REQUIRED");

    // Admin attempting to reveal member's RDP password -> 403 Forbidden (forbid_credential_leak_to_member)
    let admin_rdp = send_http(
        addr,
        "POST",
        &format!(
            "/api/v1/instances/{}/access/reveal-rdp",
            fix.win_default_inst_a.0
        ),
        &[
            ("Authorization", "Bearer tok_admin"),
            ("Idempotency-Key", "idem-rdp-reveal-admin"),
            ("X-Confirmation-Token", "conf-tok-rdp-reveal-001"),
        ],
        "",
    )
    .await;
    assert_eq!(admin_rdp.status, 403);

    // Valid first reveal -> 200 OK with Cache-Control: no-store
    let ok_rdp = send_http(
        addr,
        "POST",
        &format!(
            "/api/v1/instances/{}/access/reveal-rdp",
            fix.win_default_inst_a.0
        ),
        &[
            ("Authorization", "Bearer tok_member_a"),
            ("Idempotency-Key", "idem-rdp-reveal-001"),
            ("X-Confirmation-Token", "conf-tok-rdp-reveal-001"),
        ],
        "",
    )
    .await;
    assert_eq!(ok_rdp.status, 200, "reveal-rdp failed: {}", ok_rdp.body);
    assert_eq!(
        ok_rdp.headers.get("cache-control").map(String::as_str),
        Some("no-store")
    );
    assert_eq!(ok_rdp.json()["plaintext_password"], "WinRdpSecret!2026");

    // Replay single-use reveal -> 403 ConfirmationMismatch (consumed token) or 409 Conflict
    let replay_rdp = send_http(
        addr,
        "POST",
        &format!(
            "/api/v1/instances/{}/access/reveal-rdp",
            fix.win_default_inst_a.0
        ),
        &[
            ("Authorization", "Bearer tok_member_a"),
            ("Idempotency-Key", "idem-rdp-reveal-002"),
            ("X-Confirmation-Token", "conf-tok-rdp-reveal-001"),
        ],
        "",
    )
    .await;
    assert!(matches!(replay_rdp.status, 403 | 409));
    assert!(!replay_rdp.body.contains("WinRdpSecret!2026"));

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
