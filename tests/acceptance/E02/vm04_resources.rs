use crate::harness::E02Env;
use cp_core::{
    InstancePlatform, InstancePowerState, IpAddressType, RequestId, ResourceGenerationRef,
    ResourceKind,
};
use cp_domain::authz::PrincipalAuthzState;
use cp_domain::compute::network::CreateDiskInput;
use cp_domain::compute::snapshots::CreateInstanceSnapshotInput;
use cp_sim::reqwest::Method;
use cp_sim::SimFault;
use serde_json::json;
use sqlx::Row;
use std::collections::BTreeMap;
use uuid::Uuid;

#[tokio::test]
async fn d04_vm04_ssh_keys_one_time_and_no_default_fallback() -> anyhow::Result<()> {
    let env = E02Env::start().await?;

    // 1. User A generates a new SSH key -> one-time private key download succeeds once, second fails.
    let gen_resp = env
        .send_bearer(
            Method::POST,
            "/api/v1/ssh-keys",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-ssh-gen-1")],
            Some(&json!({
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "name": "e02-gen-key-a",
                "mode": "generate",
                "is_default": false
            })),
        )
        .await?;
    assert_eq!(gen_resp.status, 201, "{}", gen_resp.body);
    let key_id = gen_resp.json()?["id"]
        .as_str()
        .expect("ssh key id")
        .to_string();

    let dl1 = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/ssh-keys/{key_id}/download-private"),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(dl1.status, 200, "{}", dl1.body);
    assert!(
        dl1.body.contains("PRIVATE KEY"),
        "expected PEM private key, got: {}",
        dl1.body
    );

    // Second download of private key must fail (one-time only).
    let dl2 = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/ssh-keys/{key_id}/download-private"),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert!(
        matches!(dl2.status, 404 | 409 | 410),
        "second private key download must fail: {} {}",
        dl2.status,
        dl2.body
    );

    // Check DB: encrypted private key was purged after one-time download; public_key & fingerprint remain.
    let row = sqlx::query(
        "SELECT public_key, fingerprint, encrypted_one_time_privkey FROM ssh_keys WHERE id = $1",
    )
    .bind(Uuid::parse_str(&key_id)?)
    .fetch_one(&env.admin_pool)
    .await?;
    let pub_key: String = row.try_get("public_key")?;
    let fp: String = row.try_get("fingerprint")?;
    let priv_ct: Option<Vec<u8>> = row.try_get("encrypted_one_time_privkey")?;
    assert!(!pub_key.is_empty());
    assert!(!fp.is_empty());
    assert!(priv_ct.is_none());

    // 2. User B cannot read, download, or bind User A's SSH key.
    let b_get = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/ssh-keys/{key_id}"),
            &env.user_b_token,
            &[],
            None,
        )
        .await?;
    assert!(matches!(b_get.status, 403 | 404), "{}", b_get.body);

    let b_dl = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/ssh-keys/{key_id}/download-private"),
            &env.user_b_token,
            &[],
            None,
        )
        .await?;
    assert!(matches!(b_dl.status, 403 | 404), "{}", b_dl.body);

    let inst_b = env
        .seed_instance(
            env.user_b_id,
            "us-east-1",
            "e02-ssh-b-vm",
            "ssh-b-vm",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.51"),
            vec![],
            false,
            None,
        )
        .await?;

    let b_bind = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/ssh-keys/{key_id}/bind"),
            &env.user_b_token,
            &[("Idempotency-Key", "e02-ssh-b-bind")],
            Some(&json!({ "instance_id": inst_b.0.to_string() })),
        )
        .await?;
    assert!(matches!(b_bind.status, 403 | 404), "{}", b_bind.body);

    // 3. Linux instance creation omitting ssh_key_id and generate_new_key=false MUST reject (no fallback to default shared key).
    let no_key_create = env
        .send_bearer(
            Method::POST,
            "/api/v1/instances",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-linux-nokey")],
            Some(&json!({
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "ip_address_type": "dualstack",
                "generate_new_key": false,
                "name_prefix": "e02-nokey",
                "count": 1
            })),
        )
        .await?;
    assert!(
        matches!(no_key_create.status, 400 | 422),
        "Linux creation without explicit SSH key must be rejected, got {} {}",
        no_key_create.status,
        no_key_create.body
    );

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d05_vm04_firewall_rules_conflict_and_readback() -> anyhow::Result<()> {
    let env = E02Env::start().await?;

    let inst_id = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-fw-vm",
            "fw-vm",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.60"),
            vec!["2001:db8::60"],
            false,
            None,
        )
        .await?;

    // Check firewall templates expose ID-02/VM-04 host private network boundary notice & template.
    let tpl_page = env
        .send_bearer(
            Method::GET,
            "/api/v1/firewall-templates",
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(tpl_page.status, 200, "{}", tpl_page.body);
    let tpj = tpl_page.json()?;
    assert!(!tpj["private_network_notice"]
        .as_str()
        .unwrap_or_default()
        .is_empty());
    assert!(tpj["host_private_network_template"].is_object());

    // 1. Apply initial rules: 22/TCP + 443/TCP (IPv4 + IPv6 CIDR).
    let get0 = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}/firewall", inst_id.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(get0.status, 200, "{}", get0.body);
    let ver0 = get0.json()?["version"].as_i64().unwrap_or(0);

    let put1 = env
        .send_bearer(
            Method::PUT,
            &format!("/api/v1/instances/{}/firewall", inst_id.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-fw-put-1")],
            Some(&json!({
                "expected_version": ver0,
                "preserve_unselected": false,
                "rules": [
                    { "protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["198.51.100.0/24"], "cidr_list_aliases": [] },
                    { "protocol": "tcp", "from_port": 443, "to_port": 443, "cidrs": ["0.0.0.0/0", "::/0"], "cidr_list_aliases": [] }
                ]
            })),
        )
        .await?;
    assert_eq!(put1.status, 202, "{}", put1.body);
    let p1j = put1.json()?;
    let ver1 = p1j["version"].as_i64().unwrap();

    // 2. Apply partial update with UDP port range + IPv6 CIDR while preserve_unselected=true -> 443/TCP & 22/TCP preserved.
    let put2 = env
        .send_bearer(
            Method::PUT,
            &format!("/api/v1/instances/{}/firewall", inst_id.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-fw-put-2")],
            Some(&json!({
                "expected_version": ver1,
                "preserve_unselected": true,
                "rules": [
                    { "protocol": "udp", "from_port": 5000, "to_port": 5010, "cidrs": ["2001:db8::/32"], "cidr_list_aliases": [] }
                ]
            })),
        )
        .await?;
    assert_eq!(put2.status, 202, "{}", put2.body);
    let p2j = put2.json()?;
    assert!(p2j["preserved_unselected_count"].as_u64().unwrap_or(0) >= 2);
    let rules_after = p2j["rules"].as_array().expect("rules");
    assert!(rules_after
        .iter()
        .any(|r| r["from_port"] == 443 && r["protocol"] == "tcp"));
    assert!(rules_after
        .iter()
        .any(|r| r["from_port"] == 5000 && r["to_port"] == 5010 && r["protocol"] == "udp"));

    // 3. Submit conflicting rule (overlaps preserved 443/TCP) -> blocked with 409 Conflict!
    let ver2 = p2j["version"].as_i64().unwrap();
    let conflict_put = env
        .send_bearer(
            Method::PUT,
            &format!("/api/v1/instances/{}/firewall", inst_id.0),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-fw-put-conflict")],
            Some(&json!({
                "expected_version": ver2,
                "preserve_unselected": true,
                "rules": [
                    { "protocol": "tcp", "from_port": 440, "to_port": 445, "cidrs": ["0.0.0.0/0"], "cidr_list_aliases": [] }
                ]
            })),
        )
        .await?;
    assert_eq!(
        conflict_put.status, 409,
        "conflicting rule must not overwrite preserved rule: {} {}",
        conflict_put.status, conflict_put.body
    );

    // 4. Verify cloud readback matches DB state (`GetInstancePortStates` called).
    assert!(env
        .aws
        .recorded_calls()
        .iter()
        .any(|c| c.operation == "GetInstancePortStates"));
    let readback_get = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}/firewall", inst_id.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(readback_get.status, 200);
    let rj = readback_get.json()?;
    assert!(rj["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .any(|r| r["from_port"] == 443));
    assert!(rj["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .any(|r| r["from_port"] == 5000 && r["to_port"] == 5010));

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d06_vm04_snapshots_retention_and_no_cross_user_restore() -> anyhow::Result<()> {
    let env = E02Env::start().await?;

    let inst_a = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-snap-a",
            "snap-a",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.70"),
            vec![],
            false,
            None,
        )
        .await?;

    // 1. Create snapshot policy (retain_count=2, retain_days=7) and run due scheduled snapshots + manual snapshots.
    let pol_resp = env
        .send_bearer(
            Method::POST,
            "/api/v1/snapshot-policies",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-snap-pol-1")],
            Some(&json!({
                "instance_id": inst_a.0.to_string(),
                "cron_expr": "0 * * * *",
                "timezone": "UTC",
                "retain_count": 2,
                "retain_days": 7,
                "enabled": true
            })),
        )
        .await?;
    assert_eq!(pol_resp.status, 201, "{}", pol_resp.body);

    let snap_svc = cp_domain::compute::snapshots::SnapshotService::new(
        cp_db::repos::d06::D06Repo::new(env.pools.app.clone())
            .with_system_pool(env.pools.system.clone()),
        env.aws.clone(),
        std::sync::Arc::new(env.clock.clone()),
    );
    let user_a = env.user_a_principal();

    // Create 3 regular snapshots + 1 pre-destroy snapshot.
    let mut regular_ids = Vec::new();
    for i in 1..=3 {
        let out = snap_svc
            .create_instance_snapshot(
                &user_a,
                CreateInstanceSnapshotInput {
                    instance_id: inst_a,
                    snapshot_name: format!("e02-reg-snap-{i}"),
                    is_pre_destroy: false,
                    retention_days: Some(7),
                    tags: BTreeMap::new(),
                },
            )
            .await?;
        regular_ids.push(out.snapshot.id);
        env.clock.advance_minutes(5);
    }
    let pre_destroy_out = snap_svc
        .create_instance_snapshot(
            &user_a,
            CreateInstanceSnapshotInput {
                instance_id: inst_a,
                snapshot_name: "e02-pre-destroy-snap".to_string(),
                is_pre_destroy: true,
                retention_days: Some(30),
                tags: BTreeMap::new(),
            },
        )
        .await?;

    // Prune with retain_count=2 -> oldest regular snapshot pruned, 2 regular kept, pre_destroy snapshot untouched!
    let cloud_ctx = env.cloud_ctx("us-east-1");
    let prune_rep = snap_svc
        .prune_instance_snapshots(inst_a, 2, 7, None, &cloud_ctx)
        .await?;
    assert_eq!(prune_rep.pruned.len(), 1);
    assert_eq!(prune_rep.kept_count, 2);
    assert_eq!(prune_rep.protected_pre_destroy_count, 1);

    // 2. Seed an additional disk owned by User A, verify User B cannot restore A's snapshot or attach A's disk.
    let d05_disk = env.d05_with_disk();
    let user_a_authz = PrincipalAuthzState::from(&user_a);
    let user_b_principal = env.user_b_principal();
    let user_b_authz = PrincipalAuthzState::from(&user_b_principal);
    let disk_out = d05_disk
        .create_disk(
            &user_a_authz,
            CreateDiskInput {
                account_id: env.account_id,
                region: "us-east-1".to_string(),
                availability_zone: Some("us-east-1a".to_string()),
                name: "e02-disk-a-1".to_string(),
                size_gb: 16,
                is_auto_snapshot: false,
                attach_instance_id: None,
                owner_user_id: None,
            },
            &RequestId::new(),
        )
        .await?;
    let disk_id = disk_out.disk.id;

    let inst_b = env
        .seed_instance(
            env.user_b_id,
            "us-east-1",
            "e02-snap-b",
            "snap-b",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.71"),
            vec![],
            false,
            None,
        )
        .await?;

    let b_restore = env
        .send_bearer(
            Method::POST,
            &format!(
                "/api/v1/snapshots/{}/restore",
                pre_destroy_out.snapshot.id.0
            ),
            &env.user_b_token,
            &[("Idempotency-Key", "e02-b-restore-a")],
            Some(&json!({
                "name_prefix": "b-steal",
                "bundle_id": "nano_3_0",
                "ssh_key_id": env.ssh_key_b_id.to_string()
            })),
        )
        .await?;
    assert!(
        matches!(b_restore.status, 403 | 404),
        "cross-user snapshot restore must be denied: {} {}",
        b_restore.status,
        b_restore.body
    );

    let b_attach_disk = d05_disk
        .attach_disk(&user_b_authz, disk_id, inst_b, None, &RequestId::new())
        .await;
    assert!(
        b_attach_disk.is_err(),
        "cross-user disk attach must be denied"
    );

    // 3. User A legally restores a new instance from A's snapshot -> succeeds and inherits A's ownership.
    let a_restore = env
        .send_bearer(
            Method::POST,
            &format!(
                "/api/v1/snapshots/{}/restore",
                pre_destroy_out.snapshot.id.0
            ),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-a-restore-ok")],
            Some(&json!({
                "name_prefix": "e02-restored",
                "bundle_id": "nano_3_0",
                "availability_zone": "us-east-1a",
                "ssh_key_id": env.ssh_key_a_id.to_string(),
                "ip_address_type": "dualstack"
            })),
        )
        .await?;
    assert_eq!(a_restore.status, 202, "{}", a_restore.body);
    env.drain_jobs().await?;
    let restored_list = env
        .send_bearer(
            Method::GET,
            "/api/v1/instances?q=e02-restored",
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(restored_list.status, 200);
    let r_items = restored_list.json()?["items"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(r_items.len(), 1);
    assert_eq!(r_items[0]["owner_user_id"], env.user_a_id.0.to_string());

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn d05_vm04_static_ip_migration_recovery_and_delete_impact() -> anyhow::Result<()> {
    let env = E02Env::start().await?;

    let inst1 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-sip-inst1",
            "sip-1",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.81"),
            vec![],
            false,
            None,
        )
        .await?;
    let inst2 = env
        .seed_instance(
            env.user_a_id,
            "us-east-1",
            "e02-sip-inst2",
            "sip-2",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.82"),
            vec![],
            false,
            None,
        )
        .await?;
    let inst_b = env
        .seed_instance(
            env.user_b_id,
            "us-east-1",
            "e02-sip-instB",
            "sip-b",
            InstancePlatform::Linux,
            InstancePowerState::Running,
            IpAddressType::Dualstack,
            Some("198.51.100.83"),
            vec![],
            false,
            None,
        )
        .await?;

    // 1. Allocate static IP and attach to inst1.
    let alloc = env
        .send_bearer(
            Method::POST,
            "/api/v1/static-ips",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-sip-alloc-1")],
            Some(&json!({
                "account_id": env.account_id.0.to_string(),
                "region": "us-east-1",
                "name": "e02-sip-1",
                "attach_instance_id": inst1.0.to_string()
            })),
        )
        .await?;
    assert_eq!(alloc.status, 202, "{}", alloc.body);
    let sip_id = alloc.json()?["static_ip"]["id"]
        .as_str()
        .expect("static_ip id")
        .to_string();

    // 2. Migrate static IP from inst1 -> inst2 with failure injected at AttachStaticIp.
    env.aws
        .inject_fault("AttachStaticIp", SimFault::AccessDenied);
    let mig_fail = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/static-ips/{sip_id}/migrate"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-sip-mig-fail")],
            Some(&json!({ "target_instance_id": inst2.0.to_string() })),
        )
        .await?;
    assert!(
        mig_fail.status >= 400,
        "expected failure during attach step: {} {}",
        mig_fail.status,
        mig_fail.body
    );

    // Check GET /static-ips/{id}: detached state accurately shown (is_attached=false, idle_cost_warning=true).
    let sip_after_fail = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/static-ips/{sip_id}"),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(sip_after_fail.status, 200);
    let sfj = sip_after_fail.json()?;
    assert_eq!(sfj["is_attached"], false);
    assert_eq!(sfj["idle_cost_warning"], true);

    // Recover by attaching to inst2.
    let attach_ok = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/static-ips/{sip_id}/attach"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-sip-recover-attach")],
            Some(&json!({ "target_instance_id": inst2.0.to_string() })),
        )
        .await?;
    assert_eq!(attach_ok.status, 202, "{}", attach_ok.body);
    assert_eq!(attach_ok.json()?["static_ip"]["is_attached"], true);

    // 3. Cross-user migration to inst_b is rejected.
    let cross_mig = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/static-ips/{sip_id}/migrate"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-sip-mig-cross")],
            Some(&json!({ "target_instance_id": inst_b.0.to_string() })),
        )
        .await?;
    assert!(
        matches!(cross_mig.status, 403 | 404),
        "cross-user static IP migration must fail: {} {}",
        cross_mig.status,
        cross_mig.body
    );

    // 4. Attach a disk and create a snapshot on inst2, then inspect destroy-precheck delete impact.
    let d05_disk = env.d05_with_disk();
    let user_a_p = env.user_a_principal();
    let user_a_authz = PrincipalAuthzState::from(&user_a_p);
    let _disk_out = d05_disk
        .create_disk(
            &user_a_authz,
            CreateDiskInput {
                account_id: env.account_id,
                region: "us-east-1".to_string(),
                availability_zone: Some("us-east-1a".to_string()),
                name: "e02-sip-disk-1".to_string(),
                size_gb: 16,
                is_auto_snapshot: false,
                attach_instance_id: Some(inst2),
                owner_user_id: None,
            },
            &RequestId::new(),
        )
        .await?;

    let snap_resp = env
        .send_bearer(
            Method::POST,
            "/api/v1/snapshots",
            &env.user_a_token,
            &[("Idempotency-Key", "e02-sip-snap-1")],
            Some(&json!({
                "instance_id": inst2.0.to_string(),
                "name": "e02-sip-snap-1"
            })),
        )
        .await?;
    assert_eq!(snap_resp.status, 202, "{}", snap_resp.body);

    let impact = env
        .send_bearer(
            Method::GET,
            &format!("/api/v1/instances/{}/destroy-precheck", inst2.0),
            &env.user_a_token,
            &[],
            None,
        )
        .await?;
    assert_eq!(impact.status, 200, "{}", impact.body);
    let ij = impact.json()?;
    assert_eq!(
        ij["dependent_static_ips"].as_array().expect("sips").len(),
        1
    );
    assert_eq!(ij["dependent_disks"].as_array().expect("disks").len(), 1);
    assert_eq!(ij["active_snapshots_count"], 1);

    // 5. Detach static IP -> idle_cost_warning=true.
    let detach_resp = env
        .send_bearer(
            Method::POST,
            &format!("/api/v1/static-ips/{sip_id}/detach"),
            &env.user_a_token,
            &[("Idempotency-Key", "e02-sip-detach")],
            None,
        )
        .await?;
    assert_eq!(detach_resp.status, 202, "{}", detach_resp.body);
    assert_eq!(detach_resp.json()?["idle_cost_warning"], true);

    let _ = (ResourceGenerationRef {
        resource_type: ResourceKind::Instance,
        resource_id: String::new(),
        generation: 1,
    },);

    env.cleanup().await;
    Ok(())
}
