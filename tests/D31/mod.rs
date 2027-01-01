//! Stage D task D31 integration test suite (`ID-03`, `CF-02..05`, `COST-02`, `API-01`).
//! Real PG17 (Forced RLS) + `SimClock` + `PgCommandBus` + HTTP router integration tests (zero-wait).

mod harness;

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use cp_core::{Clock, ErrorCode, OwnershipTransferMode, SshKeyId};
use cp_db::db::DbContext;
use cp_db::repos::c02::C02Repo;
use cp_db::repos::d31::{TransferConflictPolicy, TransferExecuteInput, TransferPreviewInput};
use cp_domain::authz::{AuthzAction, C02AuthzService, PrincipalAuthzState};
use cp_domain::orchestration::ownership::{
    canonical_ownership_transfer_params, canonical_ownership_transfer_scope,
    ACTION_OWNERSHIP_TRANSFER,
};
use cp_http::common::http::{Method, StatusCode};
use cp_http::common::{AppState, X_IDEMPOTENCY_REPLAYED_HEADER};
use cp_http::routes::build_router;
use harness::{confirm_header, idemp_header, D31TestEnv};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

fn dt(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
}

#[tokio::test]
async fn t01_build_router_panic_free_and_auth_reauth_confirmation_idempotency_gates(
) -> anyhow::Result<()> {
    // 1. Verify full merged `/api/v1` router builds with ZERO route overlap panics.
    let _merged = build_router(AppState::default());

    let env = D31TestEnv::setup(dt(2026, 4, 1, 10, 0, 0)).await?;
    let inst_id = env
        .seed_instance(
            env.users.alice.user_id,
            env.account_id,
            "us-east-1",
            "alice-gate-vm",
        )
        .await?;

    // 2. Non-admin (`member` & `readonly`) rejected with 403 on preview & execute.
    for tok in ["tok_alice", "tok_readonly"] {
        let (st, _, _) = env
            .send_http(
                Method::POST,
                "/api/v1/ownership-transfers/preview",
                Some(tok),
                &[],
                Some(json!({
                    "instance_ids": [inst_id.0.to_string()],
                    "target_user_id": env.users.bob.user_id.0.to_string(),
                    "mode": "in_place_retain"
                })),
            )
            .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);

        let (st2, _, _) = env
            .send_http(
                Method::POST,
                "/api/v1/ownership-transfers",
                Some(tok),
                &[],
                Some(json!({
                    "instance_ids": [inst_id.0.to_string()],
                    "target_user_id": env.users.bob.user_id.0.to_string(),
                    "mode": "in_place_retain"
                })),
            )
            .await?;
        assert_eq!(st2, StatusCode::FORBIDDEN);
    }

    // 3. Reauth > 5 minutes rejected with 403 REAUTH_REQUIRED.
    let mut stale_admin = env.users.admin.clone();
    stale_admin.last_reauth_at = Some(env.clock.now_utc() - ChronoDuration::seconds(301));
    env.update_token_principal("tok_admin", stale_admin);
    let (st_reauth, _, body_reauth) = env
        .send_http(
            Method::POST,
            "/api/v1/ownership-transfers",
            Some("tok_admin"),
            &[],
            Some(json!({
                "instance_ids": [inst_id.0.to_string()],
                "target_user_id": env.users.bob.user_id.0.to_string(),
                "mode": "in_place_retain"
            })),
        )
        .await?;
    assert_eq!(st_reauth, StatusCode::FORBIDDEN);
    assert_eq!(body_reauth["code"], "REAUTH_REQUIRED");

    // Restore fresh reauth.
    env.update_token_principal("tok_admin", env.users.admin.clone());

    let idemp_h = idemp_header();
    let conf_h = confirm_header();

    // 4. Missing X-Confirmation-Token rejected with 403 CONFIRMATION_REQUIRED.
    let (st_noconf, _, body_noconf) = env
        .send_http(
            Method::POST,
            "/api/v1/ownership-transfers",
            Some("tok_admin"),
            &[(&idemp_h, "idem-d31-missing-conf")],
            Some(json!({
                "instance_ids": [inst_id.0.to_string()],
                "target_user_id": env.users.bob.user_id.0.to_string(),
                "mode": "in_place_retain"
            })),
        )
        .await?;
    assert_eq!(st_noconf, StatusCode::FORBIDDEN);
    assert_eq!(body_noconf["code"], "CONFIRMATION_REQUIRED");

    // 5. Expired confirmation token rejected with 403 CONFIRMATION_EXPIRED.
    let scope_refs = canonical_ownership_transfer_scope(&[(inst_id, 1)]);
    let params_val = canonical_ownership_transfer_params(
        env.users.bob.user_id,
        OwnershipTransferMode::InPlaceRetain,
        None,
        Some("handover"),
    );
    let expired_tok = env
        .seed_confirmation_token(
            env.users.admin.user_id,
            ACTION_OWNERSHIP_TRANSFER,
            &scope_refs,
            &params_val,
            env.clock.now_utc() - ChronoDuration::seconds(1),
        )
        .await?;
    let (st_exp, _, body_exp) = env
        .send_http(
            Method::POST,
            "/api/v1/ownership-transfers",
            Some("tok_admin"),
            &[(&conf_h, &expired_tok), (&idemp_h, "idem-d31-expired-conf")],
            Some(json!({
                "instance_ids": [inst_id.0.to_string()],
                "target_user_id": env.users.bob.user_id.0.to_string(),
                "mode": "in_place_retain",
                "reason": "handover"
            })),
        )
        .await?;
    assert_eq!(st_exp, StatusCode::FORBIDDEN);
    assert_eq!(body_exp["code"], "CONFIRMATION_EXPIRED");

    // 6. Valid confirmation token executes once and idempotency key replays identically (without consuming a 2nd token).
    let valid_tok = env
        .seed_confirmation_token(
            env.users.admin.user_id,
            ACTION_OWNERSHIP_TRANSFER,
            &scope_refs,
            &params_val,
            env.clock.now_utc() + ChronoDuration::minutes(5),
        )
        .await?;
    let req_body = json!({
        "instance_ids": [inst_id.0.to_string()],
        "target_user_id": env.users.bob.user_id.0.to_string(),
        "mode": "in_place_retain",
        "reason": "handover"
    });
    let (st_ok, hdrs_ok, body_ok) = env
        .send_http(
            Method::POST,
            "/api/v1/ownership-transfers",
            Some("tok_admin"),
            &[(&conf_h, &valid_tok), (&idemp_h, "idem-d31-exec-1")],
            Some(req_body.clone()),
        )
        .await?;
    assert_eq!(st_ok, StatusCode::OK);
    assert!(hdrs_ok.get(&X_IDEMPOTENCY_REPLAYED_HEADER).is_none());
    assert_eq!(
        body_ok["transferred_instance_ids"],
        json!([inst_id.0.to_string()])
    );

    // Same Idempotency-Key + same body replays with X-Idempotency-Replayed: true.
    let (st_rep, hdrs_rep, body_rep) = env
        .send_http(
            Method::POST,
            "/api/v1/ownership-transfers",
            Some("tok_admin"),
            &[(&conf_h, &valid_tok), (&idemp_h, "idem-d31-exec-1")],
            Some(req_body),
        )
        .await?;
    assert_eq!(st_rep, StatusCode::OK);
    assert_eq!(
        hdrs_rep
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(body_rep["transfer_id"], body_ok["transfer_id"]);

    // Same Idempotency-Key + different body returns 409 IDEMPOTENCY_KEY_CONFLICT.
    let (st_conf, _, body_conf) = env
        .send_http(
            Method::POST,
            "/api/v1/ownership-transfers",
            Some("tok_admin"),
            &[(&conf_h, &valid_tok), (&idemp_h, "idem-d31-exec-1")],
            Some(json!({
                "instance_ids": [inst_id.0.to_string()],
                "target_user_id": env.users.charlie.user_id.0.to_string(),
                "mode": "in_place_retain",
                "reason": "handover"
            })),
        )
        .await?;
    assert_eq!(st_conf, StatusCode::CONFLICT);
    assert_eq!(body_conf["code"], "IDEMPOTENCY_KEY_CONFLICT");

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t02_full_cascade_preview_and_execute_across_all_dependent_tables() -> anyhow::Result<()> {
    let env = D31TestEnv::setup(dt(2026, 4, 2, 12, 0, 0)).await?;
    let inst_id = env
        .seed_instance(
            env.users.alice.user_id,
            env.account_id,
            "us-east-1",
            "cascade-vm",
        )
        .await?;

    // Seed all dependent tables owned by Alice.
    let static_ip_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO static_ips (id, tenant_user_id, cloud_account_id, region, cloud_name, ip_address, attached_instance_id, is_idle)
         VALUES ($1, $2, $3, 'us-east-1', 'sip-cascade', '203.0.113.10', $4, false)",
    )
    .bind(static_ip_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_id.0)
    .execute(&env.admin_pool)
    .await?;

    let disk_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO attached_disks (id, tenant_user_id, cloud_account_id, region, attached_instance_id, cloud_name, size_gb, state)
         VALUES ($1, $2, $3, 'us-east-1', $4, 'disk-cascade', 32, 'in_use')",
    )
    .bind(disk_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_id.0)
    .execute(&env.admin_pool)
    .await?;

    let snapshot_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO snapshots (id, tenant_user_id, cloud_account_id, region, source_instance_id, source_resource_generation, cloud_name, size_gb, state)
         VALUES ($1, $2, $3, 'us-east-1', $4, 1, 'snap-cascade', 40, 'available')",
    )
    .bind(snapshot_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_id.0)
    .execute(&env.admin_pool)
    .await?;

    let snap_pol_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO snapshot_policies (id, tenant_user_id, cloud_account_id, instance_id, cron_expr, retain_count, retain_days, enabled)
         VALUES ($1, $2, $3, $4, '0 2 * * *', 7, 30, true)",
    )
    .bind(snap_pol_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_id.0)
    .execute(&env.admin_pool)
    .await?;

    let dns_binding_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO dns_bindings (id, tenant_user_id, cloud_account_id, instance_id, resource_generation, dns_provider_id, dns_zone_grant_id, fqdn, record_mode, status)
         VALUES ($1, $2, $3, $4, 1, $5, $6, 'cascade.example.com', 'dualstack', 'synced')",
    )
    .bind(dns_binding_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_id.0)
    .bind(env.dns_provider_id)
    .bind(env.alice_dns_grant_id)
    .execute(&env.admin_pool)
    .await?;

    let dns_rec_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO dns_managed_records (id, dns_binding_id, tenant_user_id, record_type, fqdn, expected_value, sync_state)
         VALUES ($1, $2, $3, 'A', 'cascade.example.com', '203.0.113.10', 'synced')",
    )
    .bind(dns_rec_id)
    .bind(dns_binding_id)
    .bind(env.users.alice.user_id.0)
    .execute(&env.admin_pool)
    .await?;

    sqlx::query("UPDATE user_quota_counters SET ddns_bindings_used = 1 WHERE tenant_user_id = $1")
        .bind(env.users.alice.user_id.0)
        .execute(&env.admin_pool)
        .await?;

    let traffic_rule_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO traffic_rules (id, scope_type, tenant_user_id, cloud_account_id, instance_id, region, admin_ceiling_bytes, control_limit_bytes)
         VALUES ($1, 'instance', $2, $3, $4, 'us-east-1', 1000000000, 800000000)",
    )
    .bind(traffic_rule_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_id.0)
    .execute(&env.admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO traffic_rule_tiers (traffic_rule_id, tier_order, threshold_kind, threshold_value, action_mode)
         VALUES ($1, 1, 'percent_bps', 8000, 'notify_only')",
    )
    .bind(traffic_rule_id)
    .execute(&env.admin_pool)
    .await?;

    let schedule_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO automation_schedules (id, tenant_user_id, cloud_account_id, instance_id, resource_generation, name, schedule_type, action_type, cron_expr)
         VALUES ($1, $2, $3, $4, 1, 'nightly-stop', 'cron', 'stop', '0 3 * * *')",
    )
    .bind(schedule_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_id.0)
    .execute(&env.admin_pool)
    .await?;

    let ip_rot_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO ip_rotation_policies (id, instance_id, tenant_user_id, cloud_account_id, resource_generation, is_enabled, interval_mode, interval_hours)
         VALUES ($1, $2, $3, $4, 1, true, 'every_n_hours', 12)",
    )
    .bind(ip_rot_id)
    .bind(inst_id.0)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .execute(&env.admin_pool)
    .await?;

    let fw_rule_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO firewall_rules (id, instance_id, tenant_user_id, cloud_account_id, protocol, from_port, to_port, cidrs)
         VALUES ($1, $2, $3, $4, 'tcp', 22, 22, ARRAY['198.51.100.0/24'])",
    )
    .bind(fw_rule_id)
    .bind(inst_id.0)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .execute(&env.admin_pool)
    .await?;

    let manual_lock_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO maintenance_locks (id, tenant_user_id, cloud_account_id, instance_id, lock_type, reason, created_by)
         VALUES ($1, $2, $3, $4, 'manual_stop', 'admin-hold', $5)",
    )
    .bind(manual_lock_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_id.0)
    .bind(env.users.admin.user_id.0)
    .execute(&env.admin_pool)
    .await?;

    sqlx::query(
        "INSERT INTO windows_rdp_credentials (instance_id, tenant_user_id, cloud_account_id, key_type)
         VALUES ($1, $2, $3, 'default_managed')",
    )
    .bind(inst_id.0)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .execute(&env.admin_pool)
    .await?;

    let cost_alloc_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO user_cost_allocations (id, tenant_user_id, cloud_account_id, instance_id, resource_generation, billing_period_month, currency, allocated_amount)
         VALUES ($1, $2, $3, $4, 1, '2026-04-01', 'USD', 3.500000)",
    )
    .bind(cost_alloc_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_id.0)
    .execute(&env.admin_pool)
    .await?;

    // Seed historical traffic bucket (stays with Alice per ledger split!).
    sqlx::query(
        "INSERT INTO traffic_metric_buckets_300s (instance_id, tenant_user_id, cloud_account_id, resource_generation, billing_period_month, bucket_start, bucket_end, bytes_in, bytes_out)
         VALUES ($1, $2, $3, 1, '2026-04-01', '2026-04-02T11:00:00Z', '2026-04-02T11:05:00Z', 1024, 2048)",
    )
    .bind(inst_id.0)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .execute(&env.admin_pool)
    .await?;

    // Seed a queued job for Alice (must be cancelled upon transfer).
    let queued_job_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation, action_type, trigger_source, status)
         VALUES ($1, $2, $2, $3, $4, 1, 'reboot', 'ui', 'queued')",
    )
    .bind(queued_job_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_id.0)
    .execute(&env.admin_pool)
    .await?;

    // Seed Bob's SSH key for optional rebind check.
    let bob_ssh_id = SshKeyId::new_v4();
    sqlx::query(
        "INSERT INTO ssh_keys (id, tenant_user_id, cloud_account_id, region, key_name, cloud_key_name, fingerprint, public_key)
         VALUES ($1, $2, $3, 'us-east-1', 'bob-key', 'cp-bob-key', 'SHA256:bob', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockBobKey bob@test')",
    )
    .bind(bob_ssh_id.0)
    .bind(env.users.bob.user_id.0)
    .bind(env.account_id.0)
    .execute(&env.admin_pool)
    .await?;

    // 1. Preview via HTTP.
    let (st_prev, _, prev_body) = env
        .send_http(
            Method::POST,
            "/api/v1/ownership-transfers/preview",
            Some("tok_admin"),
            &[],
            Some(json!({
                "instance_ids": [inst_id.0.to_string()],
                "target_user_id": env.users.bob.user_id.0.to_string(),
                "mode": "in_place_retain",
                "rebind_ssh_key_id": bob_ssh_id.0.to_string()
            })),
        )
        .await?;
    assert_eq!(st_prev, StatusCode::OK);
    assert_eq!(prev_body["eligible"], true);
    assert_eq!(prev_body["target_quota_sufficient"], true);
    assert_eq!(
        prev_body["affected_static_ips"],
        json!([static_ip_id.to_string()])
    );
    assert_eq!(prev_body["affected_disks"], json!([disk_id.to_string()]));
    assert_eq!(
        prev_body["affected_snapshots"],
        json!([snapshot_id.to_string()])
    );
    assert_eq!(
        prev_body["affected_dns_bindings"],
        json!([dns_binding_id.to_string()])
    );
    assert_eq!(
        prev_body["affected_schedules"],
        json!([schedule_id.to_string()])
    );
    assert_eq!(
        prev_body["affected_traffic_rules"],
        json!([traffic_rule_id.to_string()])
    );
    assert_eq!(
        prev_body["affected_snapshot_policies"],
        json!([snap_pol_id.to_string()])
    );
    assert_eq!(
        prev_body["affected_ip_rotation_policies"],
        json!([ip_rot_id.to_string()])
    );
    assert_eq!(
        prev_body["affected_cost_allocations"],
        json!([cost_alloc_id.to_string()])
    );
    assert!(!prev_body["preserved_admin_locks"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(prev_body["ledger_split_note"]
        .as_str()
        .unwrap()
        .contains("Historical traffic buckets"));

    // 2. Execute via HTTP (PgCommandBus + 5m reauth + single-use confirmation token).
    let scope_refs = canonical_ownership_transfer_scope(&[(inst_id, 1)]);
    let params_val = canonical_ownership_transfer_params(
        env.users.bob.user_id,
        OwnershipTransferMode::InPlaceRetain,
        Some(bob_ssh_id),
        Some("full cascade transfer"),
    );
    let conf_tok = env
        .seed_confirmation_token(
            env.users.admin.user_id,
            ACTION_OWNERSHIP_TRANSFER,
            &scope_refs,
            &params_val,
            env.clock.now_utc() + ChronoDuration::minutes(5),
        )
        .await?;

    let idemp_h = idemp_header();
    let conf_h = confirm_header();
    let (st_exec, _, exec_body) = env
        .send_http(
            Method::POST,
            "/api/v1/ownership-transfers",
            Some("tok_admin"),
            &[(&conf_h, &conf_tok), (&idemp_h, "idem-d31-full-cascade")],
            Some(json!({
                "instance_ids": [inst_id.0.to_string()],
                "target_user_id": env.users.bob.user_id.0.to_string(),
                "mode": "in_place_retain",
                "rebind_ssh_key_id": bob_ssh_id.0.to_string(),
                "reason": "full cascade transfer"
            })),
        )
        .await?;
    assert_eq!(st_exec, StatusCode::OK);
    let transfer_id = exec_body["transfer_id"].as_str().unwrap().to_string();
    assert_eq!(
        exec_body["revoked_schedule_ids"],
        json!([schedule_id.to_string()])
    );
    assert_eq!(
        exec_body["cascaded_static_ip_ids"],
        json!([static_ip_id.to_string()])
    );
    assert_eq!(exec_body["cascaded_disk_ids"], json!([disk_id.to_string()]));
    assert_eq!(
        exec_body["cascaded_snapshot_ids"],
        json!([snapshot_id.to_string()])
    );
    assert_eq!(
        exec_body["cascaded_snapshot_policy_ids"],
        json!([snap_pol_id.to_string()])
    );
    assert_eq!(
        exec_body["cascaded_dns_binding_ids"],
        json!([dns_binding_id.to_string()])
    );
    assert_eq!(
        exec_body["cascaded_traffic_rule_ids"],
        json!([traffic_rule_id.to_string()])
    );
    assert_eq!(
        exec_body["cascaded_ip_rotation_policy_ids"],
        json!([ip_rot_id.to_string()])
    );
    assert_eq!(
        exec_body["cascaded_cost_allocation_ids"],
        json!([cost_alloc_id.to_string()])
    );

    // 3. Verify all cascaded tables now belong to Bob in PG17.
    for (tbl, id_col, row_id) in [
        ("instances", "id", inst_id.0),
        ("static_ips", "id", static_ip_id),
        ("attached_disks", "id", disk_id),
        ("snapshots", "id", snapshot_id),
        ("snapshot_policies", "id", snap_pol_id),
        ("dns_bindings", "id", dns_binding_id),
        ("dns_managed_records", "id", dns_rec_id),
        ("traffic_rules", "id", traffic_rule_id),
        ("automation_schedules", "id", schedule_id),
        ("ip_rotation_policies", "id", ip_rot_id),
        ("firewall_rules", "id", fw_rule_id),
        ("maintenance_locks", "id", manual_lock_id),
        ("user_cost_allocations", "id", cost_alloc_id),
    ] {
        let owner: Uuid = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT tenant_user_id FROM {tbl} WHERE {id_col} = $1"
        )))
        .bind(row_id)
        .fetch_one(&env.admin_pool)
        .await?;
        assert_eq!(
            owner, env.users.bob.user_id.0,
            "expected {tbl}.{row_id} tenant_user_id to cascade to Bob"
        );
    }

    // DNS binding remapped to Bob's dns_zone_grant_id.
    let new_grant: Uuid =
        sqlx::query_scalar("SELECT dns_zone_grant_id FROM dns_bindings WHERE id = $1")
            .bind(dns_binding_id)
            .fetch_one(&env.admin_pool)
            .await?;
    assert_eq!(new_grant, env.bob_dns_grant_id);

    // Schedules paused & IP rotation disabled for safe handover.
    let sched_paused: bool =
        sqlx::query_scalar("SELECT is_paused FROM automation_schedules WHERE id = $1")
            .bind(schedule_id)
            .fetch_one(&env.admin_pool)
            .await?;
    assert!(sched_paused);
    let ip_rot_enabled: bool =
        sqlx::query_scalar("SELECT is_enabled FROM ip_rotation_policies WHERE id = $1")
            .bind(ip_rot_id)
            .fetch_one(&env.admin_pool)
            .await?;
    assert!(!ip_rot_enabled);

    // Windows RDP credential purged & queued job cancelled.
    let rdp_cnt: i64 =
        sqlx::query_scalar("SELECT count(*) FROM windows_rdp_credentials WHERE instance_id = $1")
            .bind(inst_id.0)
            .fetch_one(&env.admin_pool)
            .await?;
    assert_eq!(rdp_cnt, 0);
    let job_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(queued_job_id)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(job_status, "cancelled");

    // Quota counters moved cleanly: Alice (0 inst, 0 ddns), Bob (1 inst, 1 ddns).
    let alice_cnt = sqlx::query(
        "SELECT active_instances_count, ddns_bindings_used FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(env.users.alice.user_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(alice_cnt.get::<i32, _>("active_instances_count"), 0);
    assert_eq!(alice_cnt.get::<i32, _>("ddns_bindings_used"), 0);

    let bob_cnt = sqlx::query(
        "SELECT active_instances_count, ddns_bindings_used FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(env.users.bob.user_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(bob_cnt.get::<i32, _>("active_instances_count"), 1);
    assert_eq!(bob_cnt.get::<i32, _>("ddns_bindings_used"), 1);

    // Historical traffic bucket remains attributed to Alice (ledger split).
    let bucket_owner: Uuid = sqlx::query_scalar(
        "SELECT tenant_user_id FROM traffic_metric_buckets_300s WHERE instance_id = $1",
    )
    .bind(inst_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(bucket_owner, env.users.alice.user_id.0);

    // Ownership history + C07 audit_logs + rollback-check endpoint.
    let hist_open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM instance_ownership_history WHERE instance_id = $1 AND to_user_id = $2 AND valid_to IS NULL",
    )
    .bind(inst_id.0)
    .bind(env.users.bob.user_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(hist_open, 1);

    let (st_rb, _, rb_body) = env
        .send_http(
            Method::GET,
            &format!("/api/v1/ownership-transfers/{transfer_id}/rollback-check"),
            Some("tok_admin"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_rb, StatusCode::OK);
    assert_eq!(rb_body["clean"], true);
    assert_eq!(rb_body["history_entries_count"], 1);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t03_concurrent_transfer_deadlock_free_locking_and_quota_race() -> anyhow::Result<()> {
    let env = D31TestEnv::setup(dt(2026, 4, 3, 9, 0, 0)).await?;

    // Bob has max_instances = 1, active = 0.
    sqlx::query("UPDATE user_quotas SET max_instances = 1 WHERE tenant_user_id = $1")
        .bind(env.users.bob.user_id.0)
        .execute(&env.admin_pool)
        .await?;

    let inst_alice = env
        .seed_instance(
            env.users.alice.user_id,
            env.account_id,
            "us-east-1",
            "race-alice",
        )
        .await?;
    let inst_charlie = env
        .seed_instance(
            env.users.charlie.user_id,
            env.account_id,
            "us-east-1",
            "race-charlie",
        )
        .await?;
    // Additional reverse-direction pair to stress deterministic UUID lock ordering.
    let inst_alice_2 = env
        .seed_instance(
            env.users.alice.user_id,
            env.account_id,
            "us-east-1",
            "race-alice-2",
        )
        .await?;
    let inst_charlie_2 = env
        .seed_instance(
            env.users.charlie.user_id,
            env.account_id,
            "us-east-1",
            "race-charlie-2",
        )
        .await?;

    let now = env.clock.now_utc();
    let repo1 = env.repo.clone();
    let repo2 = env.repo.clone();
    let repo3 = env.repo.clone();
    let repo4 = env.repo.clone();
    let admin = env.users.admin.clone();
    let bob_id = env.users.bob.user_id;
    let alice_id = env.users.alice.user_id;
    let charlie_id = env.users.charlie.user_id;

    let inp1 = TransferExecuteInput {
        transfer_id: Uuid::new_v4(),
        instance_ids: vec![inst_alice],
        target_user_id: bob_id,
        mode: OwnershipTransferMode::InPlaceRetain,
        rebind_ssh_key_id: None,
        reason: Some("race-1".to_string()),
        conflict_policy: TransferConflictPolicy::default(),
        source_ip: None,
        request_id: Some("req_race_1".to_string()),
    };
    let inp2 = TransferExecuteInput {
        transfer_id: Uuid::new_v4(),
        instance_ids: vec![inst_charlie],
        target_user_id: bob_id,
        mode: OwnershipTransferMode::InPlaceRetain,
        rebind_ssh_key_id: None,
        reason: Some("race-2".to_string()),
        conflict_policy: TransferConflictPolicy::default(),
        source_ip: None,
        request_id: Some("req_race_2".to_string()),
    };
    let inp3 = TransferExecuteInput {
        transfer_id: Uuid::new_v4(),
        instance_ids: vec![inst_alice_2],
        target_user_id: charlie_id,
        mode: OwnershipTransferMode::InPlaceRetain,
        rebind_ssh_key_id: None,
        reason: Some("swap-a2c".to_string()),
        conflict_policy: TransferConflictPolicy::default(),
        source_ip: None,
        request_id: Some("req_swap_1".to_string()),
    };
    let inp4 = TransferExecuteInput {
        transfer_id: Uuid::new_v4(),
        instance_ids: vec![inst_charlie_2],
        target_user_id: alice_id,
        mode: OwnershipTransferMode::InPlaceRetain,
        rebind_ssh_key_id: None,
        reason: Some("swap-c2a".to_string()),
        conflict_policy: TransferConflictPolicy::default(),
        source_ip: None,
        request_id: Some("req_swap_2".to_string()),
    };

    let (r1, r2, r3, r4) = tokio::join!(
        repo1.execute_transfer(&admin, &inp1, None, now),
        repo2.execute_transfer(&admin, &inp2, None, now),
        repo3.execute_transfer(&admin, &inp3, None, now),
        repo4.execute_transfer(&admin, &inp4, None, now),
    );

    // Exactly 1 of (r1, r2) succeeds and the other fails with QuotaExceeded!
    let bob_results = [r1, r2];
    let ok_count = bob_results.iter().filter(|r| r.is_ok()).count();
    let quota_err_count = bob_results
        .iter()
        .filter(|r| matches!(r, Err(e) if e.code == ErrorCode::QuotaExceeded))
        .count();
    assert_eq!(ok_count, 1, "at most 1 transfer to Bob must succeed");
    assert_eq!(
        quota_err_count, 1,
        "losing transfer must fail with QuotaExceeded"
    );

    // Opposite-direction transfers between Alice <-> Charlie both succeed with zero deadlocks!
    assert!(r3.is_ok(), "reverse transfer a->c failed: {r3:?}");
    assert!(r4.is_ok(), "reverse transfer c->a failed: {r4:?}");

    let bob_used: i32 = sqlx::query_scalar(
        "SELECT active_instances_count FROM user_quota_counters WHERE tenant_user_id = $1",
    )
    .bind(bob_id.0)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(bob_used, 1);

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t04_active_countdown_lock_freeze_rejection_and_atomic_rollback() -> anyhow::Result<()> {
    let env = D31TestEnv::setup(dt(2026, 4, 4, 15, 0, 0)).await?;
    let now = env.clock.now_utc();

    // 1. Cross-account missing grant & region restriction & readonly/disabled target checks.
    let inst_second_acc = env
        .seed_instance(
            env.users.alice.user_id,
            env.second_account_id,
            "us-east-1",
            "second-acc-vm",
        )
        .await?;
    let cross_prev = env
        .service
        .preview_transfer(
            &env.users.admin,
            &TransferPreviewInput {
                instance_ids: vec![inst_second_acc],
                target_user_id: env.users.bob.user_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                rebind_ssh_key_id: None,
                conflict_policy: TransferConflictPolicy::default(),
            },
        )
        .await?;
    assert!(!cross_prev.eligible);
    assert!(cross_prev
        .blockers
        .iter()
        .any(|b| b.contains("lacks account grant")));

    // 2. Active MaintenanceLock (maintenance) & BreakerLock & in-flight job rejection.
    let inst_locked = env
        .seed_instance(
            env.users.alice.user_id,
            env.account_id,
            "us-east-1",
            "locked-vm",
        )
        .await?;

    let maint_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO maintenance_locks (id, tenant_user_id, cloud_account_id, instance_id, lock_type, reason, created_by)
         VALUES ($1, $2, $3, $4, 'maintenance', 'kernel-upgrade', $5)",
    )
    .bind(maint_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_locked.0)
    .bind(env.users.admin.user_id.0)
    .execute(&env.admin_pool)
    .await?;

    let breaker_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO circuit_breaker_locks (id, scope_type, instance_id, tenant_user_id, cloud_account_id, resource_generation, billing_period_month, lock_status)
         VALUES ($1, 'instance', $2, $3, $4, 1, '2026-04-01', 'active')",
    )
    .bind(breaker_id)
    .bind(inst_locked.0)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .execute(&env.admin_pool)
    .await?;

    let inflight_job_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation, action_type, trigger_source, status)
         VALUES ($1, $2, $2, $3, $4, 1, 'stop', 'ui', 'running')",
    )
    .bind(inflight_job_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(inst_locked.0)
    .execute(&env.admin_pool)
    .await?;

    let lock_prev = env
        .service
        .preview_transfer(
            &env.users.admin,
            &TransferPreviewInput {
                instance_ids: vec![inst_locked],
                target_user_id: env.users.bob.user_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                rebind_ssh_key_id: None,
                conflict_policy: TransferConflictPolicy::default(),
            },
        )
        .await?;
    assert!(!lock_prev.eligible);
    assert_eq!(lock_prev.active_maintenance_locks, vec![maint_id]);
    assert_eq!(lock_prev.active_breaker_locks, vec![breaker_id]);
    assert_eq!(lock_prev.in_flight_job_ids, vec![inflight_job_id]);

    // Clean up job, breaker, maintenance lock to test countdown + freeze/rollback.
    sqlx::query("UPDATE jobs SET status = 'succeeded' WHERE id = $1")
        .bind(inflight_job_id)
        .execute(&env.admin_pool)
        .await?;
    sqlx::query("UPDATE circuit_breaker_locks SET lock_status = 'released' WHERE id = $1")
        .bind(breaker_id)
        .execute(&env.admin_pool)
        .await?;
    sqlx::query("UPDATE maintenance_locks SET released_at = now() WHERE id = $1")
        .bind(maint_id)
        .execute(&env.admin_pool)
        .await?;

    // 3. Active DestructionCountdown in `countdown_waiting` rejected when `cancel_active_countdowns = false`.
    let dc_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO destruction_countdowns (id, instance_id, tenant_user_id, cloud_account_id, resource_generation, trigger_path, status, scheduled_destroy_at)
         VALUES ($1, $2, $3, $4, 1, 'traffic_threshold', 'countdown_waiting', $5)",
    )
    .bind(dc_id)
    .bind(inst_locked.0)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(now + ChronoDuration::minutes(30))
    .execute(&env.admin_pool)
    .await?;

    let err_dc = env
        .repo
        .execute_transfer(
            &env.users.admin,
            &TransferExecuteInput {
                transfer_id: Uuid::new_v4(),
                instance_ids: vec![inst_locked],
                target_user_id: env.users.bob.user_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                rebind_ssh_key_id: None,
                reason: None,
                conflict_policy: TransferConflictPolicy {
                    cancel_active_countdowns: false,
                    ..Default::default()
                },
                source_ip: None,
                request_id: None,
            },
            None,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(err_dc.code, ErrorCode::ResourceConflict);

    // 4. Freeze -> simulated failure -> automatic unfreeze/rollback (including destruction_countdowns lock/unfreeze).
    let scope_refs = canonical_ownership_transfer_scope(&[(inst_locked, 1)]);
    let params_val = canonical_ownership_transfer_params(
        env.users.bob.user_id,
        OwnershipTransferMode::InPlaceRetain,
        None,
        Some("freeze-rollback"),
    );
    let tok_rb = env
        .seed_confirmation_token(
            env.users.admin.user_id,
            ACTION_OWNERSHIP_TRANSFER,
            &scope_refs,
            &params_val,
            now + ChronoDuration::minutes(5),
        )
        .await?;

    let rb_tid = Uuid::new_v4();
    let rb_err = env
        .service
        .execute_transfer_with_freeze_rollback(
            &env.users.admin,
            TransferExecuteInput {
                transfer_id: rb_tid,
                instance_ids: vec![inst_locked],
                target_user_id: env.users.bob.user_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                rebind_ssh_key_id: None,
                reason: Some("freeze-rollback".to_string()),
                conflict_policy: TransferConflictPolicy::default(),
                source_ip: None,
                request_id: Some("req_rb".to_string()),
            },
            Some(&tok_rb),
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(rb_err.code, ErrorCode::ResourceConflict);

    // Verify rollback unfroze instance and removed ownership_transfer_id from countdown.
    let rb_check = env
        .service
        .check_rollback_state(&env.users.admin, rb_tid)
        .await?;
    assert!(rb_check.clean);

    // 5. While frozen by `freeze_for_transfer`, concurrent transfer is rejected.
    let freeze_tid = Uuid::new_v4();
    let freeze = env
        .repo
        .freeze_for_transfer(&env.users.admin, &[inst_locked], freeze_tid, now, None)
        .await?;
    assert_eq!(freeze.locked_countdown_ids, vec![dc_id]);

    let frozen_err = env
        .repo
        .execute_transfer(
            &env.users.admin,
            &TransferExecuteInput {
                transfer_id: Uuid::new_v4(),
                instance_ids: vec![inst_locked],
                target_user_id: env.users.bob.user_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                rebind_ssh_key_id: None,
                reason: None,
                conflict_policy: TransferConflictPolicy::default(),
                source_ip: None,
                request_id: None,
            },
            None,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(frozen_err.code, ErrorCode::ResourceConflict);

    // Complete transfer using the matching `freeze_tid` -> cancels countdown & stamps `ownership_transfer_id`.
    let completed = env
        .service
        .execute_transfer(
            &env.users.admin,
            &TransferExecuteInput {
                transfer_id: freeze_tid,
                instance_ids: vec![inst_locked],
                target_user_id: env.users.bob.user_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                rebind_ssh_key_id: None,
                reason: Some("freeze-rollback".to_string()),
                conflict_policy: TransferConflictPolicy {
                    expected_transfer_id: Some(freeze_tid),
                    ..Default::default()
                },
                source_ip: None,
                request_id: Some("req_complete".to_string()),
            },
            Some(&tok_rb),
        )
        .await?;
    assert_eq!(completed.cancelled_destruction_ids, vec![dc_id]);

    let dc_row = sqlx::query(
        "SELECT status, tenant_user_id, evidence_payload FROM destruction_countdowns WHERE id = $1",
    )
    .bind(dc_id)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(dc_row.get::<String, _>("status"), "cancelled");
    assert_eq!(
        dc_row.get::<Uuid, _>("tenant_user_id"),
        env.users.bob.user_id.0
    );
    let ev: Value = dc_row.get("evidence_payload");
    assert_eq!(ev["ownership_transfer_id"], freeze_tid.to_string());

    env.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn t05_immediate_post_transfer_access_revocation_404_and_tenant_isolated_search(
) -> anyhow::Result<()> {
    let env = D31TestEnv::setup(dt(2026, 4, 5, 8, 0, 0)).await?;
    let mut sse_rx = env.broadcaster.subscribe();

    // Seed Alice's instance + private template + static IP + disk + DNS + schedule + job,
    // plus Bob's separate private template + instance, and Readonly's own instance.
    let alice_inst = env
        .seed_instance(
            env.users.alice.user_id,
            env.account_id,
            "us-east-1",
            "phoenix-shared-token",
        )
        .await?;
    let alice_keep_tmpl = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO instance_templates (id, tenant_user_id, cloud_account_id, name, region, platform, blueprint_id, bundle_id)
         VALUES ($1, $2, $3, 'phoenix-alice-tmpl', 'us-east-1', 'linux', 'ubuntu_22_04', 'nano_2_0')",
    )
    .bind(alice_keep_tmpl)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .execute(&env.admin_pool)
    .await?;

    let sip_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO static_ips (id, tenant_user_id, cloud_account_id, region, cloud_name, ip_address, attached_instance_id, is_idle)
         VALUES ($1, $2, $3, 'us-east-1', 'phoenix-sip', '203.0.113.55', $4, false)",
    )
    .bind(sip_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(alice_inst.0)
    .execute(&env.admin_pool)
    .await?;

    let disk_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO attached_disks (id, tenant_user_id, cloud_account_id, region, attached_instance_id, cloud_name, size_gb, state)
         VALUES ($1, $2, $3, 'us-east-1', $4, 'phoenix-disk', 64, 'in_use')",
    )
    .bind(disk_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(alice_inst.0)
    .execute(&env.admin_pool)
    .await?;

    let dns_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO dns_bindings (id, tenant_user_id, cloud_account_id, instance_id, resource_generation, dns_provider_id, dns_zone_grant_id, fqdn, record_mode, status)
         VALUES ($1, $2, $3, $4, 1, $5, $6, 'phoenix.example.com', 'a_only', 'synced')",
    )
    .bind(dns_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(alice_inst.0)
    .bind(env.dns_provider_id)
    .bind(env.alice_dns_grant_id)
    .execute(&env.admin_pool)
    .await?;

    let sched_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO automation_schedules (id, tenant_user_id, cloud_account_id, instance_id, resource_generation, name, schedule_type, action_type, cron_expr)
         VALUES ($1, $2, $3, $4, 1, 'phoenix-sched', 'cron', 'reboot', '0 4 * * *')",
    )
    .bind(sched_id)
    .bind(env.users.alice.user_id.0)
    .bind(env.account_id.0)
    .bind(alice_inst.0)
    .execute(&env.admin_pool)
    .await?;

    // Grant readonly_u access to account_id and seed an instance owned by readonly_u.
    sqlx::query(
        "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, allowed_regions, status, granted_by_user_id)
         VALUES ($1, $2, ARRAY[]::text[], ARRAY['us-east-1'], 'active', $3)",
    )
    .bind(env.users.readonly_u.user_id.0)
    .bind(env.account_id.0)
    .bind(env.users.admin.user_id.0)
    .execute(&env.admin_pool)
    .await?;
    let _ro_inst = env
        .seed_instance(
            env.users.readonly_u.user_id,
            env.account_id,
            "us-east-1",
            "readonly-isolated-box",
        )
        .await?;

    // Execute transfer Alice -> Bob.
    let scope_refs = canonical_ownership_transfer_scope(&[(alice_inst, 1)]);
    let params_val = canonical_ownership_transfer_params(
        env.users.bob.user_id,
        OwnershipTransferMode::InPlaceRetain,
        None,
        Some("isolation-check"),
    );
    let tok = env
        .seed_confirmation_token(
            env.users.admin.user_id,
            ACTION_OWNERSHIP_TRANSFER,
            &scope_refs,
            &params_val,
            env.clock.now_utc() + ChronoDuration::minutes(5),
        )
        .await?;

    let outcome = env
        .service
        .execute_transfer(
            &env.users.admin,
            &TransferExecuteInput {
                transfer_id: Uuid::new_v4(),
                instance_ids: vec![alice_inst],
                target_user_id: env.users.bob.user_id,
                mode: OwnershipTransferMode::InPlaceRetain,
                rebind_ssh_key_id: None,
                reason: Some("isolation-check".to_string()),
                conflict_policy: TransferConflictPolicy::default(),
                source_ip: None,
                request_id: Some("req_iso".to_string()),
            },
            Some(&tok),
        )
        .await?;
    assert_eq!(outcome.transferred_instance_ids, vec![alice_inst]);

    // SSE revocation event fired for Alice.
    let notice = sse_rx.try_recv()?;
    assert_eq!(notice.user_id, env.users.alice.user_id);
    assert_eq!(notice.instance_id, Some(alice_inst));

    // Zero-leakage post-transfer verification!
    let access_check = env
        .service
        .verify_post_transfer_isolation(
            &env.users.alice,
            &env.users.bob,
            &[alice_inst],
            Some("phoenix"),
        )
        .await?;
    assert!(access_check.zero_leakage_verified);
    assert_eq!(access_check.old_owner_visible_instances, 0);
    assert_eq!(access_check.old_owner_visible_static_ips, 0);
    assert_eq!(access_check.old_owner_visible_disks, 0);
    assert_eq!(access_check.old_owner_visible_dns_bindings, 0);
    assert_eq!(access_check.old_owner_visible_schedules, 0);
    assert_eq!(access_check.old_owner_search_hits, 0);

    // Previous owner Alice immediately gets 404 NotFound via C02AuthzService!
    let c02_repo = C02Repo::new(env.pools.app.clone()).with_system_pool(env.pools.system.clone());
    let authz = C02AuthzService::new(c02_repo, env.broadcaster.clone());
    let alice_authz_err = authz
        .authorize_instance_action(
            &PrincipalAuthzState::from(&env.users.alice),
            alice_inst,
            AuthzAction::StartInstance,
            env.clock.now_utc(),
        )
        .await
        .unwrap_err();
    assert_eq!(alice_authz_err.code, ErrorCode::NotFound);
    assert_eq!(alice_authz_err.code.http_status(), 404);

    // HTTP check: third user (`charlie`) MUST receive `404 NotFound` on `/api/v1/instances/{id}/ownership-history`.
    let (st_charlie_404, _, _) = env
        .send_http(
            Method::GET,
            &format!("/api/v1/instances/{}/ownership-history", alice_inst.0),
            Some("tok_charlie"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_charlie_404, StatusCode::NOT_FOUND);

    // Tenant-isolated global search across all 9 entity kinds:
    let alice_search = env
        .repo
        .search_global(&DbContext::for_principal(&env.users.alice), "phoenix", 50)
        .await?;
    let alice_kinds: Vec<&str> = alice_search
        .results
        .iter()
        .map(|r| r.kind.as_str())
        .collect();
    assert_eq!(alice_kinds, vec!["template"]);
    assert_eq!(alice_search.results[0].id, alice_keep_tmpl.to_string());

    let bob_search = env
        .repo
        .search_global(&DbContext::for_principal(&env.users.bob), "phoenix", 50)
        .await?;
    let bob_ids: Vec<&str> = bob_search.results.iter().map(|r| r.id.as_str()).collect();
    assert!(bob_ids.contains(&alice_inst.0.to_string().as_str()));
    assert!(bob_ids.contains(&sip_id.to_string().as_str()));
    assert!(bob_ids.contains(&disk_id.to_string().as_str()));
    assert!(bob_ids.contains(&dns_id.to_string().as_str()));
    assert!(bob_ids.contains(&sched_id.to_string().as_str()));
    // Bob NEVER sees Alice's private template or any user records.
    assert!(!bob_ids.contains(&alice_keep_tmpl.to_string().as_str()));
    assert!(!bob_search.results.iter().any(|r| r.kind == "user"));

    // Readonly user search: sees strictly own resources, never Alice/Bob/users.
    let ro_search = env
        .repo
        .search_global(
            &DbContext::for_principal(&env.users.readonly_u),
            "phoenix",
            50,
        )
        .await?;
    assert!(ro_search.results.is_empty());
    let ro_own = env
        .repo
        .search_global(
            &DbContext::for_principal(&env.users.readonly_u),
            "readonly-isolated",
            50,
        )
        .await?;
    assert_eq!(ro_own.results.len(), 1);
    assert_eq!(ro_own.results[0].kind, "instance");

    // SuperAdmin search: sees all tenants + users!
    let admin_search = env
        .repo
        .search_global(&DbContext::for_principal(&env.users.admin), "d31_alice", 50)
        .await?;
    assert!(admin_search
        .results
        .iter()
        .any(|r| r.kind == "user" && r.title == "d31_alice"));

    env.cleanup().await;
    Ok(())
}

#[allow(dead_code)]
fn _d31_test_date_marker() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 4, 1).unwrap()
}
