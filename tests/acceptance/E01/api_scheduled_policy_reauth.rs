use crate::harness::{make_sim_instance, synth_ak, synth_sk, E01Env};
use chrono::{Duration as ChronoDuration, Utc};
use cp_core::{Clock, ResourceGenerationRef, ResourceKind};
use cp_http::common::axum::http::{Method, StatusCode};
use serde_json::json;
use uuid::Uuid;

/// `API-01-007`: Scheduled tasks persist confirmed policy version & authorization scope,
/// and re-authorize at execution time without relying on expired 5-minute interactive credentials.
pub async fn api_scheduled_policy_reauth() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_sch", "admin_sch@e01.test", "AdminSchPass#2026!")
        .await?;
    let user_a = env
        .create_user_and_login(
            &admin,
            "sch_a",
            "sch_a@e01.test",
            "member",
            "SchAPass#2026!",
            vec!["*"],
        )
        .await?;

    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "sch-aws",
            &synth_ak("E01SCH0000000001"),
            &synth_sk("SCH1"),
        )
        .await?;
    env.grant_account_to_user(
        &admin,
        acc_id,
        user_a.user_id,
        &["us-east-1"],
        true,
        &["create", "start", "stop", "destroy"],
    )
    .await?;

    let inst_ok = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "sch-ok-cloud",
            "sch-ok-cloud",
        )
        .await?;
    let inst_revoked = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "sch-rev-cloud",
            "sch-rev-cloud",
        )
        .await?;
    let inst_ver_changed = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "sch-ver-cloud",
            "sch-ver-cloud",
        )
        .await?;
    for cname in ["sch-ok-cloud", "sch-rev-cloud", "sch-ver-cloud"] {
        let mut sim_i = make_sim_instance("us-east-1", cname, "nano_3_0", 33);
        sim_i.arn = format!("arn:aws:lightsail:us-east-1:123456789012:Instance/{cname}");
        env.sim_aws.seed_instance("123456789012", sim_i);
    }

    // Issue a 5-minute interactive confirmation token at t0 (simulating interactive confirmation at policy setup time).
    let interactive_conf = env
        .issue_confirmation_http(
            &user_a,
            "schedule.create",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_ok.to_string(),
                generation: 1,
            }],
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )
        .await?;
    assert!(interactive_conf.starts_with("cp_cnf_"));

    // Create 3 scheduled policies (version = 1) due in 2 hours (after interactive 5m credential expires).
    let run_at = t0 + ChronoDuration::hours(2);
    let sched_ok = Uuid::new_v4();
    let sched_ver = Uuid::new_v4();
    let sched_rev = Uuid::new_v4();
    for (sid, iid, sname) in [
        (sched_ok, inst_ok, "sch-ok"),
        (sched_ver, inst_ver_changed, "sch-ver"),
        (sched_rev, inst_revoked, "sch-rev"),
    ] {
        sqlx::query(
            "INSERT INTO automation_schedules (
                id, tenant_user_id, cloud_account_id, instance_id, resource_generation,
                name, schedule_type, action_type, run_at_utc, iana_timezone, is_paused, schedule_version, next_run_at
             ) VALUES ($1, $2, $3, $4, 1, $5, 'one_shot', 'stop', $6, 'UTC', false, 1, $6)",
        )
        .bind(sid)
        .bind(user_a.user_id)
        .bind(acc_id.0)
        .bind(iid)
        .bind(sname)
        .bind(run_at)
        .execute(&env.admin_pool)
        .await?;
    }

    // Advance SimClock 2 hours (far past 5m interactive confirmation TTL and reauth window!).
    env.advance_secs(2 * 3600 + 5);

    // Confirm interactive confirmation token is now rejected if someone tries to use it after 2h.
    let (st_expired_reauth, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/confirmations",
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            Some("https://localhost"),
            &[],
            Some(json!({
                "action": "instance.stop",
                "resources": [{"resource_type": "instance", "resource_id": inst_ok.to_string(), "generation": 1}],
                "params_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            })),
        )
        .await?;
    assert_eq!(st_expired_reauth, StatusCode::FORBIDDEN);

    // Case 1: Active policy (version=1) & active grant after 2 hours -> scheduled execution succeeds WITHOUT expired interactive creds!
    let job_ok = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (
            id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation,
            policy_version, action_type, trigger_source, status, input_ref, created_at, updated_at
         ) VALUES ($1, $2, $2, $3, $4, 1, 1, 'stop_instance', 'schedule', 'queued', $5, $6, $6)",
    )
    .bind(job_ok)
    .bind(user_a.user_id)
    .bind(acc_id.0)
    .bind(inst_ok)
    .bind(json!({"policy_id": sched_ok.to_string(), "expected_grant_version": 1}))
    .bind(env.sim_clock.now_utc())
    .execute(&env.admin_pool)
    .await?;

    // Case 2: Reusing expired interactive confirmation_token inside a scheduled job MUST be rejected!
    let job_reused_tok = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (
            id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation,
            policy_version, action_type, trigger_source, status, input_ref, created_at, updated_at
         ) VALUES ($1, $2, $2, $3, $4, 1, 1, 'stop_instance', 'schedule', 'queued', $5, $6, $6)",
    )
    .bind(job_reused_tok)
    .bind(user_a.user_id)
    .bind(acc_id.0)
    .bind(inst_ok)
    .bind(json!({"policy_id": sched_ok.to_string(), "confirmation_token": interactive_conf}))
    .bind(env.sim_clock.now_utc())
    .execute(&env.admin_pool)
    .await?;

    // Case 3: Policy version bumped (1 -> 2) before execution -> job with persisted policy_version=1 MUST be blocked!
    sqlx::query("UPDATE automation_schedules SET schedule_version = 2 WHERE id = $1")
        .bind(sched_ver)
        .execute(&env.admin_pool)
        .await?;
    let job_ver = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (
            id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation,
            policy_version, action_type, trigger_source, status, input_ref, created_at, updated_at
         ) VALUES ($1, $2, $2, $3, $4, 1, 1, 'stop_instance', 'schedule', 'queued', $5, $6, $6)",
    )
    .bind(job_ver)
    .bind(user_a.user_id)
    .bind(acc_id.0)
    .bind(inst_ver_changed)
    .bind(json!({"policy_id": sched_ver.to_string()}))
    .bind(env.sim_clock.now_utc())
    .execute(&env.admin_pool)
    .await?;

    env.run_job_worker_once().await?;

    let st_ok: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_ok)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(
        st_ok, "succeeded",
        "valid persisted policy must execute after 2h without interactive creds"
    );

    let st_reused: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_reused_tok)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_ne!(
        st_reused, "succeeded",
        "scheduled job must never reuse interactive confirmation token"
    );

    let st_ver: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_ver)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_ne!(
        st_ver, "succeeded",
        "changed policy version must block scheduled execution"
    );

    // Case 4: Revoking user's authorization before scheduled execution -> execution-time reauth blocks with 0 cloud calls!
    sqlx::query("UPDATE user_account_grants SET status = 'revoked', grant_version = grant_version + 1 WHERE tenant_user_id = $1 AND cloud_account_id = $2")
        .bind(user_a.user_id)
        .bind(acc_id.0)
        .execute(&env.admin_pool)
        .await?;

    let job_rev = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (
            id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation,
            policy_version, action_type, trigger_source, status, input_ref, created_at, updated_at
         ) VALUES ($1, $2, $2, $3, $4, 1, 1, 'stop_instance', 'schedule', 'queued', $5, $6, $6)",
    )
    .bind(job_rev)
    .bind(user_a.user_id)
    .bind(acc_id.0)
    .bind(inst_revoked)
    .bind(json!({"policy_id": sched_rev.to_string(), "expected_grant_version": 1}))
    .bind(env.sim_clock.now_utc())
    .execute(&env.admin_pool)
    .await?;

    env.sim_aws.clear_recorded_calls();
    env.run_job_worker_once().await?;
    let st_rev: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job_rev)
        .fetch_one(&env.admin_pool)
        .await?;
    assert_ne!(
        st_rev, "succeeded",
        "revoked grant must block scheduled execution"
    );
    assert_eq!(
        env.sim_aws.recorded_calls().len(),
        0,
        "blocked scheduled job must make 0 cloud calls"
    );

    env.shutdown().await;
    Ok(())
}
