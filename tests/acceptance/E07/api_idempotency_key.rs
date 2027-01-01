use crate::harness::E07Env;
use chrono::{Duration as ChronoDuration, Utc};
use cp_core::Clock;
use cp_domain::authz::default_actions_for_can_create;
use cp_http::common::{
    canonical_request_digest, IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER,
    X_IDEMPOTENCY_REPLAYED_HEADER,
};
use cp_sim::reqwest::{Method, StatusCode};
use serde_json::{json, Value};

#[tokio::test]
async fn api_idempotency_key() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now() - ChronoDuration::seconds(40), false).await?;
    let (mut admin, _) = env
        .bootstrap_admin("e07_idem_admin", "AdminPass!2026#E07", true)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-idem-m1").await?;
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_idem_a", "member", "UserAPass!2026#E07")
        .await?;
    let (user_b_id, mut user_b) = env
        .create_user(&mut admin, "e07_idem_b", "member", "UserBPass!2026#E07")
        .await?;

    env.set_user_quota_and_grant(
        &mut admin,
        &user_a_id,
        &acc_id,
        &["us-east-1"],
        10,
        true,
        false,
    )
    .await?;
    env.set_user_quota_and_grant(
        &mut admin,
        &user_b_id,
        &acc_id,
        &["us-east-1"],
        10,
        true,
        false,
    )
    .await?;

    let inst_a = env
        .create_instance_api(&mut user_a, &acc_id, "us-east-1", "e07-idem-a", false)
        .await?;
    let inst_a_id = inst_a["id"].as_str().unwrap().to_string();

    let inst_b = env
        .create_instance_api(&mut user_b, &acc_id, "us-east-1", "e07-idem-b", false)
        .await?;
    let inst_b_id = inst_b["id"].as_str().unwrap().to_string();

    let idem_key = "e07-idem-key-k1";
    let action_path_a = format!("/api/v1/instances/{inst_a_id}/actions");
    let action_path_b = format!("/api/v1/instances/{inst_b_id}/actions");
    let body_k1 = json!({
        "action": "reboot",
        "reason": "e07 idem reboot k1",
    });

    // 1. User A initiates write with Idempotency-Key=K1 and completes to terminal state.
    let (st_init, hdr_init, init_body) = user_a
        .req_raw(
            Method::POST,
            &action_path_a,
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), idem_key)],
            Some(body_k1.clone()),
        )
        .await?;
    assert_eq!(st_init, StatusCode::ACCEPTED, "{init_body}");
    assert!(hdr_init
        .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
        .is_none());
    let orig_job_id = init_body["job_id"].as_str().unwrap().to_string();
    env.drain_jobs().await?;

    // 2. Same actor A + same params replay K1 -> returns original job_id, X-Idempotency-Replayed: true, zero duplicate side-effects.
    let (st_rep, hdr_rep, rep_body) = user_a
        .req_raw(
            Method::POST,
            &action_path_a,
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), idem_key)],
            Some(body_k1.clone()),
        )
        .await?;
    assert_eq!(st_rep, StatusCode::ACCEPTED, "{rep_body}");
    assert_eq!(
        hdr_rep
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(rep_body["job_id"], orig_job_id);

    let jobs_count_before: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE instance_id = $1")
            .bind(uuid::Uuid::parse_str(&inst_a_id)?)
            .fetch_one(&env.admin_pool)
            .await?;
    assert_eq!(
        jobs_count_before, 1,
        "replay must not enqueue duplicate job"
    );

    // 3. Same actor A + modified params with same K1 -> 409 Conflict.
    let (st_409, conflict_body) = user_a
        .req(
            Method::POST,
            &action_path_a,
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), idem_key)],
            Some(json!({
                "action": "reboot",
                "reason": "e07 idem modified reason",
            })),
        )
        .await?;
    assert_eq!(st_409, StatusCode::CONFLICT, "{conflict_body}");
    assert_eq!(conflict_body["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // 4. Different actor B using same K1 -> isolated per actor, does NOT hit A's record.
    let (st_b, hdr_b, body_b) = user_b
        .req_raw(
            Method::POST,
            &action_path_b,
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), idem_key)],
            Some(body_k1.clone()),
        )
        .await?;
    assert_eq!(st_b, StatusCode::ACCEPTED, "{body_b}");
    assert!(
        hdr_b.get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str()).is_none(),
        "actor B must not replay actor A's idempotency record"
    );
    let b_job_id = body_b["job_id"].as_str().unwrap().to_string();
    assert_ne!(b_job_id, orig_job_id);
    env.drain_jobs().await?;

    // 5. Revoke User A's power/reboot actions, then replay K1 with identical params -> checks current authz FIRST and returns 403.
    admin.reauth_password("AdminPass!2026#E07").await?;
    let target = format!("{acc_id}/{user_a_id}");
    let no_actions: Vec<String> = vec![];
    let g_dig = canonical_request_digest(
        "put_account_grant",
        Some(&target),
        &json!({
            "allowed_regions": ["us-east-1"],
            "can_create": false,
            "allowed_actions": no_actions,
            "allowed_bundles": Value::Null,
            "allowed_blueprints": Value::Null,
            "expires_at": Value::Null,
        }),
    )?;
    let g_conf = admin
        .issue_confirmation(
            "put_account_grant",
            vec![
                json!({ "resource_type": "account", "resource_id": acc_id, "generation": 1 }),
                json!({ "resource_type": "user", "resource_id": user_a_id, "generation": 1 }),
            ],
            g_dig,
        )
        .await?;
    let (st_dg, dg_body) = admin
        .req(
            Method::PUT,
            &format!("/api/v1/accounts/{acc_id}/grants/{user_a_id}"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), g_conf.as_str())],
            Some(json!({
                "allowed_regions": ["us-east-1"],
                "can_create": false,
                "allowed_actions": no_actions,
            })),
        )
        .await?;
    assert_eq!(st_dg, StatusCode::OK, "{dg_body}");

    let (st_revoked_replay, revoked_err) = user_a
        .req(
            Method::POST,
            &action_path_a,
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), idem_key)],
            Some(body_k1.clone()),
        )
        .await?;
    assert_eq!(
        st_revoked_replay,
        StatusCode::FORBIDDEN,
        "idempotency replay after permission revocation must return 403: {revoked_err}"
    );

    // 6. Restore User A's permissions, advance SimClock 12h (< 24h after terminal_at): still hits idempotency replay.
    let rw_actions = default_actions_for_can_create(true);
    let g_dig2 = canonical_request_digest(
        "put_account_grant",
        Some(&target),
        &json!({
            "allowed_regions": ["us-east-1"],
            "can_create": true,
            "allowed_actions": rw_actions,
            "allowed_bundles": Value::Null,
            "allowed_blueprints": Value::Null,
            "expires_at": Value::Null,
        }),
    )?;
    let g_conf2 = admin
        .issue_confirmation(
            "put_account_grant",
            vec![
                json!({ "resource_type": "account", "resource_id": acc_id, "generation": 1 }),
                json!({ "resource_type": "user", "resource_id": user_a_id, "generation": 1 }),
            ],
            g_dig2,
        )
        .await?;
    let (st_rs, _) = admin
        .req(
            Method::PUT,
            &format!("/api/v1/accounts/{acc_id}/grants/{user_a_id}"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), g_conf2.as_str())],
            Some(json!({
                "allowed_regions": ["us-east-1"],
                "can_create": true,
                "allowed_actions": rw_actions,
            })),
        )
        .await?;
    assert_eq!(st_rs, StatusCode::OK);

    env.sim_clock.advance(ChronoDuration::hours(12));
    user_a
        .login_password_and_optional_totp(
            "e07_idem_a",
            "UserAPass!2026#E07",
            None,
            env.sim_clock.now_utc(),
        )
        .await?;
    let (st_mid, hdr_mid, mid_body) = user_a
        .req_raw(
            Method::POST,
            &action_path_a,
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), idem_key)],
            Some(body_k1.clone()),
        )
        .await?;
    assert_eq!(st_mid, StatusCode::ACCEPTED, "{mid_body}");
    assert_eq!(
        hdr_mid
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(mid_body["job_id"], orig_job_id);

    // 7. Advance SimClock past 24h after terminal_at (+12h 05m => total 24h 05m).
    //    Verify idempotency record expired and replaying K1 starts a fresh job.
    env.sim_clock
        .advance(ChronoDuration::hours(12) + ChronoDuration::minutes(5));
    user_a
        .login_password_and_optional_totp(
            "e07_idem_a",
            "UserAPass!2026#E07",
            None,
            env.sim_clock.now_utc(),
        )
        .await?;
    let (st_exp, hdr_exp, exp_body) = user_a
        .req_raw(
            Method::POST,
            &action_path_a,
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), idem_key)],
            Some(body_k1),
        )
        .await?;
    assert_eq!(st_exp, StatusCode::ACCEPTED, "{exp_body}");
    assert!(
        hdr_exp
            .get(X_IDEMPOTENCY_REPLAYED_HEADER.as_str())
            .is_none(),
        "expired >24h idempotency key must execute as fresh command"
    );
    let new_job_id = exp_body["job_id"].as_str().unwrap().to_string();
    assert_ne!(new_job_id, orig_job_id);
    env.drain_jobs().await?;

    env.teardown().await;
    Ok(())
}
