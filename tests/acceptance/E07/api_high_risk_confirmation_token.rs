use crate::harness::E07Env;
use chrono::{Duration as ChronoDuration, Utc};
use cp_http::common::{
    canonical_params_digest_str, IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER,
};
use cp_sim::reqwest::{Method, StatusCode};
use serde_json::json;

#[tokio::test]
async fn api_high_risk_confirmation_token() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now() - ChronoDuration::seconds(40), false).await?;
    let (mut admin, _) = env
        .bootstrap_admin("e07_conf_admin", "AdminPass!2026#E07", true)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-conf-m1").await?;
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_conf_a", "member", "UserAPass!2026#E07")
        .await?;
    let (user_b_id, mut user_b) = env
        .create_user(&mut admin, "e07_conf_b", "member", "UserBPass!2026#E07")
        .await?;

    // User A has destroy permission; User B has create/read WITHOUT destroy permission.
    env.set_user_quota_and_grant(
        &mut admin,
        &user_a_id,
        &acc_id,
        &["us-east-1"],
        10,
        true,
        true,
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

    let inst1 = env
        .create_instance_api(&mut user_a, &acc_id, "us-east-1", "e07-conf-v1", false)
        .await?;
    let inst1_id = inst1["id"].as_str().unwrap().to_string();
    let inst1_gen = inst1["generation"].as_i64().unwrap_or(1);

    let inst2 = env
        .create_instance_api(&mut user_a, &acc_id, "us-east-1", "e07-conf-v2", false)
        .await?;
    let inst2_id = inst2["id"].as_str().unwrap().to_string();
    let inst2_gen = inst2["generation"].as_i64().unwrap_or(1);

    let inst_b = env
        .create_instance_api(&mut user_b, &acc_id, "us-east-1", "e07-conf-vb", false)
        .await?;
    let inst_b_id = inst_b["id"].as_str().unwrap().to_string();
    let inst_b_gen = inst_b["generation"].as_i64().unwrap_or(1);

    user_a.reauth_password("UserAPass!2026#E07").await?;
    user_b.reauth_password("UserBPass!2026#E07").await?;

    let destroy_params = json!({
        "instance_id": inst1_id,
        "priority_lane": "protection_critical",
        "snapshot_before_destroy": false,
        "cleanup_dns": false,
        "cleanup_static_ip": false,
        "cleanup_disk_ids": [],
        "reason": null,
    });

    // 1. Missing X-Confirmation-Token -> 403 Forbidden (CONFIRMATION_REQUIRED)
    let (st_no_tok, no_tok_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst1_id}/actions"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-conf-notok")],
            Some(json!({
                "action": "destroy",
                "expected_generation": inst1_gen,
                "snapshot_before_destroy": false,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert_eq!(st_no_tok, StatusCode::FORBIDDEN, "{no_tok_body}");

    // User lacking destroy permission on their OWN instance -> 403 Forbidden
    let (st_no_perm, no_perm_body) = user_b
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst_b_id}/actions"),
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-conf-noperm")],
            Some(json!({
                "action": "destroy",
                "expected_generation": inst_b_gen,
                "snapshot_before_destroy": false,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert_eq!(st_no_perm, StatusCode::FORBIDDEN, "{no_perm_body}");

    // 2. Issue C_tok bound to User A, inst1 (generation=1), action=destroy, params_digest
    let c_tok = user_a
        .issue_confirmation(
            "destroy",
            vec![json!({
                "resource_type": "instance",
                "resource_id": inst1_id,
                "generation": inst1_gen,
            })],
            canonical_params_digest_str(&destroy_params)?,
        )
        .await?;

    // 3. Tampered parameters (snapshot_before_destroy: true) -> rejected (403/409), token NOT consumed
    let (st_bad_params, bad_params_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst1_id}/actions"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), c_tok.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-conf-badparams"),
            ],
            Some(json!({
                "action": "destroy",
                "expected_generation": inst1_gen,
                "snapshot_before_destroy": true,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert!(
        st_bad_params == StatusCode::FORBIDDEN || st_bad_params == StatusCode::CONFLICT,
        "tampered params must fail 403/409, got {st_bad_params}: {bad_params_body}"
    );

    // 4. Tampered resource / generation mismatch (using inst1's C_tok with inst2 or generation+1) -> rejected (403/409)
    let (st_bad_gen, bad_gen_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst1_id}/actions"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), c_tok.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-conf-badgen"),
            ],
            Some(json!({
                "action": "destroy",
                "expected_generation": inst1_gen + 1,
                "snapshot_before_destroy": false,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert!(
        st_bad_gen == StatusCode::FORBIDDEN || st_bad_gen == StatusCode::CONFLICT,
        "generation mismatch must fail 403/409, got {st_bad_gen}: {bad_gen_body}"
    );

    let (st_wrong_res, wrong_res_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst2_id}/actions"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), c_tok.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-conf-wrongres"),
            ],
            Some(json!({
                "action": "destroy",
                "expected_generation": inst2_gen,
                "snapshot_before_destroy": false,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert!(
        st_wrong_res == StatusCode::FORBIDDEN || st_wrong_res == StatusCode::CONFLICT,
        "wrong target resource must fail 403/409, got {st_wrong_res}: {wrong_res_body}"
    );

    // 5. Different user B submitting User A's C_tok -> rejected (403/404)
    let (st_other_user, other_user_body) = user_b
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst1_id}/actions"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), c_tok.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-conf-otheruser"),
            ],
            Some(json!({
                "action": "destroy",
                "expected_generation": inst1_gen,
                "snapshot_before_destroy": false,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert!(
        st_other_user == StatusCode::FORBIDDEN || st_other_user == StatusCode::NOT_FOUND,
        "other user replay of C_tok must fail, got {st_other_user}: {other_user_body}"
    );

    // 6. Advance SimClock 5m 01s -> C_tok itself expires (reauth again so reauth window doesn't mask token expiry)
    env.sim_clock.advance_seconds(301);
    user_a.reauth_password("UserAPass!2026#E07").await?;
    let (st_expired, expired_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst1_id}/actions"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), c_tok.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-conf-expired"),
            ],
            Some(json!({
                "action": "destroy",
                "expected_generation": inst1_gen,
                "snapshot_before_destroy": false,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert_eq!(
        st_expired,
        StatusCode::FORBIDDEN,
        "expired >5m confirmation token must be rejected: {expired_body}"
    );

    // 7. Issue fresh C_tok2, test generation bump rejection when DB resource_generation becomes 2,
    //    then issue C_tok3 for generation=2, consume ONCE (202), and verify second replay is rejected (single-use).
    let c_tok2 = user_a
        .issue_confirmation(
            "destroy",
            vec![json!({
                "resource_type": "instance",
                "resource_id": inst1_id,
                "generation": inst1_gen,
            })],
            canonical_params_digest_str(&destroy_params)?,
        )
        .await?;

    sqlx::query("UPDATE instances SET resource_generation = resource_generation + 1 WHERE id = $1")
        .bind(uuid::Uuid::parse_str(&inst1_id)?)
        .execute(&env.admin_pool)
        .await?;

    let (st_gen_bumped, gen_bumped_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst1_id}/actions"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), c_tok2.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-conf-genbumped"),
            ],
            Some(json!({
                "action": "destroy",
                "expected_generation": inst1_gen,
                "snapshot_before_destroy": false,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert!(
        st_gen_bumped == StatusCode::CONFLICT || st_gen_bumped == StatusCode::FORBIDDEN,
        "stale generation=1 token against generation=2 instance must fail 409/403, got {st_gen_bumped}: {gen_bumped_body}"
    );

    let new_gen = inst1_gen + 1;
    let c_tok3 = user_a
        .issue_confirmation(
            "destroy",
            vec![json!({
                "resource_type": "instance",
                "resource_id": inst1_id,
                "generation": new_gen,
            })],
            canonical_params_digest_str(&destroy_params)?,
        )
        .await?;

    let (st_ok, ok_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst1_id}/actions"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), c_tok3.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-conf-consume-once"),
            ],
            Some(json!({
                "action": "destroy",
                "expected_generation": new_gen,
                "snapshot_before_destroy": false,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert_eq!(st_ok, StatusCode::ACCEPTED, "{ok_body}");
    env.drain_jobs().await?;

    // Second submission of already-consumed c_tok3 against inst2 (or inst1 with new idempotency key) -> rejected
    let (st_replay, replay_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/instances/{inst1_id}/actions"),
            &[
                (X_CONFIRMATION_TOKEN_HEADER.as_str(), c_tok3.as_str()),
                (IDEMPOTENCY_KEY_HEADER.as_str(), "e07-conf-consume-twice"),
            ],
            Some(json!({
                "action": "destroy",
                "expected_generation": new_gen,
                "snapshot_before_destroy": false,
                "cleanup_dns": false,
                "cleanup_static_ip": false,
            })),
        )
        .await?;
    assert!(
        st_replay == StatusCode::FORBIDDEN
            || st_replay == StatusCode::CONFLICT
            || st_replay == StatusCode::NOT_FOUND,
        "replaying single-use C_tok3 must be rejected, got {st_replay}: {replay_body}"
    );

    env.teardown().await;
    Ok(())
}
