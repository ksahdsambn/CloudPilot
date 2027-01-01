use crate::harness::{ApiSession, E07Env};
use chrono::{Duration as ChronoDuration, Utc};
use cp_core::Clock;
use cp_domain::authz::default_actions_for_can_create;
use cp_http::common::{canonical_request_digest, X_CONFIRMATION_TOKEN_HEADER};
use cp_sim::reqwest::{header, Method, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

#[tokio::test]
async fn api_token_lifecycle_and_ceiling() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now() - ChronoDuration::seconds(160), false).await?;
    let (mut admin, _) = env
        .bootstrap_admin("e07_tok_admin", "AdminPass!2026#E07", true)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-tok-m1").await?;
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_tok_a", "member", "UserAPass!2026#E07")
        .await?;

    // Grant User A read+create on Mode 1 account WITHOUT destroy permission.
    env.set_user_quota_and_grant(
        &mut admin,
        &user_a_id,
        &acc_id,
        &["us-east-1"],
        5,
        true,
        false,
    )
    .await?;

    // 1. Create read-only token (TTL=1h, rate_limit_per_min=3).
    let exp = env.sim_clock.now_utc() + ChronoDuration::hours(1);
    let (st_create, hdr_create, created) = user_a
        .req_raw(
            Method::POST,
            "/api/v1/api-tokens",
            &[],
            Some(json!({
                "name": "e07-readonly-tok",
                "scopes": ["instances:read", "tokens:read"],
                "expires_at": exp,
                "rate_limit_per_min": 3,
            })),
        )
        .await?;
    assert_eq!(st_create, StatusCode::CREATED, "body={created}");
    assert_eq!(
        hdr_create
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let token_id: Uuid = created["token"]["id"].as_str().unwrap().parse()?;
    let prefix = created["token"]["prefix"].as_str().unwrap().to_string();
    let secret = created["plaintext_secret"].as_str().unwrap().to_string();
    assert!(secret.starts_with("cp_tok_"));
    assert!(prefix.ends_with("..."));
    assert_ne!(prefix, secret);

    // 2. List tokens: plaintext never shown again; last_used_at initially null.
    let (st_list1, list1) = user_a
        .req(Method::GET, "/api/v1/api-tokens", &[], None)
        .await?;
    assert_eq!(st_list1, StatusCode::OK);
    let item1 = list1["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == token_id.to_string())
        .expect("created token in list");
    assert!(item1.get("plaintext_secret").is_none());
    assert_eq!(item1["prefix"], prefix);
    assert!(item1["last_used_at"].is_null());

    // 3. Use read token on GET /api/v1/instances -> 200 OK; updates last_used_at.
    let mut tok_sess = ApiSession::with_bearer(env.base_url.clone(), secret.clone())?;
    let (st_get_inst, _) = tok_sess
        .req(Method::GET, "/api/v1/instances", &[], None)
        .await?;
    assert_eq!(st_get_inst, StatusCode::OK);

    let (st_list2, list2) = user_a
        .req(Method::GET, "/api/v1/api-tokens", &[], None)
        .await?;
    assert_eq!(st_list2, StatusCode::OK);
    let item2 = list2["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == token_id.to_string())
        .unwrap();
    assert!(
        item2["last_used_at"].is_string(),
        "expected last_used_at to be populated after token use: {item2}"
    );

    // 4. Read-only token calling mutating write endpoint -> 403 Forbidden.
    let (st_write_denied, write_err) = tok_sess
        .req(
            Method::POST,
            "/api/v1/instances",
            &[("idempotency-key", "e07-tok-write-denied")],
            Some(json!({
                "account_id": acc_id,
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "denied",
                "count": 1
            })),
        )
        .await?;
    assert_eq!(st_write_denied, StatusCode::FORBIDDEN, "{write_err}");

    // 5. Creating a token with scope exceeding user's ceiling (admin / destroy) -> 403 Forbidden.
    for bad_scope in ["admin", "instances:destroy"] {
        let (st_ceil, ceil_err) = user_a
            .req(
                Method::POST,
                "/api/v1/api-tokens",
                &[],
                Some(json!({
                    "name": format!("over-ceiling-{bad_scope}"),
                    "scopes": [bad_scope],
                    "expires_at": exp,
                })),
            )
            .await?;
        assert_eq!(
            st_ceil,
            StatusCode::FORBIDDEN,
            "expected 403 for over-ceiling scope {bad_scope}, got {st_ceil}: {ceil_err}"
        );
    }

    // 6. Rate limit enforcement (3 req/min): advance clock first so clean window, hit 429 + Retry-After, recover after +61s.
    env.sim_clock.advance_seconds(61);
    for i in 0..3 {
        let (st_ok, _) = tok_sess
            .req(Method::GET, "/api/v1/instances", &[], None)
            .await?;
        assert_eq!(st_ok, StatusCode::OK, "request {i} within 3/min limit");
    }
    let (st_429, hdr_429, err_429) = tok_sess
        .req_raw(Method::GET, "/api/v1/instances", &[], None)
        .await?;
    assert_eq!(st_429, StatusCode::TOO_MANY_REQUESTS, "{err_429}");
    assert_eq!(err_429["code"], "RATE_LIMITED");
    assert_eq!(err_429["retryable"], true);
    let retry_after: u64 = hdr_429
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .expect("Retry-After header")
        .parse()?;
    assert!((1..=60).contains(&retry_after));

    env.sim_clock.advance_seconds(61);
    let (st_recovered, _) = tok_sess
        .req(Method::GET, "/api/v1/instances", &[], None)
        .await?;
    assert_eq!(st_recovered, StatusCode::OK);

    // 7. Rotate token -> old secret immediately fails with 401; new secret works.
    let (st_rot, rot_body) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/api-tokens/{token_id}/rotate"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_rot, StatusCode::OK, "{rot_body}");
    let rotated_id = rot_body["token"]["id"].as_str().unwrap().to_string();
    let rotated_secret = rot_body["plaintext_secret"].as_str().unwrap().to_string();
    assert_ne!(rotated_secret, secret);

    let (st_old_401, _) = tok_sess
        .req(Method::GET, "/api/v1/instances", &[], None)
        .await?;
    assert_eq!(st_old_401, StatusCode::UNAUTHORIZED);

    let mut rot_sess = ApiSession::with_bearer(env.base_url.clone(), rotated_secret)?;
    let (st_new_ok, _) = rot_sess
        .req(Method::GET, "/api/v1/instances", &[], None)
        .await?;
    assert_eq!(st_new_ok, StatusCode::OK);

    // 8. Revoke rotated token -> immediately 401 Unauthorized.
    let (st_rev, _) = user_a
        .req(
            Method::POST,
            &format!("/api/v1/api-tokens/{rotated_id}/revoke"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_rev, StatusCode::OK);
    let (st_rev_401, _) = rot_sess
        .req(Method::GET, "/api/v1/instances", &[], None)
        .await?;
    assert_eq!(st_rev_401, StatusCode::UNAUTHORIZED);

    // 9. Dynamic user ceiling reduction: issue write token while User A has can_create=true,
    //    then admin downgrades User A's grant to can_create=false -> existing token immediately 403 on create.
    let (_, write_tok_body) = user_a
        .req(
            Method::POST,
            "/api/v1/api-tokens",
            &[],
            Some(json!({
                "name": "e07-write-tok",
                "scopes": ["instances:read", "instances:write"],
                "expires_at": env.sim_clock.now_utc() + ChronoDuration::hours(1),
            })),
        )
        .await?;
    let write_secret = write_tok_body["plaintext_secret"]
        .as_str()
        .unwrap()
        .to_string();
    let mut write_tok_sess = ApiSession::with_bearer(env.base_url.clone(), write_secret)?;

    // Confirm write token succeeds before downgrade
    let (st_pre, pre_body) = write_tok_sess
        .req(
            Method::POST,
            "/api/v1/instances",
            &[("idempotency-key", "e07-tok-pre-downgrade")],
            Some(json!({
                "account_id": acc_id,
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "pre-down",
                "count": 1,
                "generate_new_key": true
            })),
        )
        .await?;
    assert_eq!(st_pre, StatusCode::ACCEPTED, "{pre_body}");
    env.drain_jobs().await?;

    // Admin re-auths and downgrades grant to can_create = false (read/power only, no create)
    admin.reauth_password("AdminPass!2026#E07").await?;
    let target = format!("{acc_id}/{user_a_id}");
    let actions = default_actions_for_can_create(false);
    let g_dig = canonical_request_digest(
        "put_account_grant",
        Some(&target),
        &json!({
            "allowed_regions": ["us-east-1"],
            "can_create": false,
            "allowed_actions": actions,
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
                "allowed_actions": actions,
            })),
        )
        .await?;
    assert_eq!(st_dg, StatusCode::OK, "{dg_body}");

    // Existing valid token now hits user's reduced authorization ceiling -> 403 Forbidden
    let (st_post_dg, post_dg_err) = write_tok_sess
        .req(
            Method::POST,
            "/api/v1/instances",
            &[("idempotency-key", "e07-tok-post-downgrade")],
            Some(json!({
                "account_id": acc_id,
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "post-down",
                "count": 1,
                "generate_new_key": true
            })),
        )
        .await?;
    assert_eq!(
        st_post_dg,
        StatusCode::FORBIDDEN,
        "expected existing token to be blocked after user ceiling lowered: {post_dg_err}"
    );

    env.teardown().await;
    Ok(())
}
