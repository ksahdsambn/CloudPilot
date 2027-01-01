use crate::harness::{ApiSession, E07Env};
use chrono::{Duration as ChronoDuration, Utc};
use cp_core::Clock;
use cp_http::common::{IDEMPOTENCY_KEY_HEADER, X_REQUEST_ID_HEADER};
use cp_sim::reqwest::{header, Method, StatusCode};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use uuid::Uuid;

fn assert_error_envelope(headers: &header::HeaderMap, body: &Value, expected_code: Option<&str>) {
    assert!(
        headers.get(X_REQUEST_ID_HEADER.as_str()).is_some(),
        "missing X-Request-Id header"
    );
    assert!(body["code"].is_string(), "missing error code: {body}");
    if let Some(c) = expected_code {
        assert_eq!(body["code"].as_str(), Some(c), "body={body}");
    }
    assert!(body["message"].is_string(), "missing error message: {body}");
    assert!(
        body["request_id"].is_string(),
        "missing error request_id: {body}"
    );
    assert!(
        body["retryable"].is_boolean(),
        "missing error retryable: {body}"
    );

    let raw = body.to_string();
    for forbidden in [
        "panicked at",
        "stack backtrace",
        "crates/cp-",
        "SELECT ",
        "INSERT ",
        "UPDATE ",
    ] {
        assert!(
            !raw.contains(forbidden),
            "error body leaked internal detail `{forbidden}`: {raw}"
        );
    }
}

#[tokio::test]
async fn api_status_pagination_errors() -> anyhow::Result<()> {
    let env = E07Env::start(Utc::now() - ChronoDuration::seconds(40), false).await?;
    let (mut admin, _) = env
        .bootstrap_admin("e07_stat_admin", "AdminPass!2026#E07", true)
        .await?;

    let acc_id = env.create_mode1_account(&mut admin, "e07-stat-m1").await?;
    let (user_a_id, mut user_a) = env
        .create_user(&mut admin, "e07_stat_a", "member", "UserAPass!2026#E07")
        .await?;
    let (user_b_id, mut user_b) = env
        .create_user(&mut admin, "e07_stat_b", "member", "UserBPass!2026#E07")
        .await?;
    let (_ro_id, mut user_ro) = env
        .create_user(&mut admin, "e07_stat_ro", "readonly", "UserRPass!2026#E07")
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

    // 201 Created (via POST /api/v1/api-tokens)
    let exp = env.sim_clock.now_utc() + ChronoDuration::hours(2);
    let (st_201, tok_body) = user_a
        .req(
            Method::POST,
            "/api/v1/api-tokens",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-stat-tok-rl")],
            Some(json!({
                "name": "e07-stat-rl-tok",
                "scopes": ["instances:read", "tokens:read"],
                "expires_at": exp,
                "rate_limit_per_min": 2,
            })),
        )
        .await?;
    assert_eq!(st_201, StatusCode::CREATED, "{tok_body}");
    let rl_secret = tok_body["plaintext_secret"].as_str().unwrap().to_string();

    // 202 Accepted (POST /api/v1/instances) with job_id, status, status_url
    let (st_202, body_202) = user_b
        .req(
            Method::POST,
            "/api/v1/instances",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-stat-create-b")],
            Some(json!({
                "account_id": acc_id,
                "region": "us-east-1",
                "availability_zone": "us-east-1a",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "e07-stat-b-vm",
                "count": 1,
                "generate_new_key": true,
            })),
        )
        .await?;
    assert_eq!(st_202, StatusCode::ACCEPTED, "{body_202}");
    assert!(body_202["job_id"].is_string());
    assert!(body_202["status"].is_string());
    let st_url_202 = body_202["status_url"].as_str().unwrap_or("");
    assert!(
        st_url_202.starts_with("/api/v1/jobs/")
            || st_url_202.starts_with("/api/v1/instances/batches/"),
        "unexpected 202 status_url: {body_202}"
    );
    env.drain_jobs().await?;

    let (_, b_insts) = user_b
        .req(Method::GET, "/api/v1/instances?limit=50", &[], None)
        .await?;
    let b_inst_id = b_insts["items"][0]["id"].as_str().unwrap().to_string();

    // 200 OK
    let (st_200, body_200) = user_a
        .req(Method::GET, "/api/v1/instances", &[], None)
        .await?;
    assert_eq!(st_200, StatusCode::OK, "{body_200}");
    assert_eq!(body_200["pagination"]["limit"], 50, "default page_size=50");

    // 401 Unauthorized
    let mut anon = ApiSession::new(env.base_url.clone())?;
    let (st_401, hdr_401, body_401) = anon
        .req_raw(Method::GET, "/api/v1/instances", &[], None)
        .await?;
    assert_eq!(st_401, StatusCode::UNAUTHORIZED);
    assert_error_envelope(&hdr_401, &body_401, Some("UNAUTHENTICATED"));

    // 403 Forbidden (readonly user attempting write, member calling admin users list)
    let (st_403_ro, hdr_403_ro, body_403_ro) = user_ro
        .req_raw(
            Method::POST,
            "/api/v1/instances",
            &[],
            Some(json!({
                "account_id": acc_id,
                "region": "us-east-1",
                "bundle_id": "nano_3_0",
                "blueprint_id": "ubuntu_24_04",
                "name_prefix": "ro-denied",
                "count": 1
            })),
        )
        .await?;
    assert_eq!(st_403_ro, StatusCode::FORBIDDEN);
    assert_error_envelope(&hdr_403_ro, &body_403_ro, Some("FORBIDDEN"));

    let (st_403_adm, hdr_403_adm, body_403_adm) = user_a
        .req_raw(Method::GET, "/api/v1/users", &[], None)
        .await?;
    assert_eq!(st_403_adm, StatusCode::FORBIDDEN);
    assert_error_envelope(&hdr_403_adm, &body_403_adm, Some("FORBIDDEN"));

    // 404 Not Found anti-probing uniformity:
    // User A requesting non-existent UUID vs User B's existing instance MUST both return 404 NOT_FOUND with identical message.
    let missing_id = Uuid::new_v4();
    let (st_404_missing, hdr_404_m, body_404_m) = user_a
        .req_raw(
            Method::GET,
            &format!("/api/v1/instances/{missing_id}"),
            &[],
            None,
        )
        .await?;
    let (st_404_other, hdr_404_o, body_404_o) = user_a
        .req_raw(
            Method::GET,
            &format!("/api/v1/instances/{b_inst_id}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_404_missing, StatusCode::NOT_FOUND);
    assert_eq!(st_404_other, StatusCode::NOT_FOUND);
    assert_error_envelope(&hdr_404_m, &body_404_m, Some("NOT_FOUND"));
    assert_error_envelope(&hdr_404_o, &body_404_o, Some("NOT_FOUND"));
    assert_eq!(
        body_404_m["message"], body_404_o["message"],
        "404 anti-probing: cross-tenant vs non-existent must be indistinguishable"
    );

    // 409 Conflict (Idempotency-Key reused with different payload)
    let (st_409, hdr_409, body_409) = user_a
        .req_raw(
            Method::POST,
            "/api/v1/api-tokens",
            &[(IDEMPOTENCY_KEY_HEADER.as_str(), "e07-stat-tok-rl")],
            Some(json!({
                "name": "e07-different-name",
                "scopes": ["tokens:read"],
                "expires_at": exp,
            })),
        )
        .await?;
    assert_eq!(st_409, StatusCode::CONFLICT);
    assert_error_envelope(&hdr_409, &body_409, Some("IDEMPOTENCY_KEY_CONFLICT"));

    // 422 Unprocessable Entity (limit > 200 and invalid token name)
    let (st_422_lim, hdr_422_lim, body_422_lim) = user_a
        .req_raw(Method::GET, "/api/v1/api-tokens?limit=201", &[], None)
        .await?;
    assert_eq!(st_422_lim, StatusCode::UNPROCESSABLE_ENTITY);
    assert_error_envelope(&hdr_422_lim, &body_422_lim, Some("VALIDATION_ERROR"));

    let (st_422_name, hdr_422_name, body_422_name) = user_a
        .req_raw(
            Method::POST,
            "/api/v1/api-tokens",
            &[],
            Some(json!({
                "name": "",
                "scopes": ["tokens:read"],
                "expires_at": exp,
            })),
        )
        .await?;
    assert_eq!(st_422_name, StatusCode::UNPROCESSABLE_ENTITY);
    assert_error_envelope(&hdr_422_name, &body_422_name, Some("VALIDATION_ERROR"));

    // 429 Too Many Requests with Retry-After header
    let mut rl_sess = ApiSession::with_bearer(env.base_url.clone(), rl_secret)?;
    for _ in 0..2 {
        let (st, _) = rl_sess
            .req(Method::GET, "/api/v1/api-tokens", &[], None)
            .await?;
        assert_eq!(st, StatusCode::OK);
    }
    let (st_429, hdr_429, body_429) = rl_sess
        .req_raw(Method::GET, "/api/v1/api-tokens", &[], None)
        .await?;
    assert_eq!(st_429, StatusCode::TOO_MANY_REQUESTS);
    assert_error_envelope(&hdr_429, &body_429, Some("RATE_LIMITED"));
    assert_eq!(body_429["retryable"], true);
    assert!(
        hdr_429.get(header::RETRY_AFTER).is_some(),
        "429 MUST include Retry-After header"
    );

    // Pagination boundary + stable keyset pagination under concurrent insert:
    // Create 4 more tokens (total 5) with distinct SimClock timestamps, fetch page 1 (limit=3),
    // insert a 6th newer token, then fetch page 2 using cursor -> zero duplicates, zero missed older rows.
    for i in 1..=4 {
        env.sim_clock.advance_seconds(2);
        let (st, _) = user_a
            .req(
                Method::POST,
                "/api/v1/api-tokens",
                &[],
                Some(json!({
                    "name": format!("e07-page-tok-{i}"),
                    "scopes": ["tokens:read"],
                    "expires_at": env.sim_clock.now_utc() + ChronoDuration::hours(2),
                })),
            )
            .await?;
        assert_eq!(st, StatusCode::CREATED);
    }

    // Verify default limit=50 and max=200 accepted
    let (st_def, def_body) = user_a
        .req(Method::GET, "/api/v1/api-tokens", &[], None)
        .await?;
    assert_eq!(st_def, StatusCode::OK);
    assert_eq!(def_body["pagination"]["limit"], 50);

    let (st_max, max_body) = user_a
        .req(Method::GET, "/api/v1/api-tokens?limit=200", &[], None)
        .await?;
    assert_eq!(st_max, StatusCode::OK);
    assert_eq!(max_body["pagination"]["limit"], 200);
    let baseline_ids: Vec<String> = max_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(baseline_ids.len(), 5);

    // Fetch Page 1 (limit=3)
    let (st_p1, p1) = user_a
        .req(Method::GET, "/api/v1/api-tokens?limit=3", &[], None)
        .await?;
    assert_eq!(st_p1, StatusCode::OK);
    let p1_ids: Vec<String> = p1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(p1_ids.len(), 3);
    let cursor = p1["pagination"]["next_cursor"]
        .as_str()
        .expect("next_cursor")
        .to_string();

    // Concurrent insert of a newer row between page 1 and page 2
    env.sim_clock.advance_seconds(2);
    let (st_new, _) = user_a
        .req(
            Method::POST,
            "/api/v1/api-tokens",
            &[],
            Some(json!({
                "name": "e07-page-tok-concurrent-newest",
                "scopes": ["tokens:read"],
                "expires_at": env.sim_clock.now_utc() + ChronoDuration::hours(2),
            })),
        )
        .await?;
    assert_eq!(st_new, StatusCode::CREATED);

    // Fetch Page 2 with cursor
    let (st_p2, p2) = user_a
        .req(
            Method::GET,
            &format!("/api/v1/api-tokens?limit=3&cursor={cursor}"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st_p2, StatusCode::OK);
    let p2_ids: Vec<String> = p2["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        p2_ids.len(),
        2,
        "expected remaining 2 baseline rows without drift: {p2}"
    );

    let mut combined = BTreeSet::new();
    for id in p1_ids.iter().chain(p2_ids.iter()) {
        assert!(
            combined.insert(id.clone()),
            "duplicate item across pages: {id}"
        );
    }
    let expected_set: BTreeSet<String> = baseline_ids.into_iter().collect();
    assert_eq!(
        combined, expected_set,
        "keyset pagination must neither duplicate nor skip items during concurrent insert"
    );

    env.teardown().await;
    Ok(())
}
