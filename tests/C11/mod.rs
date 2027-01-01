//! Stage C task C11 real PostgreSQL 17 & Axum HTTP integration test suite.

mod harness;

use chrono::Duration;
use cloudpilot::runtime::{Body, TowerServiceExt};
use cp_core::vectors::canonical_params_digest;
use cp_core::{
    AuthIdentityType, AuthPrincipal, Clock, ErrorCode, ResourceGenerationRef, ResourceKind, Role,
    SessionId, UserId, UserStatus,
};
use cp_db::db::{begin_rls_tx, DbContext};
use cp_db::repos::c11::{C11Repo, UserGrantSnapshot};
use cp_domain::access::{
    authorize_api_token_action, compute_effective_token_scopes, verify_scheduled_policy_execution,
    AccessRequestMeta, AccessService, ConfirmationService, IssueConfirmationInput,
    ScheduledPolicyExecutionInput,
};
use cp_domain::authz::AuthzAction;
use cp_domain::identity::crypto::sha256_bytes;
use cp_http::common::axum::body::to_bytes;
use cp_http::common::http::header::CONTENT_TYPE;
use cp_http::common::http::{header::CACHE_CONTROL, header::RETRY_AFTER, Method, StatusCode};
use cp_http::common::{AppState, SESSION_COOKIE_NAME, X_CSRF_TOKEN_HEADER};
use cp_http::common::{
    AuthAuthenticator, AuthRequestMetadata, PresentedCredential, X_IDEMPOTENCY_REPLAYED_HEADER,
};
use cp_http::routes::c11::{router_with_state as c11_router_with_state, C11HttpState};
use harness::C11TestEnv;
use serde_json::{json, Value};
use sqlx::Row;
use std::sync::Arc;
use uuid::Uuid;

#[test]
fn c11_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[tokio::test]
async fn c11_api_token_lifecycle_masked_list_last_used_revoke_expiry_rotate_and_version_mismatch(
) -> anyhow::Result<()> {
    let env = C11TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let user_a = env
        .create_and_login_user(
            &admin,
            "alice",
            "alice@cloudpilot.local",
            "member",
            "AlicePassword123!",
        )
        .await?;
    let user_b = env
        .create_and_login_user(
            &admin,
            "bob",
            "bob@cloudpilot.local",
            "member",
            "BobPassword123!",
        )
        .await?;

    let exp = env.clock.now_utc() + Duration::hours(2);
    let (st, headers, created_body) = env
        .request(
            Method::POST,
            "/api/v1/api-tokens",
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            &[],
            Some(json!({
                "name": "ci-deploy",
                "scopes": ["tokens:read", "tokens:write", "instances:read"],
                "expires_at": exp,
                "rate_limit_per_min": 60,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED, "body={created_body}");
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let token_id: Uuid = created_body["token"]["id"].as_str().unwrap().parse()?;
    let prefix = created_body["token"]["prefix"].as_str().unwrap();
    let secret = created_body["plaintext_secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(secret.starts_with("cp_tok_"));
    assert!(prefix.starts_with("cp_tok_"));
    assert!(prefix.ends_with("..."));
    assert_ne!(prefix, secret);
    assert!(!secret.contains("..."));

    // Verify DB stores ONLY SHA-256 hash, never plaintext, and audit_logs contain zero secrets.
    let (stored_hash, audit_payloads): (Vec<u8>, Vec<Value>) = {
        let ctx = DbContext::for_user(UserId(user_a.user_id), Role::Member);
        let mut tx = begin_rls_tx(&env.pools.app, ctx).await?;
        let hash: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM api_tokens WHERE id = $1")
            .bind(token_id)
            .fetch_one(&mut *tx)
            .await?;
        let audits: Vec<Value> = sqlx::query_scalar(
            "SELECT after_state FROM audit_logs WHERE actor_user_id = $1 AND action LIKE 'api_token.%'",
        )
        .bind(user_a.user_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        (hash, audits)
    };
    assert_eq!(stored_hash, sha256_bytes(secret.as_bytes()));
    assert!(!audits_contain_secret(&audit_payloads, &secret));

    // List returns masked prefix only and null last_used_at initially.
    let (st, _, list_body) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            Some(&user_a.cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let items = list_body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["prefix"], prefix);
    assert!(items[0].get("plaintext_secret").is_none());
    assert!(items[0].get("token_hash").is_none());
    assert!(items[0]["last_used_at"].is_null());

    // Cross-user isolation: user B cannot see or mutate user A's token.
    let (st, _, list_b) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            Some(&user_b.cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_b["items"].as_array().unwrap().len(), 0);

    let (st, _, _) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/api-tokens/{token_id}"),
            Some(&user_b.cookie),
            Some(&user_b.csrf),
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Authenticate with Bearer token & verify last_used_at + last_used_ip updated.
    env.clock.advance_seconds(15);
    let (st, _, list_via_bearer) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&secret),
            &[("x-forwarded-for", "203.0.113.42")],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "body={list_via_bearer}");
    let (db_last_used_at, db_last_used_ip): (
        Option<chrono::DateTime<chrono::Utc>>,
        Option<String>,
    ) = {
        let ctx = DbContext::for_user(UserId(user_a.user_id), Role::Member);
        let mut tx = begin_rls_tx(&env.pools.app, ctx).await?;
        let r = sqlx::query(
            "SELECT last_used_at, host(last_used_ip) AS ip FROM api_tokens WHERE id = $1",
        )
        .bind(token_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        (r.get("last_used_at"), r.get("ip"))
    };
    assert_eq!(db_last_used_at, Some(env.clock.now_utc()));
    assert_eq!(db_last_used_ip.as_deref(), Some("203.0.113.42"));

    // Rotate atomically revokes old secret and returns new secret once.
    let (st, rot_headers, rot_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/api-tokens/{token_id}/rotate"),
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "body={rot_body}");
    assert_eq!(
        rot_headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let new_token_id: Uuid = rot_body["token"]["id"].as_str().unwrap().parse()?;
    let new_secret = rot_body["plaintext_secret"].as_str().unwrap().to_string();
    assert_ne!(new_token_id, token_id);
    assert_ne!(new_secret, secret);

    // Old secret rejected with 401; new secret accepted with 200.
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&secret),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&new_secret),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // Revoke via DELETE /api/v1/api-tokens/{id} immediately blocks bearer auth (401).
    let (st, _, rev_body) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/api-tokens/{new_token_id}"),
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rev_body["revoked"], true);

    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&new_secret),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Short-lived token expires when clock passes expires_at -> 401.
    let short_exp = env.clock.now_utc() + Duration::seconds(60);
    let (st, _, short_body) = env
        .request(
            Method::POST,
            "/api/v1/api-tokens",
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            &[],
            Some(json!({
                "name": "short-lived",
                "scopes": ["tokens:read"],
                "expires_at": short_exp,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let short_id: Uuid = short_body["token"]["id"].as_str().unwrap().parse()?;
    let short_secret = short_body["plaintext_secret"].as_str().unwrap().to_string();

    env.clock.advance_seconds(61);
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&short_secret),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Rotating an expired token is rejected.
    let (st, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/api-tokens/{short_id}/rotate"),
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Token version mismatch (users.token_version bumped) immediately rejects token (401).
    let (st, _, tv_body) = env
        .request(
            Method::POST,
            "/api/v1/api-tokens",
            Some(&user_a.cookie),
            Some(&user_a.csrf),
            None,
            &[],
            Some(json!({
                "name": "versioned-token",
                "scopes": ["tokens:read", "tokens:write"],
                "expires_at": env.clock.now_utc() + Duration::hours(1),
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let tv_id: Uuid = tv_body["token"]["id"].as_str().unwrap().parse()?;
    let tv_secret = tv_body["plaintext_secret"].as_str().unwrap().to_string();

    sqlx::query("UPDATE users SET token_version = token_version + 1 WHERE id = $1")
        .bind(user_a.user_id)
        .execute(&env.admin_pool)
        .await?;

    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&tv_secret),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Also verify POST /api/v1/api-tokens/{id}/revoke works when user has a valid session (user_b).
    let (st, _, b_tok) = env
        .request(
            Method::POST,
            "/api/v1/api-tokens",
            Some(&user_b.cookie),
            Some(&user_b.csrf),
            None,
            &[],
            Some(json!({
                "name": "b-token",
                "scopes": ["tokens:read"],
                "expires_at": env.clock.now_utc() + Duration::hours(1),
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let b_id: Uuid = b_tok["token"]["id"].as_str().unwrap().parse()?;
    let b_secret = b_tok["plaintext_secret"].as_str().unwrap().to_string();

    let (st, _, b_rev) = env
        .request(
            Method::POST,
            &format!("/api/v1/api-tokens/{b_id}/revoke"),
            Some(&user_b.cookie),
            Some(&user_b.csrf),
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b_rev["revoked"], true);
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&b_secret),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let _ = tv_id;

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn c11_api_token_scope_capping_by_role_and_grants() -> anyhow::Result<()> {
    let env = C11TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let member = env
        .create_and_login_user(
            &admin,
            "member1",
            "m1@cloudpilot.local",
            "member",
            "MemberPass123!",
        )
        .await?;
    let readonly = env
        .create_and_login_user(
            &admin,
            "reader1",
            "r1@cloudpilot.local",
            "readonly",
            "ReaderPass123!",
        )
        .await?;

    let exp = env.clock.now_utc() + Duration::hours(4);

    // 1. Readonly cannot create mutating or admin tokens (403); CAN create read token (201).
    for bad_scope in ["instances:write", "write", "admin", "*"] {
        let (st, _, _) = env
            .request(
                Method::POST,
                "/api/v1/api-tokens",
                Some(&readonly.cookie),
                Some(&readonly.csrf),
                None,
                &[],
                Some(json!({
                    "name": "ro-bad",
                    "scopes": [bad_scope],
                    "expires_at": exp,
                })),
            )
            .await?;
        assert_eq!(st, StatusCode::FORBIDDEN, "scope={bad_scope}");
    }

    let (st, _, ro_tok) = env
        .request(
            Method::POST,
            "/api/v1/api-tokens",
            Some(&readonly.cookie),
            Some(&readonly.csrf),
            None,
            &[],
            Some(json!({
                "name": "ro-good",
                "scopes": ["tokens:read", "instances:read"],
                "expires_at": exp,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED, "body={ro_tok}");
    let ro_secret = ro_tok["plaintext_secret"].as_str().unwrap().to_string();

    // Readonly token can read tokens list, cannot create/rotate/revoke tokens (403).
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&ro_secret),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&ro_secret),
            &[],
            Some(json!({
                "name": "nested",
                "scopes": ["read"],
                "expires_at": exp,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Grant member an account allowing ONLY ["start", "stop"] (no create, no destroy).
    let account_id = env
        .create_account_and_grant(
            admin.user_id,
            member.user_id,
            "111122223333",
            &["start", "stop"],
        )
        .await?;

    // Member cannot request super_admin scopes or ungranted create/destroy scopes.
    for bad_scope in [
        "*",
        "admin",
        "users:write",
        "instances:create",
        "instances:destroy",
    ] {
        let (st, _, _) = env
            .request(
                Method::POST,
                "/api/v1/api-tokens",
                Some(&member.cookie),
                Some(&member.csrf),
                None,
                &[],
                Some(json!({
                    "name": "member-bad",
                    "scopes": [bad_scope],
                    "expires_at": exp,
                })),
            )
            .await?;
        assert_eq!(st, StatusCode::FORBIDDEN, "scope={bad_scope}");
    }

    // Member creates a token with ["instances:read", "instances:write"] (notice NO tokens:read!).
    let (st, _, m_tok) = env
        .request(
            Method::POST,
            "/api/v1/api-tokens",
            Some(&member.cookie),
            Some(&member.csrf),
            None,
            &[],
            Some(json!({
                "name": "member-ops",
                "scopes": ["instances:read", "instances:write"],
                "expires_at": exp,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED, "body={m_tok}");
    let m_tok_id: Uuid = m_tok["token"]["id"].as_str().unwrap().parse()?;
    let m_secret = m_tok["plaintext_secret"].as_str().unwrap().to_string();

    // Narrowly scoped token cannot call GET /api/v1/api-tokens (missing tokens:read / read).
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&m_secret),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Authenticate via C11Authenticator and verify grant intersection: start allowed, destroy/create denied.
    let session = env
        .authenticator
        .authenticate(
            &PresentedCredential::BearerToken(m_secret.clone()),
            &AuthRequestMetadata::default(),
        )
        .await?;
    let grant = UserGrantSnapshot {
        cloud_account_id: account_id,
        allowed_actions: vec!["start".to_string(), "stop".to_string()],
        allowed_regions: None,
        grant_version: 1,
        expires_at: None,
    };
    assert!(authorize_api_token_action(
        &session.principal,
        "instances:write",
        AuthzAction::StartInstance,
        Some(&grant),
    )
    .is_ok());
    assert!(authorize_api_token_action(
        &session.principal,
        "instances:write",
        AuthzAction::DestroyInstance,
        Some(&grant),
    )
    .is_err());
    assert!(authorize_api_token_action(
        &session.principal,
        "instances:write",
        AuthzAction::CreateInstance,
        Some(&grant),
    )
    .is_err());

    // Revoke the member's DB grant -> AuthPrincipal scopes dynamically drop `instances:write`!
    sqlx::query("UPDATE user_account_grants SET status = 'revoked', revoked_at = now() WHERE tenant_user_id = $1")
        .bind(member.user_id)
        .execute(&env.admin_pool)
        .await?;

    let post_revoke = env
        .authenticator
        .authenticate(
            &PresentedCredential::BearerToken(m_secret.clone()),
            &AuthRequestMetadata::default(),
        )
        .await?;
    assert_eq!(post_revoke.principal.scopes, vec!["instances:read"]);
    assert!(!post_revoke.principal.has_scope("instances:write"));

    // Demote member to readonly without touching token -> role + effective scopes immediately reflect Readonly.
    sqlx::query("UPDATE users SET role = 'readonly' WHERE id = $1")
        .bind(member.user_id)
        .execute(&env.admin_pool)
        .await?;
    let post_demote = env
        .authenticator
        .authenticate(
            &PresentedCredential::BearerToken(m_secret),
            &AuthRequestMetadata::default(),
        )
        .await?;
    assert_eq!(post_demote.principal.role, Role::Readonly);
    assert_eq!(post_demote.principal.scopes, vec!["instances:read"]);

    let eff = compute_effective_token_scopes(
        &[
            "instances:read".to_string(),
            "instances:write".to_string(),
            "admin".to_string(),
        ],
        Role::Readonly,
        &[grant],
    );
    assert_eq!(eff, vec!["instances:read"]);
    let _ = m_tok_id;

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn c11_api_token_rate_limit_pagination_and_idempotency() -> anyhow::Result<()> {
    let env = C11TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let member = env
        .create_and_login_user(
            &admin,
            "ratelimit_u",
            "rl@cloudpilot.local",
            "member",
            "RateLimitPass123!",
        )
        .await?;

    let exp = env.clock.now_utc() + Duration::hours(3);

    // 1. Create rate-limited token (3 req/min) with Idempotency-Key.
    let idem_key = "idem-create-rl-token-001";
    let body_payload = json!({
        "name": "rl-token-alpha",
        "scopes": ["tokens:read", "tokens:write"],
        "expires_at": exp,
        "rate_limit_per_min": 3,
    });
    let (st, _, created) = env
        .request(
            Method::POST,
            "/api/v1/api-tokens",
            Some(&member.cookie),
            Some(&member.csrf),
            None,
            &[("idempotency-key", idem_key)],
            Some(body_payload.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let rl_secret = created["plaintext_secret"].as_str().unwrap().to_string();

    // Same Idempotency-Key + different payload -> 409 IDEMPOTENCY_KEY_CONFLICT.
    let (st, _, conflict_body) = env
        .request(
            Method::POST,
            "/api/v1/api-tokens",
            Some(&member.cookie),
            Some(&member.csrf),
            None,
            &[("idempotency-key", idem_key)],
            Some(json!({
                "name": "different-name",
                "scopes": ["tokens:read"],
                "expires_at": exp,
                "rate_limit_per_min": 3,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict_body["code"], "IDEMPOTENCY_KEY_CONFLICT");

    // Same Idempotency-Key + same payload -> replay with X-Idempotency-Replayed, zero secret in DB!
    let (st, replay_hdrs, replay_body) = env
        .request(
            Method::POST,
            "/api/v1/api-tokens",
            Some(&member.cookie),
            Some(&member.csrf),
            None,
            &[("idempotency-key", idem_key)],
            Some(body_payload),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(
        replay_hdrs
            .get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_ne!(
        replay_body["plaintext_secret"].as_str().unwrap(),
        rl_secret.as_str()
    );
    let stored_idem_bodies: Vec<Value> =
        sqlx::query_scalar("SELECT response_body FROM idempotency_keys WHERE actor_user_id = $1")
            .bind(member.user_id)
            .fetch_all(&env.admin_pool)
            .await?;
    assert!(!audits_contain_secret(&stored_idem_bodies, &rl_secret));

    // 2. Hit rate limit: 3 allowed, 4th -> 429 + Retry-After, then recover after 61s.
    for i in 0..3 {
        let (st, _, _) = env
            .request(
                Method::GET,
                "/api/v1/api-tokens",
                None,
                None,
                Some(&rl_secret),
                &[],
                None,
            )
            .await?;
        assert_eq!(st, StatusCode::OK, "request {i} should succeed");
    }
    let (st, rl_headers, rl_err) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&rl_secret),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rl_err["code"], "RATE_LIMITED");
    assert_eq!(rl_err["retryable"], true);
    let retry_after: u64 = rl_headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .parse()?;
    assert!((1..=60).contains(&retry_after));

    env.clock.advance_seconds(61);
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens",
            None,
            None,
            Some(&rl_secret),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // 3. Pagination bounds (50..=200) and stable keyset cursor across 5 tokens.
    for suffix in ["beta", "delta", "epsilon", "gamma"] {
        let (st, _, _) = env
            .request(
                Method::POST,
                "/api/v1/api-tokens",
                Some(&member.cookie),
                Some(&member.csrf),
                None,
                &[],
                Some(json!({
                    "name": format!("rl-token-{suffix}"),
                    "scopes": ["tokens:read"],
                    "expires_at": exp,
                })),
            )
            .await?;
        assert_eq!(st, StatusCode::CREATED);
    }

    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens?limit=201",
            Some(&member.cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/api-tokens?limit=0",
            Some(&member.cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    let mut seen_names = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let uri = match cursor {
            Some(ref c) => {
                format!("/api/v1/api-tokens?limit=2&sort_by=name&sort_dir=asc&cursor={c}")
            }
            None => "/api/v1/api-tokens?limit=2&sort_by=name&sort_dir=asc".to_string(),
        };
        let (st, _, page) = env
            .request(
                Method::GET,
                &uri,
                Some(&member.cookie),
                None,
                None,
                &[],
                None,
            )
            .await?;
        assert_eq!(st, StatusCode::OK);
        for item in page["items"].as_array().unwrap() {
            seen_names.push(item["name"].as_str().unwrap().to_string());
        }
        if page["pagination"]["has_more"].as_bool().unwrap() {
            cursor = page["pagination"]["next_cursor"]
                .as_str()
                .map(ToString::to_string);
            assert!(cursor.is_some());
        } else {
            break;
        }
    }
    assert_eq!(
        seen_names,
        vec![
            "rl-token-alpha",
            "rl-token-beta",
            "rl-token-delta",
            "rl-token-epsilon",
            "rl-token-gamma",
        ]
    );

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn c11_confirmation_tokens_reauth_binding_single_use_and_scheduled_guard(
) -> anyhow::Result<()> {
    let env = C11TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let member_a = env
        .create_and_login_user(
            &admin,
            "conf_a",
            "confa@cloudpilot.local",
            "member",
            "ConfAPass123!",
        )
        .await?;
    let member_b = env
        .create_and_login_user(
            &admin,
            "conf_b",
            "confb@cloudpilot.local",
            "member",
            "ConfBPass123!",
        )
        .await?;
    let readonly = env
        .create_and_login_user(
            &admin,
            "conf_ro",
            "confro@cloudpilot.local",
            "readonly",
            "ConfRoPass123!",
        )
        .await?;

    let resources = vec![
        ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: "inst_02".to_string(),
            generation: 4,
        },
        ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: "inst_01".to_string(),
            generation: 2,
        },
    ];
    let params = json!({ "force": true, "create_final_snapshot": false });
    let params_digest = canonical_params_digest(&params)?;

    // 1. After initial login's 5-min reauth window elapses -> 403 REAUTH_REQUIRED.
    env.clock.advance_seconds(301);
    let (st, _, err_body) = env
        .request(
            Method::POST,
            "/api/v1/auth/confirmations",
            Some(&member_a.cookie),
            Some(&member_a.csrf),
            None,
            &[],
            Some(json!({
                "action": "instance.destroy",
                "resources": resources,
                "params_digest": params_digest,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN, "body={err_body}");
    assert_eq!(err_body["code"], "REAUTH_REQUIRED");

    // 2. Readonly user even with recent reauth -> 403 Forbidden.
    env.reauth_password(&readonly, "ConfRoPass123!").await?;
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/confirmations",
            Some(&readonly.cookie),
            Some(&readonly.csrf),
            None,
            &[],
            Some(json!({
                "action": "instance.destroy",
                "resources": resources,
                "params_digest": params_digest,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Member A re-authenticates -> issues single-use confirmation token (201).
    env.reauth_password(&member_a, "ConfAPass123!").await?;
    let (st, conf_hdrs, conf_body) = env
        .request(
            Method::POST,
            "/api/v1/auth/confirmations",
            Some(&member_a.cookie),
            Some(&member_a.csrf),
            None,
            &[("idempotency-key", "idem-confirm-001")],
            Some(json!({
                "action": "instance.destroy",
                "resources": resources,
                "params_digest": params_digest,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED, "body={conf_body}");
    assert_eq!(
        conf_hdrs.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(conf_body["single_use"], true);
    assert_eq!(conf_body["bound_action"], "instance.destroy");
    let raw_conf_token = conf_body["confirmation_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(raw_conf_token.starts_with("cp_cnf_"));

    // Verify zero plaintext confirmation token in reauth_confirmations, audit_logs, and idempotency_keys.
    let conf_hash: Vec<u8> = sqlx::query_scalar(
        "SELECT token_hash FROM reauth_confirmations WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(member_a.user_id)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(conf_hash, sha256_bytes(raw_conf_token.as_bytes()));

    let stored_audits: Vec<Value> = sqlx::query_scalar(
        "SELECT after_state FROM audit_logs WHERE actor_user_id = $1 AND action = 'auth.confirmation.issue'",
    )
    .bind(member_a.user_id)
    .fetch_all(&env.admin_pool)
    .await?;
    assert!(!audits_contain_secret(&stored_audits, &raw_conf_token));
    let stored_idem: Vec<Value> =
        sqlx::query_scalar("SELECT response_body FROM idempotency_keys WHERE actor_user_id = $1")
            .bind(member_a.user_id)
            .fetch_all(&env.admin_pool)
            .await?;
    assert!(!audits_contain_secret(&stored_idem, &raw_conf_token));

    // 4. Reject cross-tenant, param mismatch, resource/generation mismatch, action mismatch (without consuming!).
    let principal_a = AuthPrincipal {
        user_id: UserId(member_a.user_id),
        external_id: Uuid::new_v4(),
        username: "conf_a".to_string(),
        role: Role::Member,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: None,
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(env.clock.now_utc()),
    };
    let principal_b = AuthPrincipal {
        user_id: UserId(member_b.user_id),
        username: "conf_b".to_string(),
        ..principal_a.clone()
    };

    let confirmation_svc: &dyn ConfirmationService = env.access_service.as_ref();

    // Cross-tenant reject (403 ConfirmationMismatch)
    let err = confirmation_svc
        .verify_and_consume_confirmation(
            &principal_b,
            &raw_conf_token,
            "instance.destroy",
            &resources,
            &params,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ConfirmationMismatch);

    // Parameter mismatch reject (403 ConfirmationMismatch)
    let err = confirmation_svc
        .verify_and_consume_confirmation(
            &principal_a,
            &raw_conf_token,
            "instance.destroy",
            &resources,
            &json!({ "force": false, "create_final_snapshot": true }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ConfirmationMismatch);

    // Resource generation mismatch reject (403 ConfirmationMismatch)
    let wrong_gen_resources = vec![
        ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: "inst_01".to_string(),
            generation: 3, // changed from 2!
        },
        ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: "inst_02".to_string(),
            generation: 4,
        },
    ];
    let err = confirmation_svc
        .verify_and_consume_confirmation(
            &principal_a,
            &raw_conf_token,
            "instance.destroy",
            &wrong_gen_resources,
            &params,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ConfirmationMismatch);

    // Action mismatch reject (403 ConfirmationMismatch)
    let err = confirmation_svc
        .verify_and_consume_confirmation(
            &principal_a,
            &raw_conf_token,
            "protection.unlock",
            &resources,
            &params,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ConfirmationMismatch);

    // Valid consumption (with resources in reversed order to verify canonical sorting!) succeeds ONCE.
    let reversed_resources = vec![resources[1].clone(), resources[0].clone()];
    confirmation_svc
        .verify_and_consume_confirmation(
            &principal_a,
            &raw_conf_token,
            "instance.destroy",
            &reversed_resources,
            &params,
        )
        .await?;

    // Replay / second consumption rejected!
    let replay_err = confirmation_svc
        .verify_and_consume_confirmation(
            &principal_a,
            &raw_conf_token,
            "instance.destroy",
            &resources,
            &params,
        )
        .await
        .unwrap_err();
    assert_eq!(replay_err.code, ErrorCode::ConfirmationMismatch);

    // 5. Expiry test: issue new token (reauth still within 5m), then advance clock 301s -> expired!
    let (st, _, exp_body) = env
        .request(
            Method::POST,
            "/api/v1/auth/confirmations",
            Some(&member_a.cookie),
            Some(&member_a.csrf),
            None,
            &[],
            Some(json!({
                "action": "instance.destroy",
                "resources": resources,
                "params_digest": params_digest,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let exp_token = exp_body["confirmation_token"].as_str().unwrap().to_string();

    env.clock.advance_seconds(301);

    let expired_err = confirmation_svc
        .verify_and_consume_confirmation(
            &principal_a,
            &exp_token,
            "instance.destroy",
            &resources,
            &params,
        )
        .await
        .unwrap_err();
    assert_eq!(expired_err.code, ErrorCode::ConfirmationExpired);

    // Also reauth window (> 300s) now blocks issuing another confirmation token!
    let (st, _, reauth_expired_body) = env
        .request(
            Method::POST,
            "/api/v1/auth/confirmations",
            Some(&member_a.cookie),
            Some(&member_a.csrf),
            None,
            &[],
            Some(json!({
                "action": "instance.destroy",
                "resources": resources,
                "params_digest": params_digest,
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(reauth_expired_body["code"], "REAUTH_REQUIRED");

    // 6. Scheduled/automated policy guard: uses verified policy version + execution-time re-auth,
    //    never stale interactive confirmation tokens.
    let account_id = env
        .create_account_and_grant(admin.user_id, member_a.user_id, "444455556666", &["stop"])
        .await?;
    let snap = env
        .access_service
        .repo()
        .fetch_user_authz_snapshot(&principal_a, env.clock.now_utc())
        .await?;

    assert!(
        verify_scheduled_policy_execution(&ScheduledPolicyExecutionInput {
            execution_identity: AuthIdentityType::Scheduler,
            interactive_confirmation_token: None,
            persisted_policy_version: 5,
            current_policy_version: 5,
            policy_enabled: true,
            user: &snap,
            required_action: AuthzAction::StopInstance,
            target_account_id: account_id,
            expected_grant_version: Some(1),
            now: env.clock.now_utc(),
        })
        .is_ok()
    );

    // Relying on stale interactive confirmation token is rejected.
    let err = verify_scheduled_policy_execution(&ScheduledPolicyExecutionInput {
        execution_identity: AuthIdentityType::Scheduler,
        interactive_confirmation_token: Some(&exp_token),
        persisted_policy_version: 5,
        current_policy_version: 5,
        policy_enabled: true,
        user: &snap,
        required_action: AuthzAction::StopInstance,
        target_account_id: account_id,
        expected_grant_version: Some(1),
        now: env.clock.now_utc(),
    })
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::ConfirmationMismatch);

    // Revoking grant at execution time blocks scheduled policy execution.
    sqlx::query("UPDATE user_account_grants SET status = 'revoked' WHERE tenant_user_id = $1")
        .bind(member_a.user_id)
        .execute(&env.admin_pool)
        .await?;
    let snap_after_revoke = env
        .access_service
        .repo()
        .fetch_user_authz_snapshot(&principal_a, env.clock.now_utc())
        .await?;
    let err = verify_scheduled_policy_execution(&ScheduledPolicyExecutionInput {
        execution_identity: AuthIdentityType::Scheduler,
        interactive_confirmation_token: None,
        persisted_policy_version: 5,
        current_policy_version: 5,
        policy_enabled: true,
        user: &snap_after_revoke,
        required_action: AuthzAction::StopInstance,
        target_account_id: account_id,
        expected_grant_version: Some(1),
        now: env.clock.now_utc(),
    })
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);

    let _ = AccessRequestMeta::default();
    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn c11_readonly_idempotency_fallback_not_wedged_on_error() -> anyhow::Result<()> {
    let env = C11TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let readonly = env
        .create_and_login_user(
            &admin,
            "ro_idem",
            "ro_idem@cloudpilot.local",
            "readonly",
            "ReadonlyIdem123!",
        )
        .await?;

    // Build a C11 router WITHOUT system_pool so Role::Readonly exercises `ReadonlyIdempotencyFallback`.
    let no_sys_repo = C11Repo::new(env.pools.app.clone());
    assert!(!no_sys_repo.has_system_pool());
    let no_sys_service = Arc::new(AccessService::new(
        no_sys_repo,
        env.clock.clone() as Arc<dyn Clock>,
    ));
    let c11_state = Arc::new(C11HttpState::new(no_sys_service));
    let app_state = AppState::default()
        .with_authenticator(env.authenticator.clone())
        .with_allowed_origins(vec!["https://localhost".to_string()]);
    let router = c11_router_with_state(c11_state).with_state(app_state);

    let exp = env.clock.now_utc() + Duration::hours(1);
    let idem_key = "idem-ro-fallback-err-001";

    let send_req = |body: Value| {
        let router = router.clone();
        let cookie = readonly.cookie.clone();
        let csrf = readonly.csrf.clone();
        async move {
            let req = cp_http::common::http::Request::builder()
                .method(Method::POST)
                .uri("/api-tokens")
                .header("cookie", format!("{SESSION_COOKIE_NAME}={cookie}"))
                .header(&X_CSRF_TOKEN_HEADER, csrf)
                .header("origin", "https://localhost")
                .header("idempotency-key", idem_key)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body)?))?;
            let resp = router.oneshot(req).await?;
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = to_bytes(resp.into_body(), 1024 * 1024).await?;
            let val: Value = serde_json::from_slice(&bytes)?;
            anyhow::Ok((status, headers, val))
        }
    };

    // 1. Failing mutation (readonly requesting mutating scope) must NOT wedge `Idempotency-Key`.
    let (st, _, _) = send_req(json!({
        "name": "ro-token",
        "scopes": ["instances:write"],
        "expires_at": exp,
    }))
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Retrying with the same Idempotency-Key and valid payload succeeds (201, not 409!).
    let valid_payload = json!({
        "name": "ro-token",
        "scopes": ["tokens:read"],
        "expires_at": exp,
    });
    let (st, _, created_body) = send_req(valid_payload.clone()).await?;
    assert_eq!(st, StatusCode::CREATED, "body={created_body}");

    // 3. Same key + same payload replays; same key + different payload returns 409 conflict.
    let (st, hdrs, _) = send_req(valid_payload).await?;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(
        hdrs.get(&X_IDEMPOTENCY_REPLAYED_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    let (st, _, conflict_body) = send_req(json!({
        "name": "ro-token-changed",
        "scopes": ["tokens:read"],
        "expires_at": exp,
    }))
    .await?;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict_body["code"], "IDEMPOTENCY_KEY_CONFLICT");

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn c11_stale_principal_last_reauth_cannot_bypass_revoked_or_expired_db_session(
) -> anyhow::Result<()> {
    let env = C11TestEnv::start().await?;
    let admin = env.bootstrap_and_login_admin().await?;
    let member = env
        .create_and_login_user(
            &admin,
            "stale_reauth",
            "stale_reauth@cloudpilot.local",
            "member",
            "StaleReauth123!",
        )
        .await?;
    env.reauth_password(&member, "StaleReauth123!").await?;

    let sid: Uuid = sqlx::query_scalar(
        "SELECT id FROM user_sessions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(member.user_id)
    .fetch_one(&env.admin_pool)
    .await?;

    let now = env.clock.now_utc();
    let stale_principal = AuthPrincipal {
        user_id: UserId(member.user_id),
        external_id: Uuid::new_v4(),
        username: "stale_reauth".to_string(),
        role: Role::Member,
        status: UserStatus::Active,
        token_version: 1,
        identity_type: AuthIdentityType::Session,
        session_id: Some(SessionId(sid)),
        api_token_id: None,
        scopes: vec!["*".to_string()],
        iana_timezone: "UTC".to_string(),
        mfa_verified: true,
        last_reauth_at: Some(now),
    };

    let params_digest = canonical_params_digest(&json!({ "force": true }))?;
    let input = IssueConfirmationInput {
        action: "instance.destroy".to_string(),
        resources: vec![ResourceGenerationRef {
            resource_type: ResourceKind::Instance,
            resource_id: "inst_stale".to_string(),
            generation: 1,
        }],
        params_digest,
    };

    // 1. Revoked DB session -> MUST reject even though `stale_principal.last_reauth_at` is recent.
    sqlx::query("UPDATE user_sessions SET revoked_at = $2 WHERE id = $1")
        .bind(sid)
        .bind(now)
        .execute(&env.admin_pool)
        .await?;
    let err = env
        .access_service
        .issue_confirmation(
            &stale_principal,
            input.clone(),
            &AccessRequestMeta::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ReauthRequired);

    // 2. Expired DB session -> MUST reject even though `stale_principal.last_reauth_at` is recent.
    sqlx::query("UPDATE user_sessions SET revoked_at = NULL, expires_at = $2 WHERE id = $1")
        .bind(sid)
        .bind(now - Duration::seconds(10))
        .execute(&env.admin_pool)
        .await?;
    let err = env
        .access_service
        .issue_confirmation(
            &stale_principal,
            input.clone(),
            &AccessRequestMeta::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ReauthRequired);

    // 3. Active DB session with `last_reauth_at = NULL` -> MUST reject despite in-memory `Some(now)`.
    sqlx::query(
        "UPDATE user_sessions SET revoked_at = NULL, expires_at = $2, last_reauth_at = NULL WHERE id = $1",
    )
    .bind(sid)
    .bind(now + Duration::hours(1))
    .execute(&env.admin_pool)
    .await?;
    let err = env
        .access_service
        .issue_confirmation(&stale_principal, input, &AccessRequestMeta::default())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ReauthRequired);

    env.shutdown().await;
    Ok(())
}

fn audits_contain_secret(values: &[Value], secret: &str) -> bool {
    values.iter().any(|v| v.to_string().contains(secret))
}
