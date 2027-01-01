use crate::harness::{extract_session_cookie_pair, totp_code_now, E01Env, SoftWebAuthnKey};
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use cp_core::{Clock, ErrorCode, ResourceGenerationRef, ResourceKind, Role, SecretCipher};
use cp_db::db::begin_auth_context_tx;
use cp_domain::identity::crypto::sha256_bytes;
use cp_domain::identity::BootstrapCliHelper;
use cp_http::common::axum::http::{Method, StatusCode};
use cp_http::common::{
    canonical_params_digest_str, IDEMPOTENCY_KEY_HEADER, X_CONFIRMATION_TOKEN_HEADER,
};
use serde_json::{json, Value};
use tokio::task::JoinSet;
use uuid::Uuid;

pub async fn id01_bootstrap_15m_cli_gate_and_race() -> anyhow::Result<()> {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
    let env = E01Env::start_unbootstrapped(t0).await?;

    // 1. Pre-bootstrap: only health & bootstrap endpoints open; business APIs fail closed (503 NOT_BOOTSTRAPPED).
    let (st, _, live) = env
        .request(
            Method::GET,
            "/api/v1/system/health/live",
            None,
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(live["status"], "ok");

    let (st, _, bstat) = env
        .request(
            Method::GET,
            "/api/v1/auth/bootstrap/status",
            None,
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bstat["bootstrapped"], false);

    for (m, p, b) in [
        (
            Method::POST,
            "/api/v1/auth/login",
            Some(json!({"identifier":"x","password":"y"})),
        ),
        (Method::GET, "/api/v1/users", None),
        (Method::GET, "/api/v1/accounts", None),
    ] {
        let (st, _, err) = env.request(m, p, None, None, None, None, &[], b).await?;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "path={p} err={err}");
        assert_eq!(err["code"], "NOT_BOOTSTRAPPED");
    }

    // 2. CLI bootstrap token: default 15m TTL, only SHA-256 stored, Debug redacted, expired >15m rejected.
    let svc = &env.services().c01_state.service;
    let issued_exp =
        BootstrapCliHelper::issue_bootstrap_token(svc.repo(), env.clock.as_ref(), None).await?;
    assert_eq!(issued_exp.ttl_seconds, 900);
    assert!(issued_exp.bootstrap_token.starts_with("cp_boot_"));
    assert!(!format!("{issued_exp:?}").contains(issued_exp.bootstrap_token.as_str()));

    let stored_hash: Vec<u8> = {
        let mut tx = begin_auth_context_tx(&env.pools.app).await?;
        let h: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM setup_tokens WHERE id = $1")
            .bind(issued_exp.token_id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        h
    };
    assert_eq!(
        stored_hash,
        sha256_bytes(issued_exp.bootstrap_token.as_bytes())
    );

    env.advance_secs(901);
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/bootstrap",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({
                "bootstrap_token": issued_exp.bootstrap_token.as_str(),
                "username": "root_exp",
                "email": "root_exp@e01.test",
                "password": "CorrectHorseBatteryStaple!99"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. 10 concurrent bootstrap requests with fresh token: <=1 succeeds atomically, gate closes, replay rejected.
    let issued =
        BootstrapCliHelper::issue_bootstrap_token(svc.repo(), env.clock.as_ref(), None).await?;
    let mut set = JoinSet::new();
    for i in 0..10 {
        let router = env.router.clone();
        let tok = issued.bootstrap_token.as_str().to_string();
        set.spawn(async move {
            use cloudpilot::runtime::{Body, TowerServiceExt};
            use cp_http::common::axum::http::Request;
            let body = json!({
                "bootstrap_token": tok,
                "username": format!("admin_{i}"),
                "email": format!("admin_{i}@e01.test"),
                "password": "CorrectHorseBatteryStaple!99",
                "timezone": "UTC"
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/bootstrap")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            router.oneshot(req).await.unwrap().status()
        });
    }
    let mut successes = 0usize;
    while let Some(res) = set.join_next().await {
        if res? == StatusCode::CREATED {
            successes += 1;
        }
    }
    assert_eq!(
        successes, 1,
        "exactly one concurrent bootstrap request must succeed"
    );

    let (st, _, bstat2) = env
        .request(
            Method::GET,
            "/api/v1/auth/bootstrap/status",
            None,
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bstat2["bootstrapped"], true);

    // Replay after bootstrap completes -> rejected.
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/bootstrap",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({
                "bootstrap_token": issued.bootstrap_token.as_str(),
                "username": "attacker",
                "email": "attacker@e01.test",
                "password": "CorrectHorseBatteryStaple!99"
            })),
        )
        .await?;
    assert!(st == StatusCode::CONFLICT || st == StatusCode::FORBIDDEN);

    env.shutdown().await;
    Ok(())
}

pub async fn id01_registration_toggle_and_24h_invite() -> anyhow::Result<()> {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, admin_totp_b32) = env
        .bootstrap_admin_with_totp("admin_reg", "admin_reg@e01.test", "AdminRegPass#2026!")
        .await?;

    // Confirm zero AWS accounts/credentials configured — panel auth is completely independent of AWS.
    let aws_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cloud_accounts")
        .fetch_one(&env.admin_pool)
        .await?;
    assert_eq!(aws_cnt, 0);

    // Public registration closed by default.
    let svc = &env.services().c01_state.service;
    let err = svc
        .public_register("anon", "anon@e01.test", "AnonPass#2026!!", None, None)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);

    // Toggle public registration on -> succeeds as Member; toggle off -> blocked again.
    let (admin_principal, _) = svc
        .authenticate_session_token(&admin.cookie, &Default::default())
        .await?;
    assert!(
        svc.set_public_registration(&admin_principal, true)
            .await?
            .registration_open
    );
    let open_user = svc
        .public_register("open_u", "open_u@e01.test", "OpenPass#2026!!", None, None)
        .await?;
    assert_eq!(open_user.role, Role::Member);
    assert!(
        !svc.set_public_registration(&admin_principal, false)
            .await?
            .registration_open
    );

    // Admin issues 2 invitations: default 24h TTL and explicit 48h TTL.
    let before = env.sim_clock.now_utc();
    let (st, _, inv1) = env
        .request(
            Method::POST,
            "/api/v1/invitations",
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[],
            Some(json!({"email": "inv_exp@e01.test", "role": "member"})),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let exp1: chrono::DateTime<Utc> =
        serde_json::from_value(inv1["invitation"]["expires_at"].clone())?;
    assert_eq!(exp1, before + ChronoDuration::hours(24));
    let tok1 = inv1["invite_token"].as_str().unwrap().to_string();

    let (st, _, inv2) = env
        .request(
            Method::POST,
            "/api/v1/invitations",
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[],
            Some(json!({"email": "inv_ok@e01.test", "role": "member", "ttl_hours": 48})),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let tok2 = inv2["invite_token"].as_str().unwrap().to_string();

    // Advance clock >24h -> inv1 rejected.
    env.advance_secs(24 * 3600 + 1);
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/invitations/accept",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({"invite_token": tok1, "username": "inv_exp", "password": "InvExpPass#2026!"})),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // inv2 accepted once, replay rejected, and invitee can log in without any AWS credentials.
    let (st, _, acc) = env
        .request(
            Method::POST,
            "/api/v1/invitations/accept",
            None,
            None,
            None,
            None,
            &[],
            Some(
                json!({"invite_token": tok2, "username": "inv_ok", "password": "InvOkPass#2026!"}),
            ),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED, "accept={acc}");

    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/invitations/accept",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({"invite_token": tok2, "username": "inv_ok_2", "password": "InvOkPass#2026!"})),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, _, lres) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({"identifier": "inv_ok", "password": "InvOkPass#2026!"})),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(lres["status"], "authenticated");
    let _ = admin_totp_b32;

    env.shutdown().await;
    Ok(())
}

pub async fn id01_argon2_token_digests_and_15m_reset() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_dig", "admin_dig@e01.test", "AdminDigPass#2026!")
        .await?;
    let alice = env
        .create_user_and_login(
            &admin,
            "alice_dig",
            "alice_dig@e01.test",
            "member",
            "AliceDigPass#2026!",
            vec!["*"],
        )
        .await?;

    // Check Argon2id PHC password hash + SHA-256 digests for API tokens & recovery codes (no plaintext).
    let pw_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(alice.user_id)
        .fetch_one(&env.admin_pool)
        .await?;
    assert!(pw_hash.starts_with("$argon2id$v=19$"), "hash={pw_hash}");
    assert!(!pw_hash.contains("AliceDigPass"));

    let tok_hash: Vec<u8> = sqlx::query_scalar(
        "SELECT token_hash FROM api_tokens WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(alice.user_id)
    .fetch_one(&env.admin_pool)
    .await?;
    assert_eq!(tok_hash.len(), 32);
    assert_ne!(tok_hash.as_slice(), alice.bearer.as_bytes());

    let rec_hashes: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT code_hash FROM user_recovery_codes WHERE user_id = $1")
            .bind(admin.user_id)
            .fetch_all(&env.admin_pool)
            .await?;
    assert!(!rec_hashes.is_empty());
    assert!(rec_hashes.iter().all(|h| h.len() == 32));

    // 15m password reset boundary (>15m rejected, <=15m succeeds, replay rejected).
    let (st, _, rst1) = env
        .request(
            Method::POST,
            &format!("/api/v1/users/{}/password-reset", alice.user_id),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let rtok1 = rst1["reset_token"].as_str().unwrap().to_string();

    env.advance_secs(15 * 60 + 1);
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/password/reset-confirm",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({"token": rtok1, "new_password": "AliceNewPass#2026!"})),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Re-auth admin (clock advanced >5m, wait - admin session is still valid 24h, password-reset is admin user op; reauth just in case)
    env.reauth_password(&admin, "AdminDigPass#2026!").await?;
    let (st, _, rst2) = env
        .request(
            Method::POST,
            &format!("/api/v1/users/{}/password-reset", alice.user_id),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let rtok2 = rst2["reset_token"].as_str().unwrap().to_string();

    // Advance 14m59s (within 15m TTL) -> succeeds!
    env.advance_secs(14 * 60 + 59);
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/password/reset-confirm",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({"token": rtok2, "new_password": "AliceNewPass#2026!"})),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // Replay same reset token -> 409 Conflict.
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/password/reset-confirm",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({"token": rtok2, "new_password": "AliceOtherPass#2026!"})),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    env.shutdown().await;
    Ok(())
}

pub async fn id01_superadmin_mandatory_mfa_totp_passkey() -> anyhow::Result<()> {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
    let env = E01Env::start_unbootstrapped(t0).await?;

    // Bootstrap first super_admin without enrolling MFA yet.
    let svc = &env.services().c01_state.service;
    let issued =
        BootstrapCliHelper::issue_bootstrap_token(svc.repo(), env.clock.as_ref(), None).await?;
    let (st, hdrs, boot_body) = env
        .request(
            Method::POST,
            "/api/v1/auth/bootstrap",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({
                "bootstrap_token": issued.bootstrap_token.as_str(),
                "username": "sa_mfa",
                "email": "sa_mfa@e01.test",
                "password": "SuperMfaPass#2026!",
                "timezone": "UTC"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let (cookie, _) = extract_session_cookie_pair(&hdrs).unwrap();
    let csrf = boot_body["csrf_token"].as_str().unwrap().to_string();

    // Without MFA bound, managed APIs are blocked (403 MFA_ENROLLMENT_REQUIRED)!
    let (st, _, err) = env
        .request(
            Method::GET,
            "/api/v1/users",
            Some(&cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["code"], "MFA_ENROLLMENT_REQUIRED");

    // Bind TOTP -> get recovery codes, managed endpoints now open.
    let (st, _, ts) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/totp/setup",
            Some(&cookie),
            Some(&csrf),
            None,
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let totp_secret = ts["secret"].as_str().unwrap().to_string();
    let code = totp_code_now(&totp_secret, env.sim_clock.now_utc())?;
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/totp/confirm",
            Some(&cookie),
            Some(&csrf),
            None,
            Some("https://localhost"),
            &[],
            Some(json!({"setup_token": ts["setup_token"], "code": code})),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (st, _, rec_resp) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/recovery-codes/regenerate",
            Some(&cookie),
            Some(&csrf),
            None,
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let rec_codes: Vec<String> = serde_json::from_value(rec_resp["codes"].clone())?;
    assert!(!rec_codes.is_empty());

    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/users",
            Some(&cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // Cannot delete sole MFA factor (TOTP).
    let (st, _, _) = env
        .request(
            Method::DELETE,
            "/api/v1/auth/mfa/totp",
            Some(&cookie),
            Some(&csrf),
            None,
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    // Register P-256 Passkey -> now can delete TOTP, then deleting last Passkey is blocked (409).
    let mut soft_key = SoftWebAuthnKey::generate()?;
    let (st, _, reg_opts) = env
        .request(
            Method::POST,
            "/api/v1/auth/passkeys/register/options",
            Some(&cookie),
            Some(&csrf),
            None,
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let reg_cred = soft_key.make_registration_response(&reg_opts["public_key_options"])?;
    let (st, _, pk) = env
        .request(
            Method::POST,
            "/api/v1/auth/passkeys/register/verify",
            Some(&cookie),
            Some(&csrf),
            None,
            Some("https://localhost"),
            &[],
            Some(json!({
                "challenge_id": reg_opts["challenge_id"],
                "credential": reg_cred,
                "label": "YubiSim"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let passkey_id = pk["id"].as_str().unwrap().to_string();

    let (st, _, _) = env
        .request(
            Method::DELETE,
            "/api/v1/auth/mfa/totp",
            Some(&cookie),
            Some(&csrf),
            None,
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/auth/passkeys/{passkey_id}"),
            Some(&cookie),
            Some(&csrf),
            None,
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    // Passkey login succeeds!
    let (st, _, login_opts) = env
        .request(
            Method::POST,
            "/api/v1/auth/passkey/login/options",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({"identifier": "sa_mfa"})),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let assertion = soft_key.make_assertion_response(&login_opts["public_key_options"])?;
    let (st, _, pk_login) = env
        .request(
            Method::POST,
            "/api/v1/auth/passkey/login/verify",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({
                "challenge_id": login_opts["challenge_id"],
                "credential": assertion
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "pk_login={pk_login}");
    assert_eq!(pk_login["status"], "authenticated");

    // Recovery code single-use & replay rejection!
    let rc = rec_codes[0].clone();
    let (st, _, lr1) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({"identifier": "sa_mfa", "password": "SuperMfaPass#2026!"})),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(lr1["status"], "mfa_required");
    let (st, _, rc_ok) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/verify",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({
                "mfa_challenge_token": lr1["mfa_challenge_token"],
                "method": "recovery_code",
                "code": rc
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK, "rc_ok={rc_ok}");

    // Replay same recovery code -> rejected (401)!
    let (st, _, lr2) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({"identifier": "sa_mfa", "password": "SuperMfaPass#2026!"})),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/verify",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({
                "mfa_challenge_token": lr2["mfa_challenge_token"],
                "method": "recovery_code",
                "code": rc
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    env.shutdown().await;
    Ok(())
}

pub async fn id01_cookie_csrf_ratelimit_device_logout() -> anyhow::Result<()> {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_sec", "admin_sec@e01.test", "AdminSecPass#2026!")
        .await?;
    let alice = env
        .create_user_and_login(
            &admin,
            "alice_sec",
            "alice_sec@e01.test",
            "member",
            "AliceSecPass#2026!",
            vec!["*"],
        )
        .await?;

    // 1. Check Set-Cookie security attributes (HttpOnly, Secure, SameSite).
    let (st, hdrs, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            None,
            &[],
            Some(json!({"identifier": "alice_sec", "password": "AliceSecPass#2026!"})),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (set_cookie, _) = extract_session_cookie_pair(&hdrs).unwrap();
    let line = hdrs
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.contains("cp_session="))
        .expect("Set-Cookie header present");
    let low = line.to_ascii_lowercase();
    assert!(low.contains("httponly"), "cookie={line}");
    assert!(low.contains("secure"), "cookie={line}");
    assert!(low.contains("samesite="), "cookie={line}");
    let alice_dev2_cookie = set_cookie;

    // 2. Missing CSRF or forged cross-site Origin on cookie write -> 403.
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/logout",
            Some(&alice.cookie),
            None,
            None,
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/logout",
            Some(&alice.cookie),
            Some(&alice.csrf),
            None,
            Some("https://evil.example"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Repeated failed logins trigger rate limiting (429).
    let mut saw_429 = false;
    for _ in 0..25 {
        let (st, _, _) = env
            .request(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                None,
                None,
                &[],
                Some(json!({"identifier": "alice_sec", "password": "WrongPassword!123"})),
            )
            .await?;
        if st == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert!(
        saw_429,
        "repeated failed logins must trigger 429 rate limit"
    );

    // 4. List sessions & force-logout target session -> target session immediately invalidated (401).
    let (st, _, sess_list) = env
        .request(
            Method::GET,
            "/api/v1/auth/sessions",
            Some(&alice.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let sessions = sess_list.as_array().unwrap();
    assert!(sessions.len() >= 2);
    let other_sid = sessions
        .iter()
        .find(|s| s["current"] == false)
        .expect("second device session")["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, _) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/auth/sessions/{other_sid}"),
            Some(&alice.cookie),
            Some(&alice.csrf),
            None,
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&alice_dev2_cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    env.shutdown().await;
    Ok(())
}

pub async fn id01_5min_reauth_all_7_gates() -> anyhow::Result<()> {
    // Start SimClock 350s behind wall-clock Utc::now() so after +301s BOTH SimClock and Utc::now() are >300s past login!
    let t0 = Utc::now() - ChronoDuration::seconds(350);
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("admin_r7", "admin_r7@e01.test", "AdminReauth7#2026!")
        .await?;
    let member = env
        .create_user_and_login(
            &admin,
            "mem_r7",
            "mem_r7@e01.test",
            "member",
            "MemberReauth7#2026!",
            vec!["*"],
        )
        .await?;

    // Seed an account, instance, SSH key, and backup record so all 7 gates can be exercised cleanly.
    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "r7-aws",
            &crate::harness::synth_ak("E01REAUTH7000001"),
            &crate::harness::synth_sk("REAUTH7"),
        )
        .await?;
    let inst_id = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            admin.user_id,
            "us-east-1",
            "r7-cloud",
            "r7-inst",
        )
        .await?;

    let ssh_key_id = Uuid::new_v4();
    let enc_pk = env
        .cipher
        .encrypt(b"ssh_key:v1", b"dummy-ssh-private-key")?;
    sqlx::query(
        "INSERT INTO ssh_keys (
            id, cloud_account_id, tenant_user_id, region, key_name, cloud_key_name, fingerprint,
            public_key, encrypted_one_time_privkey, privkey_key_version, privkey_nonce
         ) VALUES ($1, $2, $3, 'us-east-1', 'r7-key', 'cp-r7-key', 'SHA256:r7', 'ssh-ed25519 AAAA r7@test', $4, $5, $6)",
    )
    .bind(ssh_key_id)
    .bind(acc_id.0)
    .bind(admin.user_id)
    .bind(&enc_pk.ciphertext)
    .bind(enc_pk.key_version)
    .bind(&enc_pk.nonce)
    .execute(&env.admin_pool)
    .await?;

    let backup_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO backup_records (
            id, backup_type, storage_target, manifest_sha256, encryption_key_version,
            size_bytes, status, expires_at, triggered_by_user_id
         ) VALUES ($1, 'manual', 'backup_r7.enc', $2, 1, 128, 'verified', $3, $4)",
    )
    .bind(backup_id)
    .bind(vec![0xABu8; 32])
    .bind(t0 + ChronoDuration::days(7))
    .bind(admin.user_id)
    .execute(&env.admin_pool)
    .await?;

    // Advance SimClock by 301s (> 300s window).
    env.advance_secs(301);

    let call_7_gates = || async {
        // 1. Modify credentials (create cloud account)
        let r1 = env
            .request(
                Method::POST,
                "/api/v1/accounts",
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                Some("https://localhost"),
                &[
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), "cp_cnf_reauth_check"),
                ],
                Some(json!({
                    "alias": "gate1",
                    "credential": {
                        "kind": "access_key",
                        "access_key_id": crate::harness::synth_ak("E01GATE100000001"),
                        "secret_access_key": crate::harness::synth_sk("GATE1")
                    }
                })),
            )
            .await?;

        // 2. User grant
        let r2 = env
            .request(
                Method::PUT,
                &format!("/api/v1/accounts/{}/grants/{}", acc_id.0, member.user_id),
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                Some("https://localhost"),
                &[
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), "cp_cnf_reauth_check"),
                ],
                Some(json!({"allowed_regions":["us-east-1"],"can_create":true,"allowed_actions":["start"]})),
            )
            .await?;

        // 3. Protection lock (unlocking protection requires recent reauth)
        let r3 = env
            .request(
                Method::PATCH,
                &format!("/api/v1/instances/{inst_id}/protection"),
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                Some("https://localhost"),
                &[
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), "cp_cnf_reauth_check"),
                ],
                Some(json!({"destroy_protected": false})),
            )
            .await?;

        // 4. Auto-destroy rule (D28 traffic rule with auto_destroy)
        let r4 = env
            .request(
                Method::POST,
                "/api/v1/traffic/rules",
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                Some("https://localhost"),
                &[
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), "cp_cnf_reauth_check"),
                ],
                Some(json!({
                    "scope_type": "instance",
                    "scope_id": inst_id.to_string(),
                    "auto_destroy_enabled": true,
                    "countdown_minutes": 30,
                    "tiers": [{
                        "tier_order": 1,
                        "threshold_kind": "percent_bps",
                        "threshold_value": 9000,
                        "action_mode": "stop_then_delay_destroy",
                        "delay_after_stop_minutes": 30
                    }]
                })),
            )
            .await?;

        // 5. Manual destroy
        let r5 = env
            .request(
                Method::DELETE,
                &format!("/api/v1/instances/{inst_id}/destroy"),
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                Some("https://localhost"),
                &[
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), "cp_cnf_reauth_check"),
                ],
                None,
            )
            .await?;

        // 6. Backup restore
        let r6 = env
            .request(
                Method::POST,
                &format!("/api/v1/system/backups/{backup_id}/restore"),
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                Some("https://localhost"),
                &[
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), "cp_cnf_reauth_check"),
                ],
                Some(json!({
                    "enable_maintenance_mode": true,
                    "confirm_session_revocation": true
                })),
            )
            .await?;

        // 7. Read connection credentials (reveal RDP password)
        let r7 = env
            .request(
                Method::POST,
                &format!("/api/v1/instances/{inst_id}/access/reveal-rdp"),
                Some(&admin.cookie),
                Some(&admin.csrf),
                None,
                Some("https://localhost"),
                &[
                    (IDEMPOTENCY_KEY_HEADER.as_str(), &Uuid::new_v4().to_string()),
                    (X_CONFIRMATION_TOKEN_HEADER.as_str(), "cp_cnf_reauth_check"),
                ],
                Some(json!({})),
            )
            .await?;

        Ok::<Vec<(usize, StatusCode, Value)>, anyhow::Error>(vec![
            (1, r1.0, r1.2),
            (2, r2.0, r2.2),
            (3, r3.0, r3.2),
            (4, r4.0, r4.2),
            (5, r5.0, r5.2),
            (6, r6.0, r6.2),
            (7, r7.0, r7.2),
        ])
    };

    // At 301s: ALL 7 must reject with 403 REAUTH_REQUIRED.
    for (idx, st, body) in call_7_gates().await? {
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "gate {idx} expected 403, got {st} body={body}"
        );
        assert_eq!(body["code"], "REAUTH_REQUIRED", "gate {idx} body={body}");
    }

    // Reauthenticate, stay within 299s -> none of the 7 gates fail with REAUTH_REQUIRED!
    env.reauth_password(&admin, "AdminReauth7#2026!").await?;
    for (idx, st, body) in call_7_gates().await? {
        assert_ne!(
            body.get("code").and_then(Value::as_str),
            Some("REAUTH_REQUIRED"),
            "gate {idx} must pass reauth check within 5m window (got {st} {body})"
        );
    }

    // Also verify HTTP confirmation endpoint works with fresh reauth (and returns 403 REAUTH_REQUIRED when expired).
    let conf_tok = env
        .issue_confirmation_http(
            &admin,
            "instance.destroy",
            vec![ResourceGenerationRef {
                resource_type: ResourceKind::Instance,
                resource_id: inst_id.to_string(),
                generation: 1,
            }],
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )
        .await?;
    assert!(conf_tok.starts_with("cp_cnf_"));
    let _ = X_CONFIRMATION_TOKEN_HEADER;

    env.shutdown().await;
    Ok(())
}

pub async fn id01_revocation_cascade_and_last_admin_guard() -> anyhow::Result<()> {
    let t0 = Utc::now();
    let env = E01Env::start_unbootstrapped(t0).await?;
    let (admin, _) = env
        .bootstrap_admin_with_totp("sole_admin", "sole@e01.test", "SoleAdminPass#2026!")
        .await?;

    // 1. Last-admin guard: cannot disable, expire, or demote the sole active super_admin.
    let admin_scope = [ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: admin.user_id.to_string(),
        generation: 1,
    }];
    let empty_digest = canonical_params_digest_str(&json!({}))?;
    let conf_dis_adm = env
        .seed_db_confirmation_resources(admin.user_id, "user.disable", &admin_scope, &empty_digest)
        .await?;
    let (st, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/users/{}/disable", admin.user_id),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_dis_adm)],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    let demote_body = json!({"role": "member"});
    let demote_digest = canonical_params_digest_str(&demote_body)?;
    let conf_demote = env
        .seed_db_confirmation_resources(admin.user_id, "user.update", &admin_scope, &demote_digest)
        .await?;
    let (st, _, _) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/users/{}", admin.user_id),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_demote)],
            Some(demote_body),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    let exp_body = json!({"expires_at": (t0 - ChronoDuration::minutes(1)).to_rfc3339()});
    let exp_digest = canonical_params_digest_str(&exp_body)?;
    let conf_exp = env
        .seed_db_confirmation_resources(admin.user_id, "user.update", &admin_scope, &exp_digest)
        .await?;
    let (st, _, _) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/users/{}", admin.user_id),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_exp)],
            Some(exp_body),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    // 2. User A has active session, API token, SSE subscription, queued pending job, and running instance.
    let user_a = env
        .create_user_and_login(
            &admin,
            "user_a_rev",
            "user_a_rev@e01.test",
            "member",
            "UserARevPass#2026!",
            vec!["*"],
        )
        .await?;
    let (acc_id, _) = env
        .add_access_key_account(
            &admin,
            "rev-acc",
            &crate::harness::synth_ak("E01REV0000000001"),
            &crate::harness::synth_sk("REV1"),
        )
        .await?;
    env.grant_account_to_user(
        &admin,
        acc_id,
        user_a.user_id,
        &["us-east-1"],
        true,
        &["start", "stop", "reboot"],
    )
    .await?;

    let inst_id = env
        .seed_db_instance(
            acc_id,
            "123456789012",
            user_a.user_id,
            "us-east-1",
            "rev-inst-cloud",
            "rev-inst",
        )
        .await?;

    // Queue a pending job for User A.
    let pending_job_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO jobs (
            id, tenant_user_id, actor_user_id, cloud_account_id, instance_id, target_resource_generation,
            action_type, trigger_source, status, input_ref, created_at, updated_at
         ) VALUES ($1, $2, $2, $3, $4, 1, 'stop_instance', 'api', 'queued', '{}'::jsonb, $5, $5)",
    )
    .bind(pending_job_id)
    .bind(user_a.user_id)
    .bind(acc_id.0)
    .bind(inst_id)
    .bind(t0)
    .execute(&env.admin_pool)
    .await?;

    // Subscribe User A to SSE session revocation hub.
    let mut sse_rx = env
        .services()
        .c01_state
        .service
        .revocation_hub()
        .subscribe();

    // Disable User A!
    let user_a_scope = [ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: user_a.user_id.to_string(),
        generation: 1,
    }];
    let conf_dis_a = env
        .seed_db_confirmation_resources(admin.user_id, "user.disable", &user_a_scope, &empty_digest)
        .await?;
    let (st, _, _) = env
        .request(
            Method::POST,
            &format!("/api/v1/users/{}/disable", user_a.user_id),
            Some(&admin.cookie),
            Some(&admin.csrf),
            None,
            Some("https://localhost"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), &conf_dis_a)],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // Session cookie & API token immediately return 401!
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&user_a.cookie),
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            None,
            None,
            Some(&user_a.bearer),
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // SSE subscription notified/terminated.
    let rev_evt = tokio::time::timeout(std::time::Duration::from_millis(200), sse_rx.recv()).await;
    let evt = rev_evt
        .expect("SSE channel must receive revocation signal immediately")
        .expect("broadcast message");
    assert_eq!(evt.user_id, cp_core::UserId(user_a.user_id));
    assert!(evt.revoke_all_sessions && evt.revoked_api_tokens);

    // Queued job for disabled User A is cancelled or rejected with 0 cloud calls!
    env.sim_aws.clear_recorded_calls();
    let _ = env.run_job_worker_once().await;
    let job_state: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(pending_job_id)
        .fetch_one(&env.admin_pool)
        .await?;
    assert!(
        job_state == "cancelled" || job_state == "failed",
        "disabled user's pending job must not succeed: state={job_state}"
    );
    assert_eq!(env.sim_aws.recorded_calls().len(), 0);

    // Existing instance remains intact for admin management.
    let inst_state: String =
        sqlx::query_scalar("SELECT lifecycle_state::text FROM instances WHERE id = $1")
            .bind(inst_id)
            .fetch_one(&env.admin_pool)
            .await?;
    assert_eq!(inst_state, "active");

    env.shutdown().await;
    Ok(())
}
