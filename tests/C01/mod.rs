//! Stage C task C01 real PostgreSQL 17 & Axum HTTP router integration test suite.

mod harness;

use chrono::Duration;
use cp_core::vectors::canonical_params_digest;
use cp_core::{Clock, ErrorCode, ResourceGenerationRef, ResourceKind, Role, SseEventType, UserId};
use cp_db::db::begin_auth_context_tx;
use cp_domain::identity::crypto::{build_totp_from_secret, decode_totp_base32, sha256_bytes};
use cp_domain::identity::{
    BootstrapCliHelper, BootstrapRequestDto, ChangePasswordRequestDto, CreateInvitationResponseDto,
    IssuedPasswordResetDto, IssuedSessionMaterial, LoginRequestDto, LoginResponseDto, LoginStatus,
    MfaMethod, RecoveryCodesResponseDto, TotpSetupResponseDto, Zeroizing,
};
use cp_http::common::auth::compute_target_scope_digest;
use cp_http::common::http::{header::RETRY_AFTER, Method, StatusCode};
use cp_http::common::idempotency::digest_str_to_bytes;
use cp_http::common::sse::SseProtocolStream;
use cp_http::common::{X_CONFIRMATION_TOKEN_HEADER, X_REQUEST_ID_HEADER};
use harness::{extract_session_cookie_pair, C01TestEnv, SoftWebAuthnKey};
use serde_json::json;
use sqlx::Row;
use tokio::task::JoinSet;
use uuid::Uuid;

#[test]
fn c01_contract_stub_compiles() {
    let req_id = cp_core::RequestId::new();
    assert!(req_id.0.starts_with("req_"));
}

#[tokio::test]
async fn c01_uninitialized_gate_15m_ttl_and_20_way_bootstrap_race() -> anyhow::Result<()> {
    let env = C01TestEnv::start().await?;

    // 1. Before bootstrap: health & bootstrap status open; auth/login & users blocked (503 NOT_BOOTSTRAPPED).
    let (st, _, live_body) = env
        .request(
            Method::GET,
            "/api/v1/system/health/live",
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(live_body["status"], "ok");

    let (st, _, bstat) = env
        .request(
            Method::GET,
            "/api/v1/auth/bootstrap/status",
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bstat["bootstrapped"], false);
    assert_eq!(bstat["registration_open"], false);

    let (st, _, blocked_login) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(json!({ "identifier": "x", "password": "y" })),
        )
        .await?;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(blocked_login["code"], "NOT_BOOTSTRAPPED");

    let (st, _, blocked_users) = env
        .request(Method::GET, "/api/v1/users", None, None, None, &[], None)
        .await?;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(blocked_users["code"], "NOT_BOOTSTRAPPED");

    // 2. Issue single-use bootstrap token via CLI helper (15m default TTL) and verify only SHA-256 stored.
    let issued1 =
        BootstrapCliHelper::issue_bootstrap_token(env.service.repo(), env.clock.as_ref(), None)
            .await?;
    assert_eq!(issued1.ttl_seconds, 900);
    assert!(issued1.bootstrap_token.starts_with("cp_boot_"));
    assert!(!format!("{issued1:?}").contains(issued1.bootstrap_token.as_str()));

    let stored_hash: Vec<u8> = {
        let mut tx = begin_auth_context_tx(&env.pools.app).await?;
        let h: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM setup_tokens WHERE id = $1")
            .bind(issued1.token_id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        h
    };
    assert_eq!(
        stored_hash,
        sha256_bytes(issued1.bootstrap_token.as_bytes())
    );

    // 3. Advance clock past 15m -> bootstrap fails.
    env.clock.advance_seconds(901);
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/bootstrap",
            None,
            None,
            None,
            &[],
            Some(json!({
                "bootstrap_token": issued1.bootstrap_token.as_str(),
                "username": "rootadmin",
                "email": "root@example.com",
                "password": "CorrectHorseBatteryStaple!99"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. Issue fresh token and race 20 concurrent bootstrap requests!
    let issued2 =
        BootstrapCliHelper::issue_bootstrap_token(env.service.repo(), env.clock.as_ref(), None)
            .await?;
    let mut set = JoinSet::new();
    for i in 0..20 {
        let env_router = env.router.clone();
        let tok = issued2.bootstrap_token.as_str().to_string();
        set.spawn(async move {
            let body = json!({
                "bootstrap_token": tok,
                "username": format!("admin_{i}"),
                "email": format!("admin_{i}@example.com"),
                "password": "CorrectHorseBatteryStaple!99",
                "timezone": "UTC"
            });
            let req = cp_http::common::http::Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/bootstrap")
                .header("content-type", "application/json")
                .body(cloudpilot::runtime::Body::from(
                    serde_json::to_vec(&body).unwrap(),
                ))
                .unwrap();
            use cloudpilot::runtime::TowerServiceExt;
            let resp = env_router.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = cp_http::common::axum::body::to_bytes(resp.into_body(), 4096)
                .await
                .unwrap_or_default();
            (status, String::from_utf8_lossy(&bytes).to_string())
        });
    }

    let mut created_count = 0usize;
    let mut conflict_count = 0usize;
    while let Some(res) = set.join_next().await {
        let (status, body) = res?;
        if status == StatusCode::CREATED {
            created_count += 1;
        } else if status == StatusCode::CONFLICT {
            conflict_count += 1;
        } else {
            anyhow::bail!("unexpected bootstrap race status: {status}, body: {body}");
        }
    }
    assert_eq!(created_count, 1, "exactly 1 bootstrap race winner expected");
    assert_eq!(conflict_count, 19, "19 losers must receive 409 Conflict");

    // 5. Replay after completion must be rejected and status shows bootstrapped=true.
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/bootstrap",
            None,
            None,
            None,
            &[],
            Some(json!({
                "bootstrap_token": issued2.bootstrap_token.as_str(),
                "username": "attacker",
                "email": "attacker@example.com",
                "password": "CorrectHorseBatteryStaple!99"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, _, bstat2) = env
        .request(
            Method::GET,
            "/api/v1/auth/bootstrap/status",
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bstat2["bootstrapped"], true);

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn c01_mandatory_admin_mfa_totp_passkey_and_recovery_codes() -> anyhow::Result<()> {
    let env = C01TestEnv::start().await?;
    let issued =
        BootstrapCliHelper::issue_bootstrap_token(env.service.repo(), env.clock.as_ref(), None)
            .await?;

    let (st, _, boot_resp) = env
        .request(
            Method::POST,
            "/api/v1/auth/bootstrap",
            None,
            None,
            None,
            &[],
            Some(json!({
                "bootstrap_token": issued.bootstrap_token.as_str(),
                "username": "superadmin",
                "email": "super@example.com",
                "password": "SuperStrongAdminPassword#2026"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(boot_resp["requires_mfa_setup"], true);
    let admin_id = UserId(Uuid::parse_str(boot_resp["user"]["id"].as_str().unwrap())?);

    // Login before MFA enrollment -> mfa_enrollment_required + restricted session.
    let (st, hdrs, login_resp) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(json!({
                "identifier": "superadmin",
                "password": "SuperStrongAdminPassword#2026"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(login_resp["status"], "mfa_enrollment_required");
    let csrf = login_resp["csrf_token"].as_str().unwrap().to_string();
    let (cookie, cookie_line) = extract_session_cookie_pair(&hdrs).unwrap();
    assert!(cookie_line.contains("HttpOnly"));
    assert!(cookie_line.contains("Secure"));
    assert!(cookie_line.contains("SameSite=Lax"));

    // Accessing managed endpoint (/api/v1/users) before MFA enrollment must be blocked!
    let (st, _, err_body) = env
        .request(
            Method::GET,
            "/api/v1/users",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err_body["code"], "MFA_ENROLLMENT_REQUIRED");

    // /api/v1/auth/me works during enrollment.
    let (st, _, me_body) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me_body["totp_enabled"], false);

    // Enroll TOTP.
    let (st, _, totp_setup) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/totp/setup",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let totp_secret_b32 = totp_setup["secret"].as_str().unwrap().to_string();
    let setup_token = totp_setup["setup_token"].as_str().unwrap().to_string();
    assert!(totp_setup["otpauth_uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));

    // Verify encrypted secret in DB is NOT plaintext!
    {
        let mut tx = begin_auth_context_tx(&env.pools.app).await?;
        let row = sqlx::query(
            "SELECT encrypted_secret, key_version, nonce FROM user_mfa_totp WHERE user_id = $1",
        )
        .bind(admin_id.0)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        let enc: Vec<u8> = row.get("encrypted_secret");
        let kv: i32 = row.get("key_version");
        let nonce: Vec<u8> = row.get("nonce");
        assert!(kv >= 1);
        assert_eq!(nonce.len(), 12);
        assert!(!enc
            .windows(totp_secret_b32.len())
            .any(|w| w == totp_secret_b32.as_bytes()));
    }

    let secret_bytes = decode_totp_base32(&totp_secret_b32)?;
    let totp = build_totp_from_secret(&secret_bytes)?;
    let code1 = totp
        .generate(env.clock.now_utc().timestamp() as u64)
        .to_string();

    let (st, _, confirm_body) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/totp/confirm",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            Some(json!({ "setup_token": setup_token, "code": code1 })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(confirm_body["totp_enabled"], true);

    // Now /api/v1/users is accessible!
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/users",
            Some(&cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // Generate recovery codes (requires reauth; login just happened so within 5 min!).
    let (st, _, rec_body) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/recovery-codes/regenerate",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let rec_codes: Vec<String> = serde_json::from_value(rec_body["codes"].clone())?;
    assert_eq!(rec_codes.len(), 10);

    // Verify recovery codes are stored only as 32-byte digests in DB (no plaintext!).
    {
        let mut tx = begin_auth_context_tx(&env.pools.app).await?;
        let hashes: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT code_hash FROM user_recovery_codes WHERE user_id = $1")
                .bind(admin_id.0)
                .fetch_all(&mut *tx)
                .await?;
        tx.commit().await?;
        assert_eq!(hashes.len(), 10);
        for h in &hashes {
            assert_eq!(h.len(), 32);
            for rc in &rec_codes {
                assert_ne!(h.as_slice(), rc.as_bytes());
            }
        }
    }

    // Cannot disable TOTP while no Passkey is enrolled (last MFA method guard for super_admin)!
    let (st, _, _) = env
        .request(
            Method::DELETE,
            "/api/v1/auth/mfa/totp",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    // Register a real P-256 Passkey!
    let mut soft_key = SoftWebAuthnKey::generate()?;
    let (st, _, reg_opts) = env
        .request(
            Method::POST,
            "/api/v1/auth/passkeys/register/options",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let reg_chal_id = reg_opts["challenge_id"].as_str().unwrap().to_string();
    let reg_cred = soft_key.make_registration_response(&reg_opts["public_key_options"])?;

    let (st, _, pk_item) = env
        .request(
            Method::POST,
            "/api/v1/auth/passkeys/register/verify",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            Some(json!({
                "challenge_id": reg_chal_id,
                "credential": reg_cred,
                "label": "Hardware Security Key"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let passkey_id = pk_item["id"].as_str().unwrap().to_string();

    // Now disabling TOTP succeeds because Passkey remains, and deleting that last Passkey is blocked!
    let (st, _, _) = env
        .request(
            Method::DELETE,
            "/api/v1/auth/mfa/totp",
            Some(&cookie),
            Some(&csrf),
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
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    // Re-enroll TOTP for TOTP login & replay test!
    env.clock.advance_seconds(60);
    let (st, _, ts2) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/totp/setup",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let sb2 = decode_totp_base32(ts2["secret"].as_str().unwrap())?;
    let totp2 = build_totp_from_secret(&sb2)?;
    let c2 = totp2
        .generate(env.clock.now_utc().timestamp() as u64)
        .to_string();
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/totp/confirm",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            Some(json!({ "setup_token": ts2["setup_token"], "code": c2 })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // Login -> mfa_required -> verify with TOTP at next step -> replay in same window fails!
    env.clock.advance_seconds(60);
    let (st, _, lr1) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(
                json!({ "identifier": "superadmin", "password": "SuperStrongAdminPassword#2026" }),
            ),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(lr1["status"], "mfa_required");
    let ch1 = lr1["mfa_challenge_token"].as_str().unwrap().to_string();
    let tcode = totp2
        .generate(env.clock.now_utc().timestamp() as u64)
        .to_string();

    let (st, _, mfa_ok) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/verify",
            None,
            None,
            None,
            &[],
            Some(json!({ "mfa_challenge_token": ch1, "method": "totp", "code": tcode })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mfa_ok["status"], "authenticated");

    // Second login with SAME TOTP code in SAME 30s window -> replay rejected!
    let (st, _, lr2) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(
                json!({ "identifier": "superadmin", "password": "SuperStrongAdminPassword#2026" }),
            ),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let ch2 = lr2["mfa_challenge_token"].as_str().unwrap().to_string();
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/verify",
            None,
            None,
            None,
            &[],
            Some(json!({ "mfa_challenge_token": ch2, "method": "totp", "code": tcode })),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Complete ch2 with single-use recovery code -> succeeds; replay same recovery code fails!
    let rc0 = rec_codes[0].clone();
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/verify",
            None,
            None,
            None,
            &[],
            Some(json!({ "mfa_challenge_token": ch2, "method": "recovery_code", "code": rc0 })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, lr3) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(
                json!({ "identifier": "superadmin", "password": "SuperStrongAdminPassword#2026" }),
            ),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let ch3 = lr3["mfa_challenge_token"].as_str().unwrap().to_string();
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/verify",
            None,
            None,
            None,
            &[],
            Some(json!({ "mfa_challenge_token": ch3, "method": "recovery_code", "code": rec_codes[0] })),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Passkey login flow!
    let (st, _, pk_opts) = env
        .request(
            Method::POST,
            "/api/v1/auth/passkey/login/options",
            None,
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let pk_chal = pk_opts["challenge_id"].as_str().unwrap().to_string();
    let assertion = soft_key.make_assertion_response(&pk_opts["public_key_options"])?;
    let (st, _, pk_login) = env
        .request(
            Method::POST,
            "/api/v1/auth/passkey/login/verify",
            None,
            None,
            None,
            &[],
            Some(json!({ "challenge_id": pk_chal, "credential": assertion })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pk_login["status"], "authenticated");

    env.shutdown().await;
    Ok(())
}

async fn bootstrap_and_login_admin_with_totp(
    env: &C01TestEnv,
) -> anyhow::Result<(UserId, String, String, String)> {
    let issued =
        BootstrapCliHelper::issue_bootstrap_token(env.service.repo(), env.clock.as_ref(), None)
            .await?;
    let (st, _, boot) = env
        .request(
            Method::POST,
            "/api/v1/auth/bootstrap",
            None,
            None,
            None,
            &[],
            Some(json!({
                "bootstrap_token": issued.bootstrap_token.as_str(),
                "username": "admin1",
                "email": "admin1@example.com",
                "password": "AdminPassword123456!"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let admin_id = UserId(Uuid::parse_str(boot["user"]["id"].as_str().unwrap())?);

    let (st, hdrs, lr) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(json!({ "identifier": "admin1", "password": "AdminPassword123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let csrf = lr["csrf_token"].as_str().unwrap().to_string();
    let (cookie, _) = extract_session_cookie_pair(&hdrs).unwrap();

    let (st, _, ts) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/totp/setup",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let sb = decode_totp_base32(ts["secret"].as_str().unwrap())?;
    let totp = build_totp_from_secret(&sb)?;
    let code = totp
        .generate(env.clock.now_utc().timestamp() as u64)
        .to_string();
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/totp/confirm",
            Some(&cookie),
            Some(&csrf),
            Some("https://localhost"),
            &[],
            Some(json!({ "setup_token": ts["setup_token"], "code": code })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    Ok((
        admin_id,
        cookie,
        csrf,
        ts["secret"].as_str().unwrap().to_string(),
    ))
}

#[tokio::test]
async fn c01_argon2id_public_reg_toggle_24h_invite_and_15m_reset() -> anyhow::Result<()> {
    let env = C01TestEnv::start().await?;
    let (admin_id, admin_cookie, admin_csrf, admin_totp_b32) =
        bootstrap_and_login_admin_with_totp(&env).await?;

    // Check Argon2id PHC hash in DB.
    let stored_pw: String = {
        let mut tx = begin_auth_context_tx(&env.pools.app).await?;
        let h: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(admin_id.0)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        h
    };
    assert!(stored_pw.starts_with("$argon2id$v=19$"));

    // Public registration disabled by default; allowed if toggled on.
    let err = env
        .service
        .public_register(
            "openuser",
            "open@example.com",
            "OpenUserPass123456!",
            None,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);

    let admin_principal = env
        .service
        .authenticate_session_token(&admin_cookie, &Default::default())
        .await?
        .0;
    let st_open = env
        .service
        .set_public_registration(&admin_principal, true)
        .await?;
    assert!(st_open.registration_open);
    let open_user = env
        .service
        .public_register(
            "openuser",
            "open@example.com",
            "OpenUserPass123456!",
            None,
            None,
        )
        .await?;
    assert_eq!(open_user.role, Role::Member);
    let _ = env
        .service
        .set_public_registration(&admin_principal, false)
        .await?;

    // 24h default single-use invitation: verify default expires_at = now + 24h, expired >24h rejected, valid accepted once, replay rejected.
    let before_inv = env.clock.now_utc();
    let (st, _, inv1) = env
        .request(
            Method::POST,
            "/api/v1/invitations",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({ "email": "alice_exp@example.com", "role": "member" })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let exp1: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(inv1["invitation"]["expires_at"].clone())?;
    assert_eq!(exp1, before_inv + Duration::hours(24));
    let tok1 = inv1["invite_token"].as_str().unwrap().to_string();

    let (st, _, inv2) = env
        .request(
            Method::POST,
            "/api/v1/invitations",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({ "email": "alice@example.com", "role": "member", "ttl_hours": 48 })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let tok2 = inv2["invite_token"].as_str().unwrap().to_string();

    // Advance clock past 24h default invite TTL -> inv1 rejected; re-login admin for new 24h session.
    env.clock.advance_hours(24);
    env.clock.advance_seconds(1);
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/invitations/accept",
            None,
            None,
            None,
            &[],
            Some(json!({
                "invite_token": tok1,
                "username": "alice_exp",
                "password": "AlicePassword123456!"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Re-login admin with TOTP since 24h session expired.
    let (st, _, lr_re) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(json!({ "identifier": "admin1", "password": "AdminPassword123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let ch_re = lr_re["mfa_challenge_token"].as_str().unwrap().to_string();
    let sb_re = decode_totp_base32(&admin_totp_b32)?;
    let totp_re = build_totp_from_secret(&sb_re)?;
    let code_re = totp_re
        .generate(env.clock.now_utc().timestamp() as u64)
        .to_string();
    let (st, re_hdrs, re_mfa) = env
        .request(
            Method::POST,
            "/api/v1/auth/mfa/verify",
            None,
            None,
            None,
            &[],
            Some(json!({ "mfa_challenge_token": ch_re, "method": "totp", "code": code_re })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (admin_cookie, _) = extract_session_cookie_pair(&re_hdrs).unwrap();
    let admin_csrf = re_mfa["csrf_token"].as_str().unwrap().to_string();

    let (st, _, alice_profile) = env
        .request(
            Method::POST,
            "/api/v1/invitations/accept",
            None,
            None,
            None,
            &[],
            Some(json!({
                "invite_token": tok2,
                "username": "alice",
                "password": "AlicePassword123456!"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(alice_profile["username"], "alice");

    // Replay same invite -> 409 Conflict.
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/invitations/accept",
            None,
            None,
            None,
            &[],
            Some(json!({
                "invite_token": tok2,
                "username": "alice2",
                "password": "AlicePassword123456!"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    // Login Alice so she has an active session.
    let (st, a_hdrs, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(json!({ "identifier": "alice", "password": "AlicePassword123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (alice_cookie, _) = extract_session_cookie_pair(&a_hdrs).unwrap();

    // 15m password reset: expired >15m rejected, valid resets password & invalidates sessions, replay rejected.
    let alice_id = alice_profile["id"].as_str().unwrap();
    let (st, _, rst1) = env
        .request(
            Method::POST,
            &format!("/api/v1/users/{alice_id}/password-reset"),
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let rtok1 = rst1["reset_token"].as_str().unwrap().to_string();

    env.clock.advance_minutes(15);
    env.clock.advance_seconds(1);
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/password/reset-confirm",
            None,
            None,
            None,
            &[],
            Some(json!({ "token": rtok1, "new_password": "AliceNewPassword123!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, rst2) = env
        .request(
            Method::POST,
            &format!("/api/v1/users/{alice_id}/password-reset"),
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let rtok2 = rst2["reset_token"].as_str().unwrap().to_string();

    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/password/reset-confirm",
            None,
            None,
            None,
            &[],
            Some(json!({ "token": rtok2, "new_password": "AliceNewPassword123!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // Alice's old session must immediately return 401!
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&alice_cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Replay same reset token -> 409 Conflict!
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/password/reset-confirm",
            None,
            None,
            None,
            &[],
            Some(json!({ "token": rtok2, "new_password": "AliceNewPassword999!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn c01_rate_limit_429_csrf_origin_and_session_device_logout() -> anyhow::Result<()> {
    let env = C01TestEnv::start().await?;
    let (_, admin_cookie, admin_csrf, _) = bootstrap_and_login_admin_with_totp(&env).await?;

    // Create a member user without MFA for straightforward multi-session + rate-limit tests.
    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/users",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({
                "username": "bob",
                "email": "bob@example.com",
                "password": "BobPassword123456!",
                "role": "member"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);

    // Trigger 5 failed logins -> 6th returns 429 + Retry-After header!
    for _ in 0..5 {
        let (st, _, _) = env
            .request(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                None,
                &[("x-real-ip", "203.0.113.10")],
                Some(json!({ "identifier": "bob", "password": "WrongPassword!" })),
            )
            .await?;
        if st == StatusCode::TOO_MANY_REQUESTS {
            break;
        }
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    let (st, hdrs, rl_body) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[("x-real-ip", "203.0.113.10")],
            Some(json!({ "identifier": "bob", "password": "BobPassword123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdrs.contains_key(RETRY_AFTER));
    assert_eq!(rl_body["code"], "RATE_LIMITED");

    // Advance past lockout window -> login succeeds on 2 devices!
    env.clock.advance_seconds(65);
    let (st, h1, l1) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[("x-real-ip", "203.0.113.11"), ("user-agent", "Firefox/130")],
            Some(json!({ "identifier": "bob", "password": "BobPassword123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (c1, _) = extract_session_cookie_pair(&h1).unwrap();
    let csrf1 = l1["csrf_token"].as_str().unwrap().to_string();

    let (st, h2, l2) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[("x-real-ip", "203.0.113.12"), ("user-agent", "Chrome/130")],
            Some(json!({ "identifier": "bob", "password": "BobPassword123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (c2, _) = extract_session_cookie_pair(&h2).unwrap();
    let csrf2 = l2["csrf_token"].as_str().unwrap().to_string();

    // Missing CSRF or wrong Origin rejected with 403 CSRF_INVALID!
    let (st, _, csrf_err) = env
        .request(
            Method::PATCH,
            "/api/v1/auth/me/preferences",
            Some(&c1),
            None,
            Some("https://localhost"),
            &[],
            Some(json!({ "display_name": "Bob" })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(csrf_err["code"], "CSRF_INVALID");

    let (st, _, origin_err) = env
        .request(
            Method::PATCH,
            "/api/v1/auth/me/preferences",
            Some(&c1),
            Some(&csrf1),
            Some("https://evil.attacker.example"),
            &[],
            Some(json!({ "display_name": "Bob" })),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(origin_err["code"], "CSRF_INVALID");

    // Device list shows both sessions; revoke device 2 from device 1!
    let (st, _, sess_list) = env
        .request(
            Method::GET,
            "/api/v1/auth/sessions",
            Some(&c1),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let arr = sess_list.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    let other_id = arr.iter().find(|s| s["current"] == false).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, _) = env
        .request(
            Method::DELETE,
            &format!("/api/v1/auth/sessions/{other_id}"),
            Some(&c1),
            Some(&csrf1),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // Device 2 immediately returns 401!
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&c2),
            Some(&csrf2),
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Device 1 still works!
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&c1),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn c01_revocation_cascade_expiry_last_admin_guard_and_zero_secrets() -> anyhow::Result<()> {
    let env = C01TestEnv::start().await?;
    let (admin_id, admin_cookie, admin_csrf, _admin_totp_b32) =
        bootstrap_and_login_admin_with_totp(&env).await?;

    // 1. Last super-admin protection: cannot disable, demote, or expire sole super_admin!
    let admin_principal = env
        .service
        .authenticate_session_token(&admin_cookie, &Default::default())
        .await?
        .0;

    let err_disable = env
        .service
        .disable_user(&admin_principal, admin_id, "test", &Default::default())
        .await
        .unwrap_err();
    assert_eq!(err_disable.code, ErrorCode::ResourceConflict);

    let err_demote = env
        .service
        .update_user(
            &admin_principal,
            admin_id,
            &cp_domain::identity::UpdateUserRequestDto {
                display_name: None,
                role: Some(Role::Member),
                expires_at: None,
            },
            &Default::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err_demote.code, ErrorCode::ResourceConflict);

    let err_expire = env
        .service
        .update_user(
            &admin_principal,
            admin_id,
            &cp_domain::identity::UpdateUserRequestDto {
                display_name: None,
                role: None,
                expires_at: Some(Some(env.clock.now_utc() - Duration::seconds(10))),
            },
            &Default::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err_expire.code, ErrorCode::ResourceConflict);

    // 2. Create user A, login, seed API token, SSE stream, queued job, and active cloud instance!
    let (st, _, user_a_json) = env
        .request(
            Method::POST,
            "/api/v1/users",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({
                "username": "user_a",
                "email": "user_a@example.com",
                "password": "UserAPassword123456!",
                "role": "member"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let user_a_id = UserId(Uuid::parse_str(user_a_json["id"].as_str().unwrap())?);

    let (st, h_a, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(json!({ "identifier": "user_a", "password": "UserAPassword123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (user_a_cookie, _) = extract_session_cookie_pair(&h_a).unwrap();
    let user_a_principal = env
        .service
        .authenticate_session_token(&user_a_cookie, &Default::default())
        .await?
        .0;

    // Subscribe SSE stream for user A!
    let rev_rx = env
        .service
        .revocation_hub()
        .subscribe_session(user_a_id, user_a_principal.session_id);
    let (_live_tx, live_rx) = tokio::sync::mpsc::channel(4);
    let mut sse_stream = SseProtocolStream::from_mpsc(
        Vec::new(),
        live_rx,
        Some(rev_rx),
        std::time::Duration::from_secs(15),
    );

    // Seed API token, queued job, cloud_account + active instance, and confirmation token in DB.
    let raw_api_token = "cp_pat_test_secret_token_for_revocation_12345";
    let api_token_hash = sha256_bytes(raw_api_token.as_bytes());
    let job_id = Uuid::new_v4();
    let confirm_raw = "confirm_disable_user_a_1234567890";
    let confirm_hash = sha256_bytes(confirm_raw.as_bytes());
    let scope_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: user_a_id.0.to_string(),
        generation: 1,
    }])?;
    let params_str = canonical_params_digest(&json!({}))?;
    let scope_bytes = digest_str_to_bytes(&scope_str)?;
    let params_bytes = digest_str_to_bytes(&params_str)?;

    {
        let mut tx = cp_db::db::begin_rls_tx(&env.pools.app, &admin_principal).await?;

        sqlx::query(
            "INSERT INTO api_tokens (user_id, name, token_prefix, token_hash, scopes, user_token_version, expires_at)
             VALUES ($1, 'ci-tok', 'cp_pat_', $2, ARRAY['*'], 1, $3)",
        )
        .bind(user_a_id.0)
        .bind(&api_token_hash)
        .bind(env.clock.now_utc() + Duration::hours(24))
        .execute(&mut *tx)
        .await?;

        let acct_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO cloud_accounts (id, aws_account_id, alias, created_by_user_id)
             VALUES ($1, '111122223333', 'acct-c01', $2)",
        )
        .bind(acct_id)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO user_account_grants (tenant_user_id, cloud_account_id, allowed_actions, status, granted_by_user_id)
             VALUES ($1, $2, ARRAY['create', 'start', 'stop'], 'active', $3)",
        )
        .bind(user_a_id.0)
        .bind(acct_id)
        .bind(admin_id.0)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO instances (cloud_account_id, tenant_user_id, aws_account_id, region, cloud_name, display_alias, arn, resource_generation, platform, blueprint_id, bundle_id, ownership_status)
             VALUES ($1, $2, '111122223333', 'us-east-1', 'cp-c01-inst-1', 'inst-a', 'arn:aws:lightsail:us-east-1:111122223333:Instance/1', 1, 'linux', 'ubuntu_24_04', 'nano_3_0', 'assigned')",
        )
        .bind(acct_id)
        .bind(user_a_id.0)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO jobs (id, tenant_user_id, actor_user_id, action_type, trigger_source, status, action_intent_written)
             VALUES ($1, $2, $2, 'instance.start', 'api', 'queued', false)",
        )
        .bind(job_id)
        .bind(user_a_id.0)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO reauth_confirmations (user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at)
             VALUES ($1, $2, 'user.disable', $3, $4, $5)",
        )
        .bind(admin_id.0)
        .bind(&confirm_hash)
        .bind(&scope_bytes)
        .bind(&params_bytes)
        .bind(env.clock.now_utc() + Duration::minutes(5))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
    }

    // Verify API token works BEFORE disable.
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            None,
            None,
            None,
            &[("authorization", &format!("Bearer {raw_api_token}"))],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // Disable user A via HTTP route with reauth + X-Confirmation-Token!
    let (st, d_hdrs, disabled_body) = env
        .request(
            Method::POST,
            &format!("/api/v1/users/{}/disable", user_a_id.0),
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), confirm_raw)],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(disabled_body["disabled"], true);
    assert!(d_hdrs.contains_key("x-billing-notice"));
    assert!(d_hdrs.contains_key(&X_REQUEST_ID_HEADER));

    // Session & API token must immediately return 401!
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&user_a_cookie),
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
            None,
            &[("authorization", &format!("Bearer {raw_api_token}"))],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // SSE stream must immediately receive session.revoked and close!
    let ev = tokio::time::timeout(std::time::Duration::from_secs(2), sse_stream.next_event())
        .await?
        .expect("expected session.revoked event");
    assert_eq!(ev.event_type, SseEventType::SessionRevoked);
    assert!(sse_stream.next_event().await.is_none());

    // Pending job must be cancelled, while instance remains preserved for admin handling!
    {
        let mut tx = env.admin_pool.begin().await?;
        let job_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&mut *tx)
            .await?;
        assert_eq!(job_status, "cancelled");
        let inst_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM instances WHERE tenant_user_id = $1 AND deleted_at IS NULL",
        )
        .bind(user_a_id.0)
        .fetch_one(&mut *tx)
        .await?;
        assert_eq!(inst_count, 1);
        tx.commit().await?;
    }

    // 3. Test user_expiry enforcement when SimClock advances past expires_at!
    let exp_at = env.clock.now_utc() + Duration::minutes(10);
    let (st, _, user_b_json) = env
        .request(
            Method::POST,
            "/api/v1/users",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({
                "username": "user_b",
                "email": "user_b@example.com",
                "password": "UserBPassword123456!",
                "role": "member",
                "expires_at": exp_at
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let user_b_id = UserId(Uuid::parse_str(user_b_json["id"].as_str().unwrap())?);

    let (st, h_b, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(json!({ "identifier": "user_b", "password": "UserBPassword123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (user_b_cookie, _) = extract_session_cookie_pair(&h_b).unwrap();

    env.clock.advance_minutes(11);
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&user_b_cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    {
        let mut tx = begin_auth_context_tx(&env.pools.app).await?;
        let status_b: String = sqlx::query_scalar("SELECT status FROM users WHERE id = $1")
            .bind(user_b_id.0)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        assert_eq!(status_b, "expired");
    }

    // 4. Zero secrets in Debug representations!
    let boot_dto = BootstrapRequestDto {
        bootstrap_token: "secret_boot_tok_999".to_string(),
        username: "u".to_string(),
        email: "u@example.com".to_string(),
        password: "secret_pw_999".to_string(),
        display_name: None,
        timezone: None,
    };
    let dbg = format!("{boot_dto:?}");
    assert!(!dbg.contains("secret_boot_tok_999"));
    assert!(!dbg.contains("secret_pw_999"));

    let login_dto = LoginRequestDto {
        identifier: "u".to_string(),
        password: "secret_login_pw_999".to_string(),
    };
    assert!(!format!("{login_dto:?}").contains("secret_login_pw_999"));

    let totp_dto = TotpSetupResponseDto {
        secret: "JBSWY3DPEHPK3PXP".to_string(),
        otpauth_uri: "otpauth://totp/secret".to_string(),
        setup_token: "setup_tok_999".to_string(),
    };
    let tdbg = format!("{totp_dto:?}");
    assert!(!tdbg.contains("JBSWY3DPEHPK3PXP"));
    assert!(!tdbg.contains("setup_tok_999"));

    let rec_dto = RecoveryCodesResponseDto {
        codes: vec!["ABCD-EFGH-IJKL".to_string()],
        generated_at: env.clock.now_utc(),
    };
    assert!(!format!("{rec_dto:?}").contains("ABCD-EFGH-IJKL"));

    let inv_dto = CreateInvitationResponseDto {
        invitation: cp_domain::identity::InvitationItemDto {
            id: "1".to_string(),
            email: "x@example.com".to_string(),
            role: Role::Member,
            status: cp_domain::identity::InvitationStatus::Pending,
            expires_at: env.clock.now_utc(),
            created_at: env.clock.now_utc(),
        },
        invite_token: "secret_inv_999".to_string(),
    };
    assert!(!format!("{inv_dto:?}").contains("secret_inv_999"));

    let rst_dto = IssuedPasswordResetDto {
        reset_token: "secret_rst_999".to_string(),
        expires_at: env.clock.now_utc(),
    };
    assert!(!format!("{rst_dto:?}").contains("secret_rst_999"));

    let ch_dto = ChangePasswordRequestDto {
        current_password: "old_pw_secret".to_string(),
        new_password: "new_pw_secret".to_string(),
    };
    let cdbg = format!("{ch_dto:?}");
    assert!(!cdbg.contains("old_pw_secret"));
    assert!(!cdbg.contains("new_pw_secret"));

    let sess_mat = IssuedSessionMaterial {
        session_id: cp_core::SessionId::new_v4(),
        session_token: Zeroizing::new("secret_sess_999".to_string()),
        csrf_token: Zeroizing::new("secret_csrf_999".to_string()),
        expires_at: env.clock.now_utc(),
    };
    let sdbg = format!("{sess_mat:?}");
    assert!(!sdbg.contains("secret_sess_999"));
    assert!(!sdbg.contains("secret_csrf_999"));

    let login_res_dto = LoginResponseDto {
        status: LoginStatus::MfaRequired,
        mfa_challenge_token: Some("secret_mfa_ch_999".to_string()),
        allowed_mfa_methods: vec![MfaMethod::Totp],
        csrf_token: Some("secret_csrf_888".to_string()),
        user: None,
    };
    let ldbg = format!("{login_res_dto:?}");
    assert!(!ldbg.contains("secret_mfa_ch_999"));
    assert!(!ldbg.contains("secret_csrf_888"));

    env.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn c01_preferences_password_change_role_demotion_reauth_and_audit_zero_secrets(
) -> anyhow::Result<()> {
    let env = C01TestEnv::start().await?;
    let (admin_id, admin_cookie, admin_csrf, admin_totp_b32) =
        bootstrap_and_login_admin_with_totp(&env).await?;

    // 1. Update own preferences (valid & invalid timezone).
    let (st, _, _) = env
        .request(
            Method::PATCH,
            "/api/v1/auth/me/preferences",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({ "timezone": "Invalid/Zone" })),
        )
        .await?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    let (st, _, prefs_ok) = env
        .request(
            Method::PATCH,
            "/api/v1/auth/me/preferences",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({
                "display_name": "Primary Admin",
                "timezone": "Asia/Shanghai",
                "locale": "en-US"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(prefs_ok["display_name"], "Primary Admin");
    assert_eq!(prefs_ok["timezone"], "Asia/Shanghai");
    assert_eq!(prefs_ok["locale"], "en-US");

    // 2. Create 2nd super_admin (to allow demoting one without hitting last-admin guard) and member user C.
    let (st, _, admin2_json) = env
        .request(
            Method::POST,
            "/api/v1/users",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({
                "username": "admin2",
                "email": "admin2@example.com",
                "password": "Admin2Password123456!",
                "role": "super_admin"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let admin2_id = Uuid::parse_str(admin2_json["id"].as_str().unwrap())?;

    // Admin2 logs in before MFA enrollment -> mfa_enrollment_required; admin demotes admin2 to member (with reauth + confirmation).
    let (st, h_a2, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(json!({ "identifier": "admin2", "password": "Admin2Password123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (a2_cookie, _) = extract_session_cookie_pair(&h_a2).unwrap();

    // Advance 6 minutes -> admin's reauth expires (403 REAUTH_REQUIRED), then re-authenticate with TOTP!
    env.clock.advance_seconds(360);
    let confirm_demote = "confirm_demote_admin2_1234567890";
    let patch_body = json!({ "role": "member" });
    let scope_str = compute_target_scope_digest(&[ResourceGenerationRef {
        resource_type: ResourceKind::User,
        resource_id: admin2_id.to_string(),
        generation: 1,
    }])?;
    let params_str = canonical_params_digest(&patch_body)?;
    let admin_principal = env
        .service
        .authenticate_session_token(&admin_cookie, &Default::default())
        .await?
        .0;
    {
        let mut tx = cp_db::db::begin_rls_tx(&env.pools.app, &admin_principal).await?;
        sqlx::query(
            "INSERT INTO reauth_confirmations (user_id, token_hash, action_type, target_scope_digest, params_digest, expires_at)
             VALUES ($1, $2, 'user.update', $3, $4, $5)",
        )
        .bind(admin_id.0)
        .bind(sha256_bytes(confirm_demote.as_bytes()))
        .bind(digest_str_to_bytes(&scope_str)?)
        .bind(digest_str_to_bytes(&params_str)?)
        .bind(env.clock.now_utc() + Duration::minutes(5))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }

    // Without fresh reauth -> 403 REAUTH_REQUIRED!
    let (st, _, reauth_err) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/users/{admin2_id}"),
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), confirm_demote)],
            Some(patch_body.clone()),
        )
        .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(reauth_err["code"], "REAUTH_REQUIRED");

    // Reauth with TOTP!
    let sb = decode_totp_base32(&admin_totp_b32)?;
    let totp = build_totp_from_secret(&sb)?;
    let tcode = totp
        .generate(env.clock.now_utc().timestamp() as u64)
        .to_string();
    let (st, _, reauth_ok) = env
        .request(
            Method::POST,
            "/api/v1/auth/reauth",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({ "method": "totp", "totp_code": tcode })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert!(reauth_ok["reauthenticated_until"].is_string());

    // Now PATCH /users/{admin2_id} succeeds and revokes admin2's prior session!
    let (st, _, demoted) = env
        .request(
            Method::PATCH,
            &format!("/api/v1/users/{admin2_id}"),
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[(X_CONFIRMATION_TOKEN_HEADER.as_str(), confirm_demote)],
            Some(patch_body),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(demoted["role"], "member");

    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&a2_cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 3. Test change_my_password keeps current session alive and revokes other sessions!
    let (st, h_s1, l_s1) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(json!({ "identifier": "admin2", "password": "Admin2Password123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (s1_cookie, _) = extract_session_cookie_pair(&h_s1).unwrap();
    let s1_csrf = l_s1["csrf_token"].as_str().unwrap().to_string();

    let (st, h_s2, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            None,
            &[],
            Some(json!({ "identifier": "admin2", "password": "Admin2Password123456!" })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (s2_cookie, _) = extract_session_cookie_pair(&h_s2).unwrap();

    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/me/password",
            Some(&s1_cookie),
            Some(&s1_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({
                "current_password": "Admin2Password123456!",
                "new_password": "Admin2NewPassword999!"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::OK);

    // s1 remains valid, s2 is immediately invalidated!
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&s1_cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = env
        .request(
            Method::GET,
            "/api/v1/auth/me",
            Some(&s2_cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 4. Test invitations list + revoke, users pagination, force-logout, and logout!
    let (st, _, inv) = env
        .request(
            Method::POST,
            "/api/v1/invitations",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            Some(json!({ "email": "revoked@example.com", "role": "readonly" })),
        )
        .await?;
    assert_eq!(st, StatusCode::CREATED);
    let inv_id = inv["invitation"]["id"].as_str().unwrap();
    let inv_tok = inv["invite_token"].as_str().unwrap();

    let (st, _, inv_list) = env
        .request(
            Method::GET,
            "/api/v1/invitations?limit=10",
            Some(&admin_cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(inv_list["items"].as_array().unwrap().len(), 1);

    let (st, _, rev_inv) = env
        .request(
            Method::POST,
            &format!("/api/v1/invitations/{inv_id}/revoke"),
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rev_inv["status"], "revoked");

    let (st, _, _) = env
        .request(
            Method::POST,
            "/api/v1/invitations/accept",
            None,
            None,
            None,
            &[],
            Some(json!({
                "invite_token": inv_tok,
                "username": "revuser",
                "password": "RevUserPassword123!"
            })),
        )
        .await?;
    assert_eq!(st, StatusCode::CONFLICT);

    // Force logout admin2, then logout admin1.
    let (st, _, fl) = env
        .request(
            Method::POST,
            &format!("/api/v1/users/{admin2_id}/force-logout"),
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fl["revoked_sessions"], 1);

    let (st, _, users_page) = env
        .request(
            Method::GET,
            "/api/v1/users?limit=1&sort_by=username&sort_dir=asc",
            Some(&admin_cookie),
            None,
            None,
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(users_page["items"].as_array().unwrap().len(), 1);
    assert_eq!(users_page["pagination"]["has_more"], true);

    let (st, logout_hdrs, _) = env
        .request(
            Method::POST,
            "/api/v1/auth/logout",
            Some(&admin_cookie),
            Some(&admin_csrf),
            Some("https://localhost"),
            &[],
            None,
        )
        .await?;
    assert_eq!(st, StatusCode::OK);
    let (_, clear_line) = extract_session_cookie_pair(&logout_hdrs).unwrap();
    assert!(clear_line.contains("Max-Age=0"));

    // Verify audit_logs & login_audit_logs contain zero plaintext secrets!
    {
        let mut tx = env.admin_pool.begin().await?;
        let audit_dump: Vec<String> = sqlx::query_scalar(
            "SELECT COALESCE(after_state::text, '') || ' ' || COALESCE(before_state::text, '') FROM audit_logs",
        )
        .fetch_all(&mut *tx)
        .await?;
        let login_dump: Vec<String> = sqlx::query_scalar(
            "SELECT COALESCE(failure_reason, '') || ' ' || username_attempted FROM login_audit_logs",
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;

        for row in audit_dump.iter().chain(login_dump.iter()) {
            assert!(!row.contains("AdminPassword123456!"));
            assert!(!row.contains("Admin2Password123456!"));
            assert!(!row.contains("Admin2NewPassword999!"));
            assert!(!row.contains(inv_tok));
            assert!(!row.contains(&admin_totp_b32));
            assert!(!row.contains("cp_boot_"));
            assert!(!row.contains("cp_sess_"));
        }
    }

    env.shutdown().await;
    Ok(())
}
