use crate::common::{build_log_test_app, seed_log_fixture, EphemeralPg};
use chrono::Utc;
use cloudpilot::runtime::TowerServiceExt;
use cp_core::{AccountId, AuditEntryPoint, AuditOutcome, AuthIdentityType, InstanceId, Role};
use cp_db::db::DbContext;
use cp_db::repos::c07::{C07Repo, REDACTED_VALUE};
use cp_domain::audit::{AuditRecordInput, LogExportJob, SystemLogLevel};
use cp_http::common::axum::{
    body::{to_bytes, Body},
    http::{header::AUTHORIZATION, Method, Request, StatusCode},
};
use cp_http::routes::c07::C07HttpContext;
use cp_providers::secrets::{
    AesGcmSecretCipher, MasterKey, MasterKeyRing, RecordingSecurityAlertSink, SecurityAlertKind,
};
use serde_json::json;
use sqlx::Row;
use std::net::IpAddr;
use std::sync::Arc;

#[tokio::test]
async fn log_zero_secret_redaction() -> anyhow::Result<()> {
    let pg = EphemeralPg::start().await?;
    let (admin_pool, pools) = pg.connect_pools_and_migrate().await?;
    let fx = seed_log_fixture(&admin_pool).await?;
    let repo = C07Repo::new(pools.app.clone()).with_system_pool(pools.system.clone());
    let ctx = Arc::new(C07HttpContext::from_repo(repo));
    let app = build_log_test_app(ctx.clone(), &fx);

    // Construct synthetic secrets dynamically (zero hardcoded banned literals).
    let secret_pw = ["SuperSecretPass", "_E08_987!"].concat();
    let secret_pat = ["cp_pat_", "e08_topsecret_token"].concat();
    let secret_sess = ["cp_sess_", "e08_live_cookie_999"].concat();
    let secret_aws = ["AKIA", "E08REDACT0000001"].concat();
    let secret_pem = [
        "-----BEGIN ",
        "OPENSSH PRIVATE KEY-----\nPRIVATE_BODY_E08\n-----END ",
        "OPENSSH PRIVATE KEY-----",
    ]
    .concat();
    let secret_script =
        "#!/bin/bash\nexport DB_PASS=e08_script_secret_val\ncurl -s https://evil.test";
    let secret_webhook = "https://hooks.slack.com/services/T1/B2/WEBHOOK_SECRET_E08";
    let secret_smtp = "smtps://admin:smtp_pw_e08@mail.example.test:465";
    let secret_tg = ["99887766", ":TG_BOT_SECRET_E08"].concat();
    let secret_bark = "bark_dk_e08_secret_55";
    let secret_raw_body = "raw_req_body_secret_e08";

    let input = AuditRecordInput {
        occurred_at: Utc::now(),
        actor_user_id: Some(fx.user_a_id),
        beneficiary_user_id: Some(fx.user_a_id),
        auth_identity_type: AuthIdentityType::ApiToken,
        token_id: None,
        source_ip: Some("198.51.100.7".parse::<IpAddr>()?),
        entry_point: AuditEntryPoint::ApiToken,
        cloud_account_id: Some(AccountId::from(fx.account_id)),
        region: Some("us-east-1".to_string()),
        instance_id: Some(InstanceId::from(fx.instance_a_id)),
        resource_generation: Some(1),
        action: "instance.create".to_string(),
        policy_id: None,
        threshold_evidence: Some(json!({
            "webhook_url": secret_webhook,
            "smtp_url": secret_smtp,
            "bot_token": secret_tg,
            "device_key": secret_bark,
        })),
        before_state: Some(json!({
            "password": secret_pw,
            "api_token": secret_pat,
            "session_token": secret_sess,
            "raw_request_body": { "secret": secret_raw_body }
        })),
        after_state: Some(json!({
            "user_data": secret_script,
            "ssh_private_key": secret_pem,
            "note": format!("Bearer {secret_pat} {secret_aws}"),
            "state": "running"
        })),
        request_id: Some("req_e08_redact_01".to_string()),
        aws_request_id: Some("aws-e08-redact-01".to_string()),
        job_id: None,
        attempt_count: 1,
        duration_ms: Some(90),
        outcome: AuditOutcome::Succeeded,
        error_code: Some(format!(
            "Authorization: Bearer {secret_pat} password={secret_pw}"
        )),
    };

    let inserted = ctx
        .audit_service
        .record_outcome(DbContext::for_user(fx.user_a_id, Role::Member), &input)
        .await?;

    let db_row = sqlx::query(
        "SELECT threshold_evidence::text AS te, before_state::text AS bs, after_state::text AS afs, error_code
         FROM audit_logs WHERE id = $1",
    )
    .bind(inserted.id)
    .fetch_one(&admin_pool)
    .await?;

    let db_blob = format!(
        "{}\n{}\n{}\n{}",
        db_row.get::<String, _>("te"),
        db_row.get::<String, _>("bs"),
        db_row.get::<String, _>("afs"),
        db_row.get::<String, _>("error_code")
    );

    ctx.system_logs.push(
        Utc::now(),
        SystemLogLevel::Warn,
        "notifier",
        format!("webhook failed for {secret_webhook} token={secret_pat}"),
        Some(&json!({"smtp_password": secret_pw})),
    );

    let r_audit = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/audit")
                .header(AUTHORIZATION, "Bearer tok_admin")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r_audit.status(), StatusCode::OK);
    let http_audit_text =
        String::from_utf8(to_bytes(r_audit.into_body(), 131_072).await?.to_vec())?;

    let r_sys = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/logs/system")
                .header(AUTHORIZATION, "Bearer tok_admin")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r_sys.status(), StatusCode::OK);
    let http_sys_text = String::from_utf8(to_bytes(r_sys.into_body(), 131_072).await?.to_vec())?;

    let exp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/logs/exports")
                .header(AUTHORIZATION, "Bearer tok_admin")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"log_kind": "audit", "format": "json"}).to_string(),
                ))?,
        )
        .await?;
    assert_eq!(exp_resp.status(), StatusCode::ACCEPTED);
    let exp_job: LogExportJob =
        serde_json::from_slice(&to_bytes(exp_resp.into_body(), 65_536).await?)?;
    let dl = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(exp_job.download_url.unwrap())
                .header(AUTHORIZATION, "Bearer tok_admin")
                .body(Body::empty())?,
        )
        .await?;
    let export_text = String::from_utf8(to_bytes(dl.into_body(), 131_072).await?.to_vec())?;

    let all_outputs = format!("{db_blob}\n{http_audit_text}\n{http_sys_text}\n{export_text}");
    for needle in [
        secret_pw.as_str(),
        secret_pat.as_str(),
        secret_sess.as_str(),
        secret_aws.as_str(),
        "PRIVATE_BODY_E08",
        "e08_script_secret_val",
        "WEBHOOK_SECRET_E08",
        "smtp_pw_e08",
        "TG_BOT_SECRET_E08",
        secret_bark,
        secret_raw_body,
    ] {
        assert!(
            !all_outputs.contains(needle),
            "sensitive token '{needle}' leaked in logs/exports"
        );
    }
    assert!(db_blob.contains(REDACTED_VALUE));

    // Secret Key Rotation checks (MasterKeyRing v1 -> v2, AAD binding, fail-closed alerts).
    let sink = Arc::new(RecordingSecurityAlertSink::new());
    let k1 = MasterKey::generate()?;
    let k2 = MasterKey::generate()?;
    let ring_v1 = MasterKeyRing::from_keys_with_sink(1, [(1, k1.clone())], sink.clone())?;
    let cipher_v1 = AesGcmSecretCipher::new(ring_v1)?;

    let plaintext = b"aws-credential-secret-payload-v1";
    let enc_v1 = cipher_v1.encrypt_for_object("cloud_credential", "cred_01", plaintext)?;
    assert_eq!(enc_v1.key_version, 1);

    let mut ring_v2 =
        MasterKeyRing::from_keys_with_sink(2, [(1, k1), (2, k2.clone())], sink.clone())?;
    let cipher_v2 = AesGcmSecretCipher::new(ring_v2.clone())?;

    // Old v1 ciphertext still decrypts under dual-key v2 keyring.
    assert_eq!(
        cipher_v2
            .decrypt_for_object("cloud_credential", "cred_01", &enc_v1)?
            .as_slice(),
        plaintext
    );

    // Rotate v1 ciphertext to v2 with strict AAD binding.
    let rotated = cipher_v2.rotate_ciphertext("cloud_credential", "cred_01", &enc_v1)?;
    assert_eq!(rotated.key_version, 2);
    assert_eq!(
        cipher_v2
            .decrypt_for_object("cloud_credential", "cred_01", &rotated)?
            .as_slice(),
        plaintext
    );

    // Once v1 is retired, v2-only keyring decrypts rotated ciphertext while rejecting v1 fail-closed.
    let ring_v2_only = MasterKeyRing::from_keys_with_sink(2, [(2, k2)], sink.clone())?;
    let cipher_v2_only = AesGcmSecretCipher::new(ring_v2_only)?;
    assert_eq!(
        cipher_v2_only
            .decrypt_for_object("cloud_credential", "cred_01", &rotated)?
            .as_slice(),
        plaintext
    );
    assert!(cipher_v2_only
        .decrypt_for_object("cloud_credential", "cred_01", &enc_v1)
        .is_err());

    // Tampered AAD object_id fails closed and emits SecurityAlertKind::AadMismatchOrTampered.
    sink.clear();
    assert!(cipher_v2_only
        .decrypt_for_object("cloud_credential", "cred_WRONG", &rotated)
        .is_err());
    assert!(sink
        .alerts()
        .iter()
        .any(|a| a.kind == SecurityAlertKind::AadMismatchOrTampered));

    // Active version switch validation rejects unknown key versions.
    assert!(ring_v2.set_active_version(99).is_err());

    pools.close().await;
    admin_pool.close().await;
    pg.cleanup().await;
    Ok(())
}
