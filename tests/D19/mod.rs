//! Stage D task D19 integration test suite (`MSG-01`: SMTP Mail `NotificationChannel`,
//! C08 `EgressValidator` socket SSRF guard, pinned-IP anti-rebinding, RFC 5322 header
//! injection sanitization, 4xx vs 5xx status classification, and zero password leakage).

use chrono::{TimeZone, Utc};
use cp_core::{
    CoreError, CoreResult, ErrorCode, NotificationChannel, NotificationChannelKind,
    NotificationMessage, NotificationSeverity, RequestId,
};
use cp_http::common::{async_trait, AppState};
use cp_http::routes::build_router;
use cp_http::routes::d19::{
    mail_error_to_api_error, mask_email_channel_target, parse_and_validate_email_channel_config,
    receipt_to_notification_delivery_json, redact_email_config_for_response,
    validate_email_channel_egress,
};
use cp_providers::egress::ipnet::IpNet;
use cp_providers::egress::{
    DnsResolver, EgressAllowlistEntry, EgressAllowlistPurpose, PolicyEgressValidator,
};
use cp_providers::messaging::mail::{
    MailMessagingModuleMarker, SmtpAuthMethod, SmtpMailChannel, SmtpMailConfig, SmtpTlsMode,
    Zeroizing,
};
use cp_sim::messaging_mocks::{MockSmtpServer, SmtpFault};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TEST_SMTP_PASSWORD: &str = "sUpEr-SeCrEt-Smtp-Pw-9911";

#[derive(Debug)]
struct ScriptedDnsResolver {
    calls: AtomicUsize,
    script: Mutex<Vec<Vec<SocketAddr>>>,
    fallback: Vec<SocketAddr>,
}

impl ScriptedDnsResolver {
    fn new(steps: Vec<Vec<SocketAddr>>) -> Self {
        let fallback = steps.last().cloned().unwrap_or_default();
        Self {
            calls: AtomicUsize::new(0),
            script: Mutex::new(steps),
            fallback,
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl DnsResolver for ScriptedDnsResolver {
    async fn resolve(&self, _host: &str, port: u16) -> CoreResult<Vec<SocketAddr>> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.script.lock().expect("scripted dns lock");
        let addrs = guard.get(idx).unwrap_or(&self.fallback);
        Ok(addrs
            .iter()
            .map(|a| SocketAddr::new(a.ip(), if a.port() == 0 { port } else { a.port() }))
            .collect())
    }
}

fn sample_message(title: &str) -> NotificationMessage {
    NotificationMessage {
        event_id: "evt_d19_001".to_string(),
        delivery_id: "del_d19_001".to_string(),
        dedup_key: "dedup:evt_d19_001:chan_1".to_string(),
        timestamp: Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap(),
        category: "traffic.threshold".to_string(),
        severity: NotificationSeverity::High,
        title: title.to_string(),
        summary: "Instance web-prod-1 reached 92% monthly transfer quota.".to_string(),
        beneficiary_user_id: None,
        resource: Some(json!({"instance_name": "web-prod-1", "region": "us-east-1"})),
        details: json!({"used_pct": 92}),
        action_url: Some("https://panel.example.test/instances/web-prod-1".to_string()),
    }
}

fn loopback_test_config(host: &str, port: u16, auth_method: SmtpAuthMethod) -> SmtpMailConfig {
    SmtpMailConfig {
        host: host.to_string(),
        port,
        tls_mode: SmtpTlsMode::Plain,
        auth_method,
        username: Some("cp-mailer".to_string()),
        password: Some(Zeroizing::new(TEST_SMTP_PASSWORD.to_string())),
        from: "CloudPilot <noreply@example.test>".to_string(),
        to: vec![
            "Admin <admin@example.test>".to_string(),
            "ops@example.test".to_string(),
        ],
        reply_to: Some("support@example.test".to_string()),
        subject_prefix: Some("CloudPilot".to_string()),
        ehlo_domain: Some("cloudpilot.test".to_string()),
        extra_ca_pem: None,
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(5),
    }
}

fn assert_no_password_leak(text: &str, context: &str) {
    assert!(
        !text.contains(TEST_SMTP_PASSWORD),
        "{context} leaked plaintext SMTP password: {text}"
    );
}

#[tokio::test]
async fn d19_end_to_end_smtp_delivery_auth_plain_and_login_with_loopback_allowlist() {
    assert_eq!(MailMessagingModuleMarker::task_id(), "D19");

    let smtp = MockSmtpServer::start().await;
    let validator = Arc::new(PolicyEgressValidator::new().with_test_loopback_allowed(true));

    // 1. AUTH PLAIN + UTF-8 message + test_connection + send
    let cfg_plain = loopback_test_config("127.0.0.1", smtp.port(), SmtpAuthMethod::Plain);
    let channel = SmtpMailChannel::new(cfg_plain, Arc::clone(&validator)).unwrap();
    assert_eq!(channel.kind(), NotificationChannelKind::Email);

    let test_receipt = channel.test_connection().await.unwrap();
    assert!(test_receipt.accepted);
    assert!(test_receipt.receipt_id.starts_with("smtp-test-"));

    let msg = sample_message("流量告警：web-prod-1 达到 92%");
    let receipt = channel.send(&msg).await.unwrap();
    assert!(receipt.accepted);
    assert_eq!(receipt.receipt_id, "smtp-del_d19_001");

    let captured = smtp.captured_emails();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].mail_from, "noreply@example.test");
    assert_eq!(
        captured[0].rcpt_to,
        vec!["admin@example.test", "ops@example.test"]
    );
    assert_eq!(captured[0].auth_username.as_deref(), Some("cp-mailer"));
    assert_eq!(
        captured[0].auth_password.as_deref(),
        Some(TEST_SMTP_PASSWORD)
    );
    assert!(captured[0]
        .subject
        .as_deref()
        .is_some_and(|s| s.contains("CloudPilot")));
    assert!(captured[0].raw_data.contains("Content-Transfer-Encoding"));

    // 2. AUTH LOGIN
    smtp.clear_emails();
    let cfg_login = loopback_test_config("127.0.0.1", smtp.port(), SmtpAuthMethod::Login);
    let channel_login = SmtpMailChannel::new(cfg_login, validator).unwrap();
    let msg2 = sample_message("AUTH LOGIN Alert");
    let receipt2 = channel_login.send(&msg2).await.unwrap();
    assert!(receipt2.accepted);

    let captured2 = smtp.captured_emails();
    assert_eq!(captured2.len(), 1);
    assert_eq!(captured2[0].auth_username.as_deref(), Some("cp-mailer"));
    assert_eq!(
        captured2[0].auth_password.as_deref(),
        Some(TEST_SMTP_PASSWORD)
    );
    assert_eq!(
        captured2[0].subject.as_deref(),
        Some("[CloudPilot] AUTH LOGIN Alert")
    );
}

#[tokio::test]
async fn d19_ssrf_blocks_loopback_private_and_metadata_unless_explicitly_allowlisted() {
    let smtp = MockSmtpServer::start().await;
    let strict_validator = Arc::new(PolicyEgressValidator::new());

    // Loopback IP & localhost must be blocked when NOT allowlisted
    for blocked_host in ["127.0.0.1", "::1", "localhost"] {
        let cfg = loopback_test_config(blocked_host, smtp.port(), SmtpAuthMethod::Plain);
        let ch = SmtpMailChannel::new(cfg, Arc::clone(&strict_validator)).unwrap();
        let err = ch.send(&sample_message("Should block")).await.unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::EgressBlocked,
            "expected EgressBlocked for {blocked_host}, got {err:?}"
        );
    }
    assert!(
        smtp.captured_emails().is_empty(),
        "blocked loopback targets must never receive TCP/SMTP traffic"
    );

    // Private RFC1918 & cloud metadata IPs must be blocked by default
    for blocked_host in [
        "10.0.0.5",
        "192.168.1.25",
        "172.16.0.10",
        "169.254.169.254",
        "fd00:ec2::254",
    ] {
        let mut cfg = loopback_test_config(blocked_host, 587, SmtpAuthMethod::Auto);
        cfg.tls_mode = SmtpTlsMode::StartTls;
        let ch = SmtpMailChannel::new(cfg, Arc::clone(&strict_validator)).unwrap();
        let err = ch.test_connection().await.unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::EgressBlocked,
            "expected EgressBlocked for {blocked_host}, got {err:?}"
        );
    }

    // Even with an explicit NotificationSmtp allowlist for 10.20.30.0/24, cloud metadata remains blocked
    let allowlist_validator =
        Arc::new(
            PolicyEgressValidator::new().with_allowlist(vec![EgressAllowlistEntry {
                cidr: "10.20.30.0/24".parse::<IpNet>().unwrap(),
                purpose: EgressAllowlistPurpose::NotificationSmtp,
                description: "Internal SMTP relay".to_string(),
            }]),
        );

    let mut meta_cfg = loopback_test_config("169.254.169.254", 25, SmtpAuthMethod::None);
    meta_cfg.username = None;
    meta_cfg.password = None;
    let meta_ch = SmtpMailChannel::new(meta_cfg, Arc::clone(&allowlist_validator)).unwrap();
    assert_eq!(
        meta_ch.test_connection().await.unwrap_err().code,
        ErrorCode::EgressBlocked
    );

    // Non-allowlisted public IP with SmtpTlsMode::Plain must be rejected (must use STARTTLS/SMTPS)
    let mut public_plain_cfg = loopback_test_config("93.184.216.34", 25, SmtpAuthMethod::None);
    public_plain_cfg.username = None;
    public_plain_cfg.password = None;
    let public_plain_ch = SmtpMailChannel::new(public_plain_cfg, allowlist_validator).unwrap();
    assert_eq!(
        public_plain_ch.test_connection().await.unwrap_err().code,
        ErrorCode::EgressBlocked
    );
}

#[tokio::test]
async fn d19_dns_rebinding_prevented_by_single_pinned_resolution_and_starttls_no_downgrade() {
    let smtp = MockSmtpServer::start().await;

    // 1. DNS rebinding simulation: 1st resolve returns loopback (allowed in test),
    // 2nd resolve would return cloud metadata 169.254.169.254.
    // Adapter MUST resolve ONLY once and connect to the pinned IP from step 1.
    let rebind_resolver = Arc::new(ScriptedDnsResolver::new(vec![
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            smtp.port(),
        )],
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            smtp.port(),
        )],
    ]));
    let validator = Arc::new(
        PolicyEgressValidator::new()
            .with_test_loopback_allowed(true)
            .with_resolver(rebind_resolver.clone()),
    );

    let cfg = loopback_test_config(
        "rebind-smtp.example.test",
        smtp.port(),
        SmtpAuthMethod::Plain,
    );
    let ch = SmtpMailChannel::new(cfg, Arc::clone(&validator)).unwrap();
    let receipt = ch
        .send(&sample_message("Pinned IP Delivery"))
        .await
        .unwrap();
    assert!(receipt.accepted);
    assert_eq!(
        rebind_resolver.call_count(),
        1,
        "SMTP adapter must resolve DNS exactly once and connect to the pinned SocketAddr"
    );
    assert_eq!(smtp.captured_emails().len(), 1);

    // 2. Multi-record DNS answer containing a private/metadata IP alongside a public IP must fail
    // before any connection attempt.
    let poisoned_resolver = Arc::new(ScriptedDnsResolver::new(vec![vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 587),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 587),
    ]]));
    let strict_validator =
        Arc::new(PolicyEgressValidator::new().with_resolver(poisoned_resolver.clone()));
    let mut poisoned_cfg =
        loopback_test_config("poisoned-smtp.example.test", 587, SmtpAuthMethod::Auto);
    poisoned_cfg.tls_mode = SmtpTlsMode::StartTls;
    let poisoned_ch = SmtpMailChannel::new(poisoned_cfg, strict_validator).unwrap();
    assert_eq!(
        poisoned_ch.test_connection().await.unwrap_err().code,
        ErrorCode::EgressBlocked
    );
    assert_eq!(poisoned_resolver.call_count(), 1);

    // 3. STARTTLS required mode must NEVER silently downgrade to plaintext when server lacks STARTTLS
    smtp.clear_emails();
    let mut starttls_cfg = loopback_test_config("127.0.0.1", smtp.port(), SmtpAuthMethod::Plain);
    starttls_cfg.tls_mode = SmtpTlsMode::StartTls;
    let starttls_ch = SmtpMailChannel::new(starttls_cfg, validator).unwrap();
    let err = starttls_ch
        .send(&sample_message("Must Require STARTTLS"))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationError);
    assert!(!err.retryable);
    assert!(
        smtp.captured_emails().is_empty(),
        "STARTTLS failure must abort without sending plaintext email"
    );
}

#[tokio::test]
async fn d19_rejects_rfc5322_header_injection_in_subject_from_to_and_reply_to() {
    let smtp = MockSmtpServer::start().await;
    let validator = Arc::new(PolicyEgressValidator::new().with_test_loopback_allowed(true));

    // Subject CRLF injection via NotificationMessage::title
    let cfg = loopback_test_config("127.0.0.1", smtp.port(), SmtpAuthMethod::Plain);
    let ch = SmtpMailChannel::new(cfg, Arc::clone(&validator)).unwrap();

    for injected_title in [
        "Alert\r\nBcc: attacker@evil.test",
        "Alert\nCc: attacker@evil.test",
        "Alert\rX-Injected: yes",
        "Alert\0NullByte",
    ] {
        let err = ch.send(&sample_message(injected_title)).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationError);
        assert!(!err.retryable);
    }
    assert!(
        smtp.captured_emails().is_empty(),
        "CRLF injection must be rejected before connecting to SMTP"
    );

    // From / To / Reply-To / Subject-Prefix header injection rejected on config validation
    let mut bad_from = loopback_test_config("127.0.0.1", smtp.port(), SmtpAuthMethod::Plain);
    bad_from.from = "noreply@example.test\r\nBcc: evil@evil.test".to_string();
    assert_eq!(
        SmtpMailChannel::new(bad_from, Arc::clone(&validator))
            .unwrap_err()
            .code,
        ErrorCode::ValidationError
    );

    let mut bad_to = loopback_test_config("127.0.0.1", smtp.port(), SmtpAuthMethod::Plain);
    bad_to.to = vec!["admin@example.test\nBcc: evil@evil.test".to_string()];
    assert_eq!(
        SmtpMailChannel::new(bad_to, Arc::clone(&validator))
            .unwrap_err()
            .code,
        ErrorCode::ValidationError
    );

    let mut bad_reply = loopback_test_config("127.0.0.1", smtp.port(), SmtpAuthMethod::Plain);
    bad_reply.reply_to = Some("support@example.test\r\nX-Evil: 1".to_string());
    assert_eq!(
        SmtpMailChannel::new(bad_reply, Arc::clone(&validator))
            .unwrap_err()
            .code,
        ErrorCode::ValidationError
    );

    let mut bad_prefix = loopback_test_config("127.0.0.1", smtp.port(), SmtpAuthMethod::Plain);
    bad_prefix.subject_prefix = Some("CP\r\nBcc: evil@evil.test".to_string());
    assert_eq!(
        SmtpMailChannel::new(bad_prefix, validator)
            .unwrap_err()
            .code,
        ErrorCode::ValidationError
    );
}

#[tokio::test]
async fn d19_classifies_4xx_retryable_vs_5xx_permanent_and_leaks_zero_passwords() {
    let smtp = MockSmtpServer::start().await;
    let validator = Arc::new(PolicyEgressValidator::new().with_test_loopback_allowed(true));

    let cfg = loopback_test_config("127.0.0.1", smtp.port(), SmtpAuthMethod::Plain);
    let debug_cfg = format!("{cfg:?}");
    assert_no_password_leak(&debug_cfg, "SmtpMailConfig::fmt Debug");
    assert!(debug_cfg.contains("[REDACTED]"));

    let channel = SmtpMailChannel::new(cfg, validator).unwrap();
    let debug_channel = format!("{channel:?}");
    assert_no_password_leak(&debug_channel, "SmtpMailChannel::fmt Debug");

    // 421 Service unavailable -> retryable 4xx
    smtp.inject_fault(SmtpFault::ServiceUnavailable421);
    let err_421 = channel.send(&sample_message("Test 421")).await.unwrap_err();
    assert_eq!(err_421.code, ErrorCode::ProviderThrottled);
    assert!(err_421.retryable, "SMTP 421 must be retryable");
    assert_no_password_leak(&format!("{err_421:?} {err_421}"), "SMTP 421 error");

    // 450 Mailbox unavailable -> retryable 4xx
    smtp.inject_fault(SmtpFault::MailboxUnavailable450);
    let err_450 = channel.send(&sample_message("Test 450")).await.unwrap_err();
    assert_eq!(err_450.code, ErrorCode::ProviderThrottled);
    assert!(err_450.retryable, "SMTP 450 must be retryable");
    assert_no_password_leak(&format!("{err_450:?} {err_450}"), "SMTP 450 error");

    // 535 Auth failed -> permanent 5xx (ProviderAccessDenied, non-retryable, zero password leak)
    smtp.inject_fault(SmtpFault::AuthFailed535);
    let err_535 = channel.send(&sample_message("Test 535")).await.unwrap_err();
    assert_eq!(err_535.code, ErrorCode::ProviderAccessDenied);
    assert!(!err_535.retryable, "SMTP 535 must NOT be retryable");
    assert_no_password_leak(&format!("{err_535:?} {err_535}"), "SMTP 535 error");

    let api_err_535 = mail_error_to_api_error(err_535, RequestId("req_d19_535".to_string()));
    let resp_535 = api_err_535.to_error_response();
    assert!(!resp_535.retryable);
    assert_no_password_leak(&serde_json::to_string(&resp_535).unwrap(), "ApiError 535");

    // 550 Permanent reject -> permanent 5xx (ValidationError, non-retryable)
    smtp.inject_fault(SmtpFault::PermanentReject550);
    let err_550 = channel.send(&sample_message("Test 550")).await.unwrap_err();
    assert_eq!(err_550.code, ErrorCode::ValidationError);
    assert!(!err_550.retryable, "SMTP 550 must NOT be retryable");
    assert_no_password_leak(&format!("{err_550:?} {err_550}"), "SMTP 550 error");
}

#[tokio::test]
async fn d19_http_mail_helpers_and_router_integration() {
    let smtp = MockSmtpServer::start().await;
    let raw_json = json!({
        "host": "127.0.0.1",
        "port": smtp.port(),
        "tls_mode": "plain",
        "auth_method": "plain",
        "username": "cp-mailer",
        "smtp_password": TEST_SMTP_PASSWORD,
        "from": "CloudPilot <noreply@example.test>",
        "to": ["admin@example.test", "sec@example.test"],
        "subject_prefix": "CloudPilot"
    });

    let cfg = parse_and_validate_email_channel_config(&raw_json).unwrap();
    assert_no_password_leak(&format!("{cfg:?}"), "parsed SmtpMailConfig");

    let masked = mask_email_channel_target(&cfg);
    assert!(masked.contains("127.0.0.1"));
    assert!(masked.contains("a***@example.test"));
    assert!(masked.contains("s***@example.test"));
    assert_no_password_leak(&masked, "masked_target");

    let redacted_json = redact_email_config_for_response(&raw_json);
    assert_eq!(redacted_json["smtp_password"], "[REDACTED]");
    assert_no_password_leak(&redacted_json.to_string(), "redacted_json");

    let strict_validator = PolicyEgressValidator::new();
    let egress_err: CoreError = validate_email_channel_egress(&cfg, &strict_validator)
        .await
        .unwrap_err();
    assert_eq!(egress_err.code, ErrorCode::EgressBlocked);

    let test_validator = Arc::new(PolicyEgressValidator::new().with_test_loopback_allowed(true));
    let pinned = validate_email_channel_egress(&cfg, &test_validator)
        .await
        .unwrap();
    assert_eq!(pinned.len(), 1);

    let channel = SmtpMailChannel::new(cfg, test_validator).unwrap();
    let msg = sample_message("OpenAPI Delivery Helper Check");
    let receipt = channel.send(&msg).await.unwrap();
    let delivery_json =
        receipt_to_notification_delivery_json(&msg, "chan_email_1", &receipt, Utc::now()).unwrap();
    assert_eq!(delivery_json["status"], "accepted");
    assert_eq!(delivery_json["receipt_id"], "smtp-del_d19_001");

    // Ensure full router merges D19 cleanly without route collisions
    let _router = build_router(AppState::default());
}
