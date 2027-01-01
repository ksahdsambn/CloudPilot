//! Stage D task D17 integration test suite (`MSG-01`: Telegram Bot notification adapter).

use chrono::{TimeZone, Utc};
use cp_core::{
    CoreResult, ErrorCode, NotificationChannel, NotificationChannelKind, NotificationMessage,
    NotificationSeverity,
};
use cp_http::common::async_trait;
use cp_http::common::axum::{
    body::Bytes,
    extract::Path,
    http::{header::LOCATION, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use cp_http::routes::d17::{build_telegram_adapter_from_config, parse_telegram_channel_config};
use cp_providers::egress::{DnsResolver, PolicyEgressValidator};
use cp_providers::messaging::telegram::{
    escape_html, escape_markdown_v2, format_telegram_chunks, format_telegram_chunks_with_limit,
    redact_bot_token, telegram_retry_after_secs, TelegramAdapter, TelegramConfig,
    TelegramOverflowMode, TelegramParseMode, TELEGRAM_MAX_MESSAGE_CHARS,
};
use cp_sim::http_mock::HttpFault;
use cp_sim::messaging_mocks::MockTelegramServer;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;

fn sample_message(title: &str, summary: &str) -> NotificationMessage {
    NotificationMessage {
        event_id: "evt_d17_001".to_string(),
        delivery_id: "del_d17_001".to_string(),
        dedup_key: "dedup_d17_001".to_string(),
        timestamp: Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap(),
        category: "traffic.threshold".to_string(),
        severity: NotificationSeverity::Critical,
        title: title.to_string(),
        summary: summary.to_string(),
        beneficiary_user_id: None,
        resource: Some(json!({
            "instance_name": "prod_web_01",
            "region": "us-east-1"
        })),
        details: json!({
            "percent": 92.5,
            "note": "usage [high] > 90%"
        }),
        action_url: Some("https://panel.example.com/instances/inst_1?tab=metrics".to_string()),
    }
}

fn test_loopback_validator() -> PolicyEgressValidator {
    PolicyEgressValidator::new()
        .with_test_loopback_allowed(true)
        .with_test_http_allowed(true)
}

/// Strictly validates Telegram `MarkdownV2` text:
/// - No dangling trailing `\`
/// - All reserved characters (`_`, `[`, `]`, `(`, `)`, `~`, `` ` ``, `>`, `#`, `+`, `-`, `=`, `|`, `{`, `}`, `.`, `!`)
///   outside intentional inline `[Open](url)` links must be escaped
/// - `*` bold markers must be balanced (even count of unescaped `*`)
fn assert_valid_markdown_v2(text: &str) {
    assert_eq!(
        text.chars().rev().take_while(|&c| c == '\\').count() % 2,
        0,
        "dangling trailing backslash in MarkdownV2: {text}"
    );

    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    let mut unescaped_stars = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' {
            assert!(
                i + 1 < chars.len(),
                "dangling backslash at end of MarkdownV2: {text}"
            );
            i += 2;
            continue;
        }
        if ch == '*' {
            unescaped_stars += 1;
            i += 1;
            continue;
        }
        // Allow our own explicit `Action: [Open](...)` inline link syntax.
        if text[byte_offset(text, i)..].starts_with("[Open](") {
            if let Some(close_rel) = find_unescaped_closing_paren(&chars[i + 7..]) {
                i += 7 + close_rel + 1;
                continue;
            }
        }
        assert!(
            !matches!(
                ch,
                '_' | '['
                    | ']'
                    | '('
                    | ')'
                    | '~'
                    | '`'
                    | '>'
                    | '#'
                    | '+'
                    | '-'
                    | '='
                    | '|'
                    | '{'
                    | '}'
                    | '.'
                    | '!'
            ),
            "unescaped MarkdownV2 char '{ch}' at index {i} in: {text}"
        );
        i += 1;
    }

    assert_eq!(
        unescaped_stars % 2,
        0,
        "unbalanced '*' bold markers in MarkdownV2: {text}"
    );
}

fn byte_offset(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(idx, _)| idx)
}

fn find_unescaped_closing_paren(slice: &[char]) -> Option<usize> {
    let mut i = 0usize;
    while i < slice.len() {
        if slice[i] == '\\' {
            i += 2;
            continue;
        }
        if slice[i] == ')' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Strictly validates Telegram `HTML` text:
/// - Only `<b>`, `</b>`, `<a href="...">`, `</a>` tags are present and balanced
/// - All bare `&` belong to `&lt;`, `&gt;`, `&amp;`, `&quot;`, `&#39;`
fn assert_valid_telegram_html(text: &str) {
    let mut open_b = 0usize;
    let mut open_a = 0usize;
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(lt) = rest.find('<') {
            assert_valid_html_entities(&rest[..lt]);
            let after_lt = &rest[lt..];
            if let Some(gt) = after_lt.find('>') {
                let tag = &after_lt[..=gt];
                if tag == "<b>" {
                    open_b += 1;
                } else if tag == "</b>" {
                    assert!(open_b > 0, "unexpected </b> in HTML: {text}");
                    open_b -= 1;
                } else if tag.starts_with("<a href=\"") && tag.ends_with("\">") {
                    open_a += 1;
                } else if tag == "</a>" {
                    assert!(open_a > 0, "unexpected </a> in HTML: {text}");
                    open_a -= 1;
                } else {
                    panic!("unexpected unescaped HTML tag '{tag}' in: {text}");
                }
                rest = &after_lt[gt + 1..];
            } else {
                panic!("unclosed '<' in HTML: {text}");
            }
        } else {
            assert_valid_html_entities(rest);
            break;
        }
    }
    assert_eq!(open_b, 0, "unclosed <b> tag in HTML: {text}");
    assert_eq!(open_a, 0, "unclosed <a> tag in HTML: {text}");
}

fn assert_valid_html_entities(segment: &str) {
    assert!(!segment.contains('>'), "unescaped '>' in HTML: {segment}");
    let mut rest = segment;
    while let Some(pos) = rest.find('&') {
        let after = &rest[pos..];
        let valid = after.starts_with("&lt;")
            || after.starts_with("&gt;")
            || after.starts_with("&amp;")
            || after.starts_with("&quot;")
            || after.starts_with("&#39;");
        assert!(valid, "unescaped '&' or broken entity in HTML: {after}");
        rest = &after[1..];
    }
}

#[derive(Debug)]
struct StaticDnsResolver {
    addrs: Vec<SocketAddr>,
}

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, _host: &str, port: u16) -> CoreResult<Vec<SocketAddr>> {
        Ok(self
            .addrs
            .iter()
            .map(|a| SocketAddr::new(a.ip(), if a.port() == 0 { port } else { a.port() }))
            .collect())
    }
}

// ============================================================================
// 1. Message delivery & thread/topic ID via MockTelegramServer
// ============================================================================

#[tokio::test]
async fn telegram_adapter_delivers_message_and_tests_connection() {
    let tg = MockTelegramServer::start().await;
    let bot_token = "987654321:ABC-DEF_secret_bot_token";
    tg.set_expected_token(Some(bot_token.to_string()));

    let cfg = TelegramConfig::new(bot_token, "-1001234567890")
        .with_message_thread_id(Some(42))
        .with_base_url(Some(tg.base_url().to_string()))
        .with_parse_mode(TelegramParseMode::MarkdownV2);

    let adapter = TelegramAdapter::with_egress_validator(cfg, test_loopback_validator())
        .expect("valid telegram config");
    assert_eq!(adapter.kind(), NotificationChannelKind::Telegram);

    let conn_receipt = adapter
        .test_connection()
        .await
        .expect("getMe test_connection succeeds");
    assert!(conn_receipt.accepted);
    assert_eq!(conn_receipt.receipt_id, "tg_bot_10001");
    assert_eq!(conn_receipt.message.as_deref(), Some("@cloudpilot_sim_bot"));

    let msg = sample_message(
        "Instance _prod_web_ *alert* [us-east]",
        "Traffic reached >90% <critical>",
    );
    let receipt = adapter.send(&msg).await.expect("sendMessage succeeds");
    assert!(receipt.accepted);
    assert_eq!(receipt.receipt_id, "tg_1");

    let reqs = tg.recorded_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].method, "GET");
    assert!(reqs[0].path.ends_with("/getMe"));
    assert_eq!(reqs[1].method, "POST");
    assert!(reqs[1].path.ends_with("/sendMessage"));

    let body = reqs[1].body_json.as_ref().expect("sendMessage JSON body");
    assert_eq!(body["chat_id"], json!(-1001234567890_i64));
    assert_eq!(body["message_thread_id"], json!(42));
    assert_eq!(body["parse_mode"], json!("MarkdownV2"));
    assert_eq!(body["disable_web_page_preview"], json!(true));
    let sent_text = body["text"].as_str().expect("text field");
    assert_valid_markdown_v2(sent_text);
    assert!(sent_text.contains("\\_prod\\_web\\_"));
    assert!(sent_text.contains("\\*alert\\*"));
    assert!(sent_text.contains("\\[us\\-east\\]"));
    assert!(sent_text.contains("\\>90%"));
}

// ============================================================================
// 2. Strict validating mock server proving escaping prevents 400 parse errors
// ============================================================================

#[tokio::test]
async fn telegram_escaping_of_special_chars_prevents_400_parse_errors() {
    // Also verify helper functions directly
    let raw = r"a_b*c[d]e<f>g&h\i(j)~`>#+=-|{}.!";
    let md = escape_markdown_v2(raw);
    assert!(md.contains(r"\_"));
    assert!(md.contains(r"\*"));
    assert!(md.contains(r"\["));
    assert!(md.contains(r"\]"));
    assert!(md.contains(r"\>"));
    assert!(md.contains(r"\\"));
    assert_valid_markdown_v2(&md);

    let html = escape_html("a_b*c[d]e<f>g&h");
    assert_eq!(html, "a_b*c[d]e&lt;f&gt;g&amp;h");
    assert_valid_telegram_html(&html);

    // Spawn a strict Telegram mock server that rejects any unescaped MarkdownV2/HTML with HTTP 400
    async fn strict_send_message(Path(_bot_segment): Path<String>, body: Bytes) -> Response {
        let val: Value = serde_json::from_slice(&body).expect("valid json");
        let text = val["text"].as_str().unwrap_or("");
        let parse_mode = val["parse_mode"].as_str();
        let valid = match parse_mode {
            Some("MarkdownV2") => {
                std::panic::catch_unwind(|| assert_valid_markdown_v2(text)).is_ok()
            }
            Some("HTML") => std::panic::catch_unwind(|| assert_valid_telegram_html(text)).is_ok(),
            _ => true,
        };
        if !valid {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error_code": 400,
                    "description": "Bad Request: can't parse entities"
                })),
            )
                .into_response();
        }
        (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "result": { "message_id": 77 }
            })),
        )
            .into_response()
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/{bot_segment}/sendMessage", post(strict_send_message));
    let handle = tokio::spawn(async move {
        let _ = cp_http::common::axum::serve(listener, app).await;
    });
    let base_url = format!("http://{addr}");

    let tricky_msg = sample_message(
        "Alert _under_ *star* [left] right <xml> & tag",
        "Details: _ * [ ] < > & \\ ( ) ~ ` # + - = | { } . !",
    );

    // MarkdownV2 delivery against strict validator
    let md_adapter = TelegramAdapter::with_egress_validator(
        TelegramConfig::new("111:SECRET", "@cloudpilot_alerts")
            .with_base_url(Some(base_url.clone()))
            .with_parse_mode(TelegramParseMode::MarkdownV2),
        test_loopback_validator(),
    )
    .unwrap();
    let md_rcpt = md_adapter
        .send(&tricky_msg)
        .await
        .expect("MarkdownV2 must not trigger 400 entity parse error");
    assert_eq!(md_rcpt.receipt_id, "tg_77");

    // HTML delivery against strict validator
    let html_adapter = TelegramAdapter::with_egress_validator(
        TelegramConfig::new("111:SECRET", "@cloudpilot_alerts")
            .with_base_url(Some(base_url))
            .with_parse_mode(TelegramParseMode::Html),
        test_loopback_validator(),
    )
    .unwrap();
    let html_rcpt = html_adapter
        .send(&tricky_msg)
        .await
        .expect("HTML must not trigger 400 entity parse error");
    assert_eq!(html_rcpt.receipt_id, "tg_77");

    handle.abort();
}

// ============================================================================
// 3. 4096-char message chunking & truncation with redaction preserved
// ============================================================================

#[tokio::test]
async fn telegram_4096_chunking_and_truncation_preserve_redaction_and_valid_markup() {
    let tg = MockTelegramServer::start().await;
    let bot_token = "555666:VERY_SECRET_BOT_TOKEN";
    tg.set_expected_token(Some(bot_token.to_string()));

    let repeated_specials = "metric_alert*item[1]<ok>&val ".repeat(260);
    let mut long_msg = sample_message("Huge _Alert_ *Title* [v1]", &repeated_specials);
    long_msg.summary.push_str(&format!(
        " leak1=https://api.telegram.org/bot{bot_token}/sendMessage leak2=cp_tok_abc123456 leak3=https://admin:pass@db.internal/x"
    ));
    long_msg.details = json!({
        "bot_token": bot_token,
        "password": "super-secret-password",
        "region": "ap-northeast-1",
        "payload": "x_y*z[0]".repeat(400)
    });

    // Chunking at 4096 limit (MarkdownV2)
    let chunks = format_telegram_chunks(
        &long_msg,
        TelegramParseMode::MarkdownV2,
        TelegramOverflowMode::Chunk,
        5,
        Some(bot_token),
    );
    assert!(chunks.len() >= 2, "expected multiple 4096-char chunks");
    for chunk in &chunks {
        assert!(chunk.chars().count() <= TELEGRAM_MAX_MESSAGE_CHARS);
        assert!(chunk.encode_utf16().count() <= TELEGRAM_MAX_MESSAGE_CHARS);
        assert!(!chunk.contains(bot_token));
        assert!(!chunk.contains("cp_tok_abc123456"));
        assert!(!chunk.contains("super-secret-password"));
        assert!(!chunk.contains("admin:pass"));
        assert_valid_markdown_v2(chunk);
    }
    let joined = chunks.join("\n");
    assert!(joined.contains("\\[REDACTED\\]"));

    // Also test over MockTelegramServer to verify multi-chunk delivery & receipt IDs
    let adapter = TelegramAdapter::with_egress_validator(
        TelegramConfig::new(bot_token, "-100999")
            .with_base_url(Some(tg.base_url().to_string()))
            .with_parse_mode(TelegramParseMode::MarkdownV2)
            .with_overflow_mode(TelegramOverflowMode::Chunk),
        test_loopback_validator(),
    )
    .unwrap();
    let receipt = adapter.send(&long_msg).await.expect("chunked send ok");
    assert!(receipt.accepted);
    assert!(receipt.receipt_id.contains(','));
    assert_eq!(tg.recorded_requests().len(), chunks.len());

    // Truncation mode (HTML) & small limit boundary tests ensuring entities & [REDACTED] never split
    let html_truncated = format_telegram_chunks_with_limit(
        &long_msg,
        TelegramParseMode::Html,
        TelegramOverflowMode::Truncate,
        1,
        Some(bot_token),
        256,
    );
    assert_eq!(html_truncated.len(), 1);
    assert!(html_truncated[0].chars().count() <= 256);
    assert!(html_truncated[0].ends_with("[truncated]"));
    assert!(!html_truncated[0].contains(bot_token));
    assert_valid_telegram_html(&html_truncated[0]);

    let md_truncated = format_telegram_chunks_with_limit(
        &long_msg,
        TelegramParseMode::MarkdownV2,
        TelegramOverflowMode::Truncate,
        1,
        Some(bot_token),
        256,
    );
    assert_eq!(md_truncated.len(), 1);
    assert!(md_truncated[0].chars().count() <= 256);
    assert!(md_truncated[0].ends_with("\\[truncated\\]"));
    assert_valid_markdown_v2(&md_truncated[0]);
}

// ============================================================================
// 4. 429 retryability & retry_after classification
// ============================================================================

#[tokio::test]
async fn telegram_429_is_classified_as_retryable_with_retry_after() {
    let tg = MockTelegramServer::start().await;
    let bot_token = "429000:TOKEN_429";
    tg.set_expected_token(Some(bot_token.to_string()));

    // First inject Telegram-style 429 JSON (`parameters.retry_after`)
    tg.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(12),
        body: Some(json!({
            "ok": false,
            "error_code": 429,
            "description": "Too Many Requests: retry after 12",
            "parameters": { "retry_after": 12 }
        })),
    });

    let adapter = TelegramAdapter::with_egress_validator(
        TelegramConfig::new(bot_token, "-100111").with_base_url(Some(tg.base_url().to_string())),
        test_loopback_validator(),
    )
    .unwrap();

    let err = adapter
        .send(&sample_message("Rate Limit", "Testing 429"))
        .await
        .expect_err("429 should fail with ProviderThrottled");
    assert_eq!(err.code, ErrorCode::ProviderThrottled);
    assert!(err.retryable, "429 must be classified retryable=true");
    assert_eq!(telegram_retry_after_secs(&err), Some(12));
    assert!(!err.message.contains(bot_token));

    // Also test generic Retry-After header fault (from HttpFault::RateLimit429 default body)
    tg.inject_fault(HttpFault::RateLimit429 {
        retry_after_secs: Some(5),
        body: None,
    });
    let err2 = adapter
        .send(&sample_message(
            "Rate Limit 2",
            "Testing header retry_after",
        ))
        .await
        .expect_err("429 header fault should fail with ProviderThrottled");
    assert_eq!(err2.code, ErrorCode::ProviderThrottled);
    assert!(err2.retryable);
    assert_eq!(telegram_retry_after_secs(&err2), Some(5));
}

// ============================================================================
// 5. 401 invalid token handling & zero bot-token leakage in Debug/URLs/errors
// ============================================================================

#[tokio::test]
async fn telegram_401_and_errors_never_leak_bot_token() {
    let tg = MockTelegramServer::start().await;
    tg.set_expected_token(Some("999999:REAL_TOKEN".to_string()));

    let bad_token = "111222:WRONG_SECRET_TOKEN_XYZ";
    let cfg =
        TelegramConfig::new(bad_token, "-100123").with_base_url(Some(tg.base_url().to_string()));

    // Debug output and masked_endpoint must never leak the bot token
    let cfg_debug = format!("{cfg:?}");
    assert!(!cfg_debug.contains(bad_token));
    assert!(cfg_debug.contains("[REDACTED]"));

    let adapter = TelegramAdapter::with_egress_validator(cfg, test_loopback_validator()).unwrap();
    let adapter_debug = format!("{adapter:?}");
    assert!(!adapter_debug.contains(bad_token));
    assert!(!adapter.masked_endpoint().contains(bad_token));

    // 401 on sendMessage
    let send_err = adapter
        .send(&sample_message("Auth Test", "Should fail 401"))
        .await
        .expect_err("401 should fail with Unauthorized");
    assert_eq!(send_err.code, ErrorCode::Unauthorized);
    assert!(!send_err.retryable);
    assert!(!send_err.message.contains(bad_token));
    assert!(!format!("{send_err:?}").contains(bad_token));

    // 401 on getMe (test_connection)
    let conn_err = adapter
        .test_connection()
        .await
        .expect_err("getMe 401 should fail with Unauthorized");
    assert_eq!(conn_err.code, ErrorCode::Unauthorized);
    assert!(!conn_err.retryable);
    assert!(!conn_err.message.contains(bad_token));

    // Connection refused / reqwest transport error must also scrub URL & token
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let dead_adapter = TelegramAdapter::with_egress_validator(
        TelegramConfig::new(bad_token, "-100123")
            .with_base_url(Some(format!("http://{closed_addr}"))),
        test_loopback_validator(),
    )
    .unwrap();
    let net_err = dead_adapter
        .send(&sample_message("Closed Port", "Transport error"))
        .await
        .expect_err("closed port must error");
    assert!(
        !net_err.message.contains(bad_token),
        "transport error leaked bot token: {}",
        net_err.message
    );

    // Direct scrub helper test
    let scrubbed = redact_bot_token(
        &format!(
            "error sending request for url (https://api.telegram.org/bot{bad_token}/sendMessage)"
        ),
        Some(bad_token),
    );
    assert!(!scrubbed.contains(bad_token));
    assert!(scrubbed.contains("/bot[REDACTED]/sendMessage"));
}

// ============================================================================
// 6. SSRF validation on custom base URL via C08 PolicyEgressValidator
// ============================================================================

#[tokio::test]
async fn telegram_custom_base_url_enforces_c08_ssrf_validation() {
    let secret_token = "777888:SSRF_SECRET_TOKEN";
    let blocked_urls = [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "https://127.0.0.1:8443",
        "http://169.254.169.254/latest/meta-data",
        "https://10.0.0.12",
        "https://172.16.0.10",
        "https://192.168.1.50",
        "https://[::1]:8443",
        "http://api.telegram.org",
    ];

    for bad_url in blocked_urls {
        let cfg =
            TelegramConfig::new(secret_token, "-100555").with_base_url(Some(bad_url.to_string()));
        let adapter = TelegramAdapter::new(cfg).expect("structural config is valid");
        let err = adapter
            .send(&sample_message("SSRF Test", "Must block"))
            .await
            .expect_err(&format!("SSRF target {bad_url} must be blocked"));
        assert_eq!(
            err.code,
            ErrorCode::EgressBlocked,
            "expected EgressBlocked for {bad_url}, got {err:?}"
        );
        assert!(!err.message.contains(secret_token));
    }

    // Embedded credentials in custom base_url are rejected at config validation
    let cred_cfg = TelegramConfig::new(secret_token, "-100555")
        .with_base_url(Some("https://user:pass@proxy.example.com".to_string()));
    assert_eq!(
        TelegramAdapter::new(cred_cfg).unwrap_err().code,
        ErrorCode::EgressBlocked
    );

    // DNS resolving to private RFC1918 IP is blocked even for HTTPS hostname
    let private_dns = Arc::new(StaticDnsResolver {
        addrs: vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)),
            443,
        )],
    });
    let dns_validator = PolicyEgressValidator::new().with_resolver(private_dns);
    let dns_adapter = TelegramAdapter::with_egress_validator(
        TelegramConfig::new(secret_token, "-100555")
            .with_base_url(Some("https://tg-proxy.internal.example".to_string())),
        dns_validator,
    )
    .unwrap();
    let dns_err = dns_adapter
        .send(&sample_message("DNS Rebind", "Private IP"))
        .await
        .expect_err("private DNS IP must be blocked");
    assert_eq!(dns_err.code, ErrorCode::EgressBlocked);
    assert!(!dns_err.message.contains(secret_token));

    // HTTP 302 redirect to metadata endpoint must be blocked by RedirectPolicy::BlockAll
    let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_addr = redir_listener.local_addr().unwrap();
    let redir_app = Router::new().route(
        "/{bot_segment}/sendMessage",
        post(|| async {
            (
                StatusCode::FOUND,
                [(LOCATION, "http://169.254.169.254/latest/meta-data")],
            )
        }),
    );
    let redir_handle = tokio::spawn(async move {
        let _ = cp_http::common::axum::serve(redir_listener, redir_app).await;
    });
    let redir_adapter = TelegramAdapter::with_egress_validator(
        TelegramConfig::new(secret_token, "-100555")
            .with_base_url(Some(format!("http://{redir_addr}"))),
        test_loopback_validator(),
    )
    .unwrap();
    let redir_err = redir_adapter
        .send(&sample_message("Redirect SSRF", "Must block 302"))
        .await
        .expect_err("302 redirect must be blocked");
    assert_eq!(redir_err.code, ErrorCode::EgressBlocked);
    assert!(!redir_err.message.contains(secret_token));
    redir_handle.abort();

    // Also verify D17 HTTP route helper config parser & builder
    let parsed_cfg = parse_telegram_channel_config(&json!({
        "bot_token": secret_token,
        "chat_id": -100123456_i64,
        "message_thread_id": 9,
        "parse_mode": "html"
    }))
    .expect("D17 helper parses Telegram JSON config");
    assert_eq!(parsed_cfg.chat_id, "-100123456");
    assert_eq!(parsed_cfg.message_thread_id, Some(9));
    assert_eq!(parsed_cfg.parse_mode, TelegramParseMode::Html);
    assert!(parsed_cfg.masked_target().contains("#topic:9"));

    let built = build_telegram_adapter_from_config(
        &json!({
            "bot_token": secret_token,
            "chat_id": "@cloudpilot_ops"
        }),
        PolicyEgressValidator::default(),
    )
    .expect("D17 helper constructs TelegramAdapter");
    assert_eq!(built.kind(), NotificationChannelKind::Telegram);
}

#[tokio::test]
async fn telegram_503_is_retryable_and_403_is_non_retryable() {
    let tg = MockTelegramServer::start().await;
    let bot_token = "303030:ERR_CLASS_TOKEN";
    tg.set_expected_token(Some(bot_token.to_string()));

    let adapter = TelegramAdapter::with_egress_validator(
        TelegramConfig::new(bot_token, "-100303")
            .with_base_url(Some(tg.base_url().to_string()))
            .with_parse_mode(TelegramParseMode::PlainText),
        test_loopback_validator(),
    )
    .unwrap();

    tg.inject_fault(HttpFault::ServerError5xx {
        status: 503,
        body: Some(json!({"ok": false, "error_code": 503, "description": "Service Unavailable"})),
    });
    let err_503 = adapter
        .send(&sample_message("503 Test", "Upstream error"))
        .await
        .expect_err("503 should fail");
    assert_eq!(err_503.code, ErrorCode::ProviderTimeout);
    assert!(err_503.retryable, "5xx must be retryable");
    assert!(!err_503.message.contains(bot_token));

    tg.inject_fault(HttpFault::CustomResponse {
        status: 403,
        body: json!({"ok": false, "error_code": 403, "description": "Forbidden: bot was blocked by the user"}).to_string(),
    });
    let err_403 = adapter
        .send(&sample_message("403 Test", "Blocked by user"))
        .await
        .expect_err("403 should fail");
    assert_eq!(err_403.code, ErrorCode::ProviderAccessDenied);
    assert!(!err_403.retryable, "403 must not be retryable");
    assert!(!err_403.message.contains(bot_token));
}

#[test]
fn telegram_utf16_emoji_chunking_stays_within_4096_code_units() {
    // Each rocket emoji is 1 char but 2 UTF-16 code units.
    let emoji_payload = "🚀".repeat(3000);
    let msg = sample_message("Emoji UTF-16 Test", &emoji_payload);
    let chunks = format_telegram_chunks(
        &msg,
        TelegramParseMode::MarkdownV2,
        TelegramOverflowMode::Chunk,
        5,
        None,
    );
    assert!(
        chunks.len() >= 2,
        "3000 emojis = 6000 UTF-16 code units must chunk"
    );
    for chunk in &chunks {
        assert!(chunk.chars().count() <= TELEGRAM_MAX_MESSAGE_CHARS);
        assert!(chunk.encode_utf16().count() <= TELEGRAM_MAX_MESSAGE_CHARS);
        assert_valid_markdown_v2(chunk);
    }
}
