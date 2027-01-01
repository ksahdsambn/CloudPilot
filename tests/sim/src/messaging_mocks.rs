//! Deterministic HTTP & SMTP contract mock servers for Messaging adapters:
//! - Telegram Bot API (`MockTelegramServer`)
//! - Bark Push (`MockBarkServer`)
//! - Discord Webhook (`MockDiscordServer`)
//! - Custom Notification Webhook (`MockNotificationWebhookServer`, matching `openapi.yaml` v1.0 schema)
//! - SMTP Capture Server (`MockSmtpServer`, compatible with `lettre::AsyncSmtpTransport`)

use crate::http_mock::{
    maybe_apply_http_fault, verify_hmac_sha256, CapturedHttpRequest, HttpFault, MockHttpRecorder,
    RunningHttpMock,
};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

// ============================================================================
// 1. Telegram Bot API Mock Server
// ============================================================================

#[derive(Default, Debug)]
struct TelegramState {
    expected_token: Option<String>,
    next_message_id: i64,
}

pub struct MockTelegramServer {
    server: RunningHttpMock,
    state: Arc<Mutex<TelegramState>>,
}

impl MockTelegramServer {
    pub async fn start() -> Self {
        let state = Arc::new(Mutex::new(TelegramState {
            expected_token: None,
            next_message_id: 1,
        }));
        let recorder = MockHttpRecorder::new();

        #[derive(Clone)]
        struct Ctx {
            state: Arc<Mutex<TelegramState>>,
            recorder: MockHttpRecorder,
        }
        let ctx = Ctx {
            state: Arc::clone(&state),
            recorder: recorder.clone(),
        };

        async fn handle_get_me(
            State(ctx): State<Ctx>,
            Path(bot_segment): Path<String>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            let Some(token) = bot_segment.strip_prefix("bot") else {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, StatusCode::NOT_FOUND);
                return StatusCode::NOT_FOUND.into_response();
            };
            if let Some(ref exp) = ctx.state.lock().expect("tg state").expected_token {
                if exp != token {
                    ctx.recorder.record_request(
                        &method,
                        &uri,
                        &headers,
                        &body,
                        StatusCode::UNAUTHORIZED,
                    );
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({"ok": false, "error_code": 401, "description": "Unauthorized"})),
                    )
                        .into_response();
                }
            }
            ctx.recorder
                .record_request(&method, &uri, &headers, &body, StatusCode::OK);
            (
                StatusCode::OK,
                Json(serde_json::json!({"ok": true, "result": {"id": 10001, "is_bot": true, "username": "cloudpilot_sim_bot"}})),
            )
                .into_response()
        }

        async fn handle_send_message(
            State(ctx): State<Ctx>,
            Path(bot_segment): Path<String>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            let Some(token) = bot_segment.strip_prefix("bot") else {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, StatusCode::NOT_FOUND);
                return StatusCode::NOT_FOUND.into_response();
            };
            let mut st = ctx.state.lock().expect("tg state");
            if let Some(ref exp) = st.expected_token {
                if exp != token {
                    ctx.recorder.record_request(
                        &method,
                        &uri,
                        &headers,
                        &body,
                        StatusCode::UNAUTHORIZED,
                    );
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({"ok": false, "error_code": 401, "description": "Unauthorized"})),
                    )
                        .into_response();
                }
            }
            let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) else {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::BAD_REQUEST,
                );
                return StatusCode::BAD_REQUEST.into_response();
            };
            let msg_id = st.next_message_id;
            st.next_message_id += 1;
            let chat_id = val["chat_id"].clone();
            let text = val["text"].as_str().unwrap_or("");
            ctx.recorder
                .record_request(&method, &uri, &headers, &body, StatusCode::OK);
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "result": {
                        "message_id": msg_id,
                        "chat": {"id": chat_id},
                        "text": text
                    }
                })),
            )
                .into_response()
        }

        let router = Router::new()
            .route("/{bot_segment}/getMe", get(handle_get_me))
            .route("/{bot_segment}/sendMessage", post(handle_send_message))
            .with_state(ctx);
        let server = RunningHttpMock::spawn(router, recorder).await;
        Self { server, state }
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.server.base_url
    }

    pub fn set_expected_token(&self, token: Option<String>) {
        self.state.lock().expect("tg state").expected_token = token;
    }

    pub fn inject_fault(&self, fault: HttpFault) {
        self.server.recorder.inject_fault(fault);
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CapturedHttpRequest> {
        self.server.recorder.recorded_requests()
    }
}

// ============================================================================
// 2. Bark Push Mock Server
// ============================================================================

pub struct MockBarkServer {
    server: RunningHttpMock,
}

impl MockBarkServer {
    pub async fn start() -> Self {
        let recorder = MockHttpRecorder::new();

        async fn handle_ping(
            State(rec): State<MockHttpRecorder>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&rec, uri.path()).await {
                rec.record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            rec.record_request(&method, &uri, &headers, &body, StatusCode::OK);
            (
                StatusCode::OK,
                Json(serde_json::json!({"code": 200, "message": "pong", "timestamp": Utc::now().timestamp()})),
            )
                .into_response()
        }

        async fn handle_push(
            State(rec): State<MockHttpRecorder>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&rec, uri.path()).await {
                rec.record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            rec.record_request(&method, &uri, &headers, &body, StatusCode::OK);
            (
                StatusCode::OK,
                Json(serde_json::json!({"code": 200, "message": "success", "timestamp": Utc::now().timestamp()})),
            )
                .into_response()
        }

        async fn handle_device_push(
            State(rec): State<MockHttpRecorder>,
            Path(_device_key): Path<String>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            handle_push(State(rec), method, uri, headers, body).await
        }

        async fn handle_device_get(
            State(rec): State<MockHttpRecorder>,
            Path((_device_key, _title, _body)): Path<(String, String, String)>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            handle_push(State(rec), method, uri, headers, body).await
        }

        let router = Router::new()
            .route("/ping", get(handle_ping))
            .route("/healthz", get(handle_ping))
            .route("/push", post(handle_push))
            .route("/{device_key}", post(handle_device_push))
            .route("/{device_key}/{title}/{body}", get(handle_device_get))
            .with_state(recorder.clone());

        let server = RunningHttpMock::spawn(router, recorder).await;
        Self { server }
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.server.base_url
    }

    pub fn inject_fault(&self, fault: HttpFault) {
        self.server.recorder.inject_fault(fault);
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CapturedHttpRequest> {
        self.server.recorder.recorded_requests()
    }
}

// ============================================================================
// 3. Discord Webhook Mock Server
// ============================================================================

pub struct MockDiscordServer {
    server: RunningHttpMock,
}

impl MockDiscordServer {
    pub async fn start() -> Self {
        let recorder = MockHttpRecorder::new();

        async fn handle_get_webhook(
            State(rec): State<MockHttpRecorder>,
            Path((id, _token)): Path<(String, String)>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&rec, uri.path()).await {
                rec.record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            rec.record_request(&method, &uri, &headers, &body, StatusCode::OK);
            (
                StatusCode::OK,
                Json(serde_json::json!({"id": id, "type": 1, "name": "CloudPilot Sim"})),
            )
                .into_response()
        }

        async fn handle_post_webhook(
            State(rec): State<MockHttpRecorder>,
            Path((_id, _token)): Path<(String, String)>,
            Query(params): Query<BTreeMap<String, String>>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&rec, uri.path()).await {
                rec.record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) else {
                rec.record_request(&method, &uri, &headers, &body, StatusCode::BAD_REQUEST);
                return StatusCode::BAD_REQUEST.into_response();
            };
            if let Some(content) = val.get("content").and_then(|c| c.as_str()) {
                if content.chars().count() > 2000 {
                    rec.record_request(&method, &uri, &headers, &body, StatusCode::BAD_REQUEST);
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"message": "Invalid Form Body", "code": 50035, "errors": {"content": "Must be 2000 or fewer in length."}})),
                    )
                        .into_response();
                }
            }

            let wait = params.get("wait").is_some_and(|w| w == "true");
            if wait {
                rec.record_request(&method, &uri, &headers, &body, StatusCode::OK);
                (
                    StatusCode::OK,
                    Json(serde_json::json!({"id": "discord-msg-1", "content": val.get("content")})),
                )
                    .into_response()
            } else {
                rec.record_request(&method, &uri, &headers, &body, StatusCode::NO_CONTENT);
                StatusCode::NO_CONTENT.into_response()
            }
        }

        let router = Router::new()
            .route(
                "/api/webhooks/{id}/{token}",
                get(handle_get_webhook).post(handle_post_webhook),
            )
            .with_state(recorder.clone());

        let server = RunningHttpMock::spawn(router, recorder).await;
        Self { server }
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.server.base_url
    }

    pub fn inject_fault(&self, fault: HttpFault) {
        self.server.recorder.inject_fault(fault);
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CapturedHttpRequest> {
        self.server.recorder.recorded_requests()
    }
}

// ============================================================================
// 4. Custom Notification Webhook Mock Server (`openapi.yaml` v1.0 contract)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationWebhookPayload {
    pub schema_version: String,
    pub event_id: String,
    pub delivery_id: String,
    pub dedup_key: String,
    pub timestamp: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub beneficiary_user_id: Option<String>,
    pub resource: Option<serde_json::Value>,
    pub details: Option<serde_json::Value>,
    pub action_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationWebhookAckResponse {
    pub accepted: bool,
    pub receipt_id: String,
    pub received_at: Option<String>,
    pub message: Option<String>,
}

pub struct MockNotificationWebhookServer {
    server: RunningHttpMock,
    hmac_secret: Arc<Mutex<Option<String>>>,
}

impl MockNotificationWebhookServer {
    pub async fn start(hmac_secret: Option<String>) -> Self {
        let recorder = match &hmac_secret {
            Some(s) => MockHttpRecorder::with_hmac_secret(s.clone()),
            None => MockHttpRecorder::new(),
        };
        let secret_arc = Arc::new(Mutex::new(hmac_secret));

        #[derive(Clone)]
        struct Ctx {
            recorder: MockHttpRecorder,
            hmac_secret: Arc<Mutex<Option<String>>>,
        }
        let ctx = Ctx {
            recorder: recorder.clone(),
            hmac_secret: Arc::clone(&secret_arc),
        };

        async fn handle_health(
            State(ctx): State<Ctx>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            ctx.recorder
                .record_request(&method, &uri, &headers, &body, StatusCode::OK);
            (
                StatusCode::OK,
                Json(serde_json::json!({"ok": true, "schema_version": "1.0"})),
            )
                .into_response()
        }

        async fn handle_notify(
            State(ctx): State<Ctx>,
            method: Method,
            uri: Uri,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            if let Some((status, resp)) = maybe_apply_http_fault(&ctx.recorder, uri.path()).await {
                ctx.recorder
                    .record_request(&method, &uri, &headers, &body, status);
                return resp;
            }
            let Ok(payload) = serde_json::from_slice::<NotificationWebhookPayload>(&body) else {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::UNPROCESSABLE_ENTITY,
                );
                return StatusCode::UNPROCESSABLE_ENTITY.into_response();
            };
            if payload.schema_version != "1.0" {
                ctx.recorder.record_request(
                    &method,
                    &uri,
                    &headers,
                    &body,
                    StatusCode::UNPROCESSABLE_ENTITY,
                );
                return StatusCode::UNPROCESSABLE_ENTITY.into_response();
            }

            if let Some(ref secret) = *ctx.hmac_secret.lock().expect("notify secret") {
                let sig = headers
                    .get("x-cloudpilot-signature")
                    .or_else(|| headers.get("x-webhook-signature"))
                    .or_else(|| headers.get("x-signature"))
                    .and_then(|v| v.to_str().ok());
                let ts = headers
                    .get("x-cloudpilot-timestamp")
                    .or_else(|| headers.get("x-webhook-timestamp"))
                    .and_then(|v| v.to_str().ok());
                let valid = sig.is_some_and(|s| verify_hmac_sha256(secret, ts, &body, s));
                if !valid {
                    ctx.recorder.record_request(
                        &method,
                        &uri,
                        &headers,
                        &body,
                        StatusCode::UNAUTHORIZED,
                    );
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({"error": "invalid_hmac_signature"})),
                    )
                        .into_response();
                }
            }

            let ack = NotificationWebhookAckResponse {
                accepted: true,
                receipt_id: format!("rcpt-{}", payload.delivery_id),
                received_at: Some(Utc::now().to_rfc3339()),
                message: Some("accepted".to_string()),
            };
            ctx.recorder
                .record_request(&method, &uri, &headers, &body, StatusCode::OK);
            (StatusCode::OK, Json(ack)).into_response()
        }

        let router = Router::new()
            .route("/health", get(handle_health))
            .route("/", post(handle_notify))
            .route("/webhook", post(handle_notify))
            .route("/notify", post(handle_notify))
            .with_state(ctx);

        let server = RunningHttpMock::spawn(router, recorder).await;
        Self {
            server,
            hmac_secret: secret_arc,
        }
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.server.base_url
    }

    pub fn set_hmac_secret(&self, secret: Option<String>) {
        *self.hmac_secret.lock().expect("notify secret") = secret.clone();
        self.server.recorder.set_hmac_secret(secret);
    }

    pub fn inject_fault(&self, fault: HttpFault) {
        self.server.recorder.inject_fault(fault);
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CapturedHttpRequest> {
        self.server.recorder.recorded_requests()
    }
}

// ============================================================================
// 5. SMTP Mock / Capture Server (`lettre`-compatible local SMTP server)
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapturedEmail {
    pub seq: u64,
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub auth_username: Option<String>,
    pub auth_password: Option<String>,
    pub subject: Option<String>,
    pub body: String,
    pub raw_data: String,
    pub received_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub enum SmtpFault {
    ServiceUnavailable421,
    MailboxUnavailable450,
    AuthFailed535,
    PermanentReject550,
}

#[derive(Default, Debug)]
struct SmtpState {
    next_seq: u64,
    emails: Vec<CapturedEmail>,
    faults: VecDeque<SmtpFault>,
}

pub struct MockSmtpServer {
    pub addr: SocketAddr,
    state: Arc<Mutex<SmtpState>>,
    handle: JoinHandle<()>,
}

impl MockSmtpServer {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral SMTP port");
        let addr = listener.local_addr().expect("smtp local_addr");
        let state = Arc::new(Mutex::new(SmtpState::default()));
        let state_clone = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let st = Arc::clone(&state_clone);
                tokio::spawn(async move {
                    let _ = handle_smtp_conn(stream, st).await;
                });
            }
        });

        Self {
            addr,
            state,
            handle,
        }
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn inject_fault(&self, fault: SmtpFault) {
        self.state
            .lock()
            .expect("smtp state")
            .faults
            .push_back(fault);
    }

    #[must_use]
    pub fn captured_emails(&self) -> Vec<CapturedEmail> {
        self.state.lock().expect("smtp state").emails.clone()
    }

    pub fn clear_emails(&self) {
        self.state.lock().expect("smtp state").emails.clear();
    }
}

impl Drop for MockSmtpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn pop_matching_smtp_fault<F: FnMut(&SmtpFault) -> bool>(
    state: &Arc<Mutex<SmtpState>>,
    pred: F,
) -> Option<SmtpFault> {
    let mut st = state.lock().expect("smtp state");
    let idx = st.faults.iter().position(pred)?;
    st.faults.remove(idx)
}

async fn handle_smtp_conn(
    stream: tokio::net::TcpStream,
    state: Arc<Mutex<SmtpState>>,
) -> std::io::Result<()> {
    let (reader_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader_half);

    writer
        .write_all(b"220 cloudpilot-sim.local ESMTP Ready\r\n")
        .await?;

    let mut line = String::new();
    let mut mail_from = String::new();
    let mut rcpt_to: Vec<String> = Vec::new();
    let mut auth_username: Option<String> = None;
    let mut auth_password: Option<String> = None;

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        let upper = trimmed.to_ascii_uppercase();

        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            if pop_matching_smtp_fault(&state, |f| matches!(f, SmtpFault::ServiceUnavailable421))
                .is_some()
            {
                writer
                    .write_all(b"421 4.3.2 Service not available\r\n")
                    .await?;
                break;
            }
            writer
                .write_all(
                    b"250-cloudpilot-sim.local Hello\r\n250-SIZE 10485760\r\n250 AUTH PLAIN LOGIN\r\n",
                )
                .await?;
        } else if upper.starts_with("AUTH PLAIN") {
            if pop_matching_smtp_fault(&state, |f| matches!(f, SmtpFault::AuthFailed535)).is_some()
            {
                writer
                    .write_all(b"535 5.7.8 Authentication credentials invalid\r\n")
                    .await?;
                continue;
            }
            let arg = trimmed.get(10..).unwrap_or("").trim();
            let b64_creds = if arg.is_empty() {
                writer.write_all(b"334 \r\n").await?;
                line.clear();
                reader.read_line(&mut line).await?;
                line.trim().to_string()
            } else {
                arg.to_string()
            };
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64_creds) {
                let parts: Vec<&[u8]> = decoded.split(|b| *b == 0).collect();
                if parts.len() >= 3 {
                    auth_username = Some(String::from_utf8_lossy(parts[1]).to_string());
                    auth_password = Some(String::from_utf8_lossy(parts[2]).to_string());
                }
            }
            writer
                .write_all(b"235 2.7.0 Authentication successful\r\n")
                .await?;
        } else if upper.starts_with("AUTH LOGIN") {
            if pop_matching_smtp_fault(&state, |f| matches!(f, SmtpFault::AuthFailed535)).is_some()
            {
                writer
                    .write_all(b"535 5.7.8 Authentication credentials invalid\r\n")
                    .await?;
                continue;
            }
            writer.write_all(b"334 VXNlcm5hbWU6\r\n").await?;
            line.clear();
            reader.read_line(&mut line).await?;
            if let Ok(u) = base64::engine::general_purpose::STANDARD.decode(line.trim()) {
                auth_username = Some(String::from_utf8_lossy(&u).to_string());
            }
            writer.write_all(b"334 UGFzc3dvcmQ6\r\n").await?;
            line.clear();
            reader.read_line(&mut line).await?;
            if let Ok(p) = base64::engine::general_purpose::STANDARD.decode(line.trim()) {
                auth_password = Some(String::from_utf8_lossy(&p).to_string());
            }
            writer
                .write_all(b"235 2.7.0 Authentication successful\r\n")
                .await?;
        } else if upper.starts_with("MAIL FROM:") {
            let fault = pop_matching_smtp_fault(&state, |f| {
                matches!(
                    f,
                    SmtpFault::MailboxUnavailable450 | SmtpFault::PermanentReject550
                )
            });
            match fault {
                Some(SmtpFault::MailboxUnavailable450) => {
                    writer.write_all(b"450 4.2.0 Temporary failure\r\n").await?;
                    continue;
                }
                Some(SmtpFault::PermanentReject550) => {
                    writer.write_all(b"550 5.1.0 Rejected\r\n").await?;
                    continue;
                }
                _ => {}
            }
            mail_from = extract_smtp_addr(trimmed);
            rcpt_to.clear();
            writer.write_all(b"250 2.1.0 Ok\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            rcpt_to.push(extract_smtp_addr(trimmed));
            writer.write_all(b"250 2.1.5 Ok\r\n").await?;
        } else if upper == "DATA" {
            writer
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
            let mut raw = String::new();
            loop {
                line.clear();
                let m = reader.read_line(&mut line).await?;
                if m == 0 {
                    break;
                }
                let t = line.trim_end_matches(&['\r', '\n'][..]);
                if t == "." {
                    break;
                }
                let unescaped = t.strip_prefix("..").unwrap_or(t);
                raw.push_str(unescaped);
                raw.push('\n');
            }
            let (subject, body_text) = parse_email_subject_and_body(&raw);
            {
                let mut st = state.lock().expect("smtp state");
                st.next_seq += 1;
                let seq = st.next_seq;
                st.emails.push(CapturedEmail {
                    seq,
                    mail_from: mail_from.clone(),
                    rcpt_to: rcpt_to.clone(),
                    auth_username: auth_username.clone(),
                    auth_password: auth_password.clone(),
                    subject,
                    body: body_text,
                    raw_data: raw,
                    received_at: Utc::now(),
                });
            }
            writer
                .write_all(b"250 2.0.0 Ok: queued as sim-msg\r\n")
                .await?;
        } else if upper == "RSET" {
            mail_from.clear();
            rcpt_to.clear();
            writer.write_all(b"250 2.0.0 Ok\r\n").await?;
        } else if upper == "NOOP" {
            writer.write_all(b"250 2.0.0 Ok\r\n").await?;
        } else if upper == "QUIT" {
            writer.write_all(b"221 2.0.0 Bye\r\n").await?;
            break;
        } else {
            writer
                .write_all(b"502 5.5.2 Error: command not recognized\r\n")
                .await?;
        }
    }
    Ok(())
}

fn extract_smtp_addr(cmd: &str) -> String {
    if let (Some(start), Some(end)) = (cmd.find('<'), cmd.rfind('>')) {
        if end > start {
            return cmd[start + 1..end].to_string();
        }
    }
    cmd.split(':').nth(1).unwrap_or("").trim().to_string()
}

fn parse_email_subject_and_body(raw: &str) -> (Option<String>, String) {
    let mut subject = None;
    let mut parts = raw.splitn(2, "\n\n");
    let header_block = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("").to_string();
    for line in header_block.lines() {
        if let Some(rest) = line
            .strip_prefix("Subject:")
            .or_else(|| line.strip_prefix("subject:"))
        {
            subject = Some(rest.trim().to_string());
        }
    }
    (subject, body)
}
