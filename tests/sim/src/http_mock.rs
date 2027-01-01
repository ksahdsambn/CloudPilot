//! Common HTTP mock server infrastructure: request capture, HMAC-SHA256 verification,
//! idempotency key extraction, and 429/5xx/delay fault injection.

use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapturedHttpRequest {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub body_bytes: Vec<u8>,
    pub body_json: Option<serde_json::Value>,
    pub idempotency_key: Option<String>,
    pub hmac_signature: Option<String>,
    pub hmac_verified: Option<bool>,
    pub status_returned: u16,
}

#[derive(Clone, Debug)]
pub enum HttpFault {
    RateLimit429 {
        retry_after_secs: Option<u64>,
        body: Option<serde_json::Value>,
    },
    ServerError5xx {
        status: u16,
        body: Option<serde_json::Value>,
    },
    DelayMs {
        delay_ms: u64,
    },
    CustomResponse {
        status: u16,
        body: String,
    },
}

#[derive(Clone, Debug)]
struct QueuedHttpFault {
    path_prefix: Option<String>,
    fault: HttpFault,
}

#[derive(Debug, Default)]
struct RecorderInner {
    next_seq: u64,
    hmac_secret: Option<String>,
    requests: Vec<CapturedHttpRequest>,
    faults: VecDeque<QueuedHttpFault>,
}

#[derive(Clone, Default, Debug)]
pub struct MockHttpRecorder {
    inner: Arc<Mutex<RecorderInner>>,
}

impl MockHttpRecorder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_hmac_secret(secret: impl Into<String>) -> Self {
        let rec = Self::new();
        rec.set_hmac_secret(Some(secret.into()));
        rec
    }

    pub fn set_hmac_secret(&self, secret: Option<String>) {
        let mut st = self.inner.lock().expect("mock http recorder poisoned");
        st.hmac_secret = secret;
    }

    pub fn inject_fault(&self, fault: HttpFault) {
        let mut st = self.inner.lock().expect("mock http recorder poisoned");
        st.faults.push_back(QueuedHttpFault {
            path_prefix: None,
            fault,
        });
    }

    pub fn inject_fault_for_path(&self, path_prefix: impl Into<String>, fault: HttpFault) {
        let mut st = self.inner.lock().expect("mock http recorder poisoned");
        st.faults.push_back(QueuedHttpFault {
            path_prefix: Some(path_prefix.into()),
            fault,
        });
    }

    #[must_use]
    pub fn recorded_requests(&self) -> Vec<CapturedHttpRequest> {
        self.inner
            .lock()
            .expect("mock http recorder poisoned")
            .requests
            .clone()
    }

    pub fn clear_requests(&self) {
        self.inner
            .lock()
            .expect("mock http recorder poisoned")
            .requests
            .clear();
    }

    pub fn pop_fault(&self, path: &str) -> Option<HttpFault> {
        let mut st = self.inner.lock().expect("mock http recorder poisoned");
        let idx = st.faults.iter().position(|f| match &f.path_prefix {
            None => true,
            Some(prefix) => path.starts_with(prefix),
        })?;
        st.faults.remove(idx).map(|q| q.fault)
    }

    #[must_use]
    pub fn verify_hmac(&self, headers: &HeaderMap, body: &Bytes) -> bool {
        let secret = {
            let st = self.inner.lock().expect("mock http recorder poisoned");
            st.hmac_secret.clone()
        };
        let Some(secret) = secret else {
            return true;
        };
        let sig = headers
            .get("x-cloudpilot-signature")
            .or_else(|| headers.get("x-webhook-signature"))
            .or_else(|| headers.get("x-signature"))
            .and_then(|v| v.to_str().ok());
        let ts = headers
            .get("x-cloudpilot-timestamp")
            .or_else(|| headers.get("x-webhook-timestamp"))
            .and_then(|v| v.to_str().ok());
        sig.is_some_and(|s| verify_hmac_sha256(&secret, ts, body, s))
    }

    pub fn record_request(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        status_returned: StatusCode,
    ) {
        let mut header_map = BTreeMap::new();
        for (name, val) in headers {
            if let Ok(s) = val.to_str() {
                header_map.insert(name.as_str().to_ascii_lowercase(), s.to_string());
            }
        }
        let body_json: Option<serde_json::Value> = serde_json::from_slice(body).ok();
        let idempotency_key = header_map.get("idempotency-key").cloned().or_else(|| {
            body_json
                .as_ref()
                .and_then(|v| v.get("idempotency_key"))
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
        });
        let hmac_signature = header_map
            .get("x-cloudpilot-signature")
            .or_else(|| header_map.get("x-webhook-signature"))
            .or_else(|| header_map.get("x-signature"))
            .cloned();
        let ts_header = header_map
            .get("x-cloudpilot-timestamp")
            .or_else(|| header_map.get("x-webhook-timestamp"))
            .map(String::as_str);

        let mut st = self.inner.lock().expect("mock http recorder poisoned");
        let hmac_verified = match (&st.hmac_secret, &hmac_signature) {
            (Some(secret), Some(sig)) => Some(verify_hmac_sha256(secret, ts_header, body, sig)),
            (Some(_), None) => Some(false),
            (None, _) => None,
        };
        st.next_seq += 1;
        let seq = st.next_seq;
        st.requests.push(CapturedHttpRequest {
            seq,
            timestamp: Utc::now(),
            method: method.as_str().to_string(),
            path: uri.path().to_string(),
            query: uri.query().map(ToString::to_string),
            headers: header_map,
            body_bytes: body.to_vec(),
            body_json,
            idempotency_key,
            hmac_signature,
            hmac_verified,
            status_returned: status_returned.as_u16(),
        });
    }
}

/// Computes `sha256=<hex>` HMAC-SHA256 signature over `payload`.
#[must_use]
pub fn sign_hmac_sha256(secret: &str, payload: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC can take key of any size");
    mac.update(payload);
    let result = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(result))
}

/// Verifies `signature_header` (`sha256=<hex>` or `<hex>`) against `body` or `"{ts}.{body}"`.
#[must_use]
pub fn verify_hmac_sha256(
    secret: &str,
    timestamp_header: Option<&str>,
    body: &[u8],
    signature_header: &str,
) -> bool {
    let hex_part = signature_header
        .strip_prefix("sha256=")
        .unwrap_or(signature_header);
    let Ok(sig_bytes) = hex::decode(hex_part) else {
        return false;
    };

    if let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) {
        mac.update(body);
        if mac.verify_slice(&sig_bytes).is_ok() {
            return true;
        }
    }

    if let Some(ts) = timestamp_header {
        if let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) {
            mac.update(ts.as_bytes());
            mac.update(b".");
            mac.update(body);
            if mac.verify_slice(&sig_bytes).is_ok() {
                return true;
            }
        }
    }

    false
}

pub async fn maybe_apply_http_fault(
    recorder: &MockHttpRecorder,
    path: &str,
) -> Option<(StatusCode, Response)> {
    let fault = recorder.pop_fault(path)?;
    match fault {
        HttpFault::DelayMs { delay_ms } => {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            None
        }
        HttpFault::RateLimit429 {
            retry_after_secs,
            body,
        } => {
            let json_body = body.unwrap_or_else(|| {
                serde_json::json!({
                    "error": "rate_limited",
                    "message": "simulated 429 Too Many Requests",
                    "retry_after": retry_after_secs.unwrap_or(2),
                })
            });
            let mut resp = (StatusCode::TOO_MANY_REQUESTS, axum::Json(json_body)).into_response();
            if let Some(secs) = retry_after_secs {
                if let Ok(hv) = HeaderValue::from_str(&secs.to_string()) {
                    resp.headers_mut()
                        .insert(HeaderName::from_static("retry-after"), hv);
                }
            }
            Some((StatusCode::TOO_MANY_REQUESTS, resp))
        }
        HttpFault::ServerError5xx { status, body } => {
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let json_body = body.unwrap_or_else(|| {
                serde_json::json!({
                    "error": "upstream_error",
                    "message": format!("simulated HTTP {}", code.as_u16()),
                })
            });
            let resp = (code, axum::Json(json_body)).into_response();
            Some((code, resp))
        }
        HttpFault::CustomResponse { status, body } => {
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
            let resp = (code, body).into_response();
            Some((code, resp))
        }
    }
}

pub struct RunningHttpMock {
    pub addr: SocketAddr,
    pub base_url: String,
    pub recorder: MockHttpRecorder,
    handle: JoinHandle<()>,
}

impl RunningHttpMock {
    pub async fn spawn(router: Router, recorder: MockHttpRecorder) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral localhost port");
        let addr = listener.local_addr().expect("local_addr");
        let base_url = format!("http://{addr}");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            addr,
            base_url,
            recorder,
            handle,
        }
    }
}

impl Drop for RunningHttpMock {
    fn drop(&mut self) {
        self.handle.abort();
    }
}
