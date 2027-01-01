//! Server-Sent Events (SSE) framing, `Last-Event-ID` reconnect/resume parsing,
//! 15-second `ping` heartbeat, `resync_required` gap marker, and `session.revoked` close helper.

use crate::common::error::ApiError;
use crate::common::request_id::{extract_or_generate_request_id, set_request_id_header};
use axum::{
    extract::{FromRequestParts, Query},
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        request::Parts,
        HeaderMap, HeaderName, HeaderValue,
    },
    response::{
        sse::{Event, Sse},
        IntoResponse, Response,
    },
};
use chrono::{DateTime, Utc};
use cp_core::{
    CoreError, CoreResult, ErrorCode, EventId, RequestId, SseEventEnvelope, SseEventType,
};
use futures::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    convert::Infallible,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::oneshot;
use tokio::time::{interval_at, Instant, Interval, MissedTickBehavior};

/// Canonical HTTP header for SSE resume (`Last-Event-ID`).
pub const LAST_EVENT_ID_HEADER: HeaderName = HeaderName::from_static("last-event-id");

/// Server SSE heartbeat interval (`design/http/README.md` §2.2: 15 seconds).
pub const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Default REST endpoints suggested when emitting a `resync_required` gap event.
pub const DEFAULT_RESYNC_ENDPOINTS: &[&str] = &[
    "/api/v1/overview",
    "/api/v1/jobs",
    "/api/v1/instances",
    "/api/v1/destruction-countdowns",
];

/// Map [`SseEventType`] to its exact wire `event:` name.
#[must_use]
pub const fn sse_event_type_str(event_type: SseEventType) -> &'static str {
    match event_type {
        SseEventType::Ping => "ping",
        SseEventType::JobUpdated => "job.updated",
        SseEventType::BatchUpdated => "batch.updated",
        SseEventType::InstanceUpdated => "instance.updated",
        SseEventType::TrafficBreakerUpdated => "traffic.breaker_updated",
        SseEventType::CountdownUpdated => "countdown.updated",
        SseEventType::DnsSyncUpdated => "dns.sync_updated",
        SseEventType::AccountSyncUpdated => "account.sync_updated",
        SseEventType::NotificationDeliveryUpdated => "notification.delivery_updated",
        SseEventType::BackupUpdated => "backup.updated",
        SseEventType::SessionRevoked => "session.revoked",
        SseEventType::ResyncRequired => "resync_required",
    }
}

/// Format an [`SseEventEnvelope`] into a standard SSE wire frame (`id`, `event`, `data`, blank line).
pub fn format_sse_frame(envelope: &SseEventEnvelope) -> CoreResult<String> {
    if envelope.event_id.contains('\n') || envelope.event_id.contains('\r') {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "SSE event_id must not contain newline characters",
        ));
    }
    let data = serde_json::to_string(envelope).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to serialize SSE envelope: {e}"),
        )
    })?;
    let event_name = sse_event_type_str(envelope.event_type);
    Ok(format!(
        "id: {}\nevent: {}\ndata: {}\n\n",
        envelope.event_id, event_name, data
    ))
}

/// Convert an [`SseEventEnvelope`] into an Axum SSE [`Event`].
pub fn to_axum_sse_event(envelope: &SseEventEnvelope) -> CoreResult<Event> {
    let data = serde_json::to_string(envelope).map_err(|e| {
        CoreError::new(
            ErrorCode::InternalError,
            format!("failed to serialize SSE envelope: {e}"),
        )
    })?;
    Ok(Event::default()
        .id(envelope.event_id.clone())
        .event(sse_event_type_str(envelope.event_type))
        .data(data))
}

/// Build a `ping` heartbeat [`SseEventEnvelope`].
#[must_use]
pub fn ping_envelope(occurred_at: DateTime<Utc>) -> SseEventEnvelope {
    SseEventEnvelope {
        event_id: EventId::new().to_string(),
        event_type: SseEventType::Ping,
        occurred_at,
        payload: json!({}),
    }
}

/// Build a `resync_required` gap marker [`SseEventEnvelope`].
#[must_use]
pub fn resync_required_envelope(
    reason: &str,
    suggested_endpoints: &[&str],
    occurred_at: DateTime<Utc>,
) -> SseEventEnvelope {
    let endpoints = if suggested_endpoints.is_empty() {
        DEFAULT_RESYNC_ENDPOINTS
    } else {
        suggested_endpoints
    };
    SseEventEnvelope {
        event_id: EventId::new().to_string(),
        event_type: SseEventType::ResyncRequired,
        occurred_at,
        payload: json!({
            "reason": reason,
            "suggested_endpoints": endpoints,
        }),
    }
}

/// Build a terminal `session.revoked` [`SseEventEnvelope`] used to close SSE connections
/// immediately on session/token revocation or user disablement.
#[must_use]
pub fn session_revoked_envelope(reason: &str, occurred_at: DateTime<Utc>) -> SseEventEnvelope {
    SseEventEnvelope {
        event_id: EventId::new().to_string(),
        event_type: SseEventType::SessionRevoked,
        occurred_at,
        payload: json!({
            "reason": reason,
        }),
    }
}

/// Parse a raw `Last-Event-ID` or `after_event_id` ULID string into [`EventId`].
pub fn parse_event_id(raw: &str) -> CoreResult<EventId> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "Invalid SSE Last-Event-ID cursor",
        )
        .with_detail("Last-Event-ID", "cursor must be a valid ULID"));
    }
    serde_json::from_value::<EventId>(Value::String(trimmed.to_string())).map_err(|_| {
        CoreError::new(
            ErrorCode::ValidationError,
            "Invalid SSE Last-Event-ID cursor",
        )
        .with_detail("Last-Event-ID", "cursor must be a valid ULID")
    })
}

/// Extract the raw `Last-Event-ID` cursor from headers (`Last-Event-ID`) or query fallback (`after_event_id`).
#[must_use]
pub fn extract_raw_last_event_id(
    headers: &HeaderMap,
    after_event_id_query: Option<&str>,
) -> Option<String> {
    if let Some(h) = headers
        .get(&LAST_EVENT_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(h.to_string());
    }
    after_event_id_query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

/// Parse `Last-Event-ID` from headers or `after_event_id` query string.
pub fn parse_last_event_id(
    headers: &HeaderMap,
    after_event_id_query: Option<&str>,
) -> CoreResult<Option<EventId>> {
    match extract_raw_last_event_id(headers, after_event_id_query) {
        None => Ok(None),
        Some(raw) => parse_event_id(&raw).map(Some),
    }
}

/// Evaluate whether a reconnect cursor has fallen outside the server's replay window
/// or is syntactically invalid, returning a gap reason for `resync_required`.
#[must_use]
pub fn evaluate_resume_gap(
    requested_after: Option<EventId>,
    oldest_buffered: Option<EventId>,
    invalid_cursor: bool,
) -> Option<&'static str> {
    if invalid_cursor {
        return Some("invalid_last_event_id");
    }
    if let (Some(req), Some(oldest)) = (requested_after, oldest_buffered) {
        if req < oldest {
            return Some("cursor_outside_replay_window");
        }
    }
    None
}

#[derive(Clone, Debug, Default, Deserialize)]
struct SseQueryRaw {
    after_event_id: Option<String>,
    topics: Option<String>,
}

/// Axum extractor for `/api/v1/events/stream` parsing `Last-Event-ID` / `after_event_id`
/// and optional comma-separated `topics`.
#[derive(Clone, Debug, Default)]
pub struct SseResumeParams {
    pub last_event_id: Option<EventId>,
    pub raw_last_event_id: Option<String>,
    pub invalid_cursor: bool,
    pub topics: Vec<String>,
}

impl<S> FromRequestParts<S> for SseResumeParams
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(|| extract_or_generate_request_id(&parts.headers));

        let Query(query) = Query::<SseQueryRaw>::from_request_parts(parts, state)
            .await
            .map_err(|rej| ApiError::from_query_rejection(rej, request_id))?;

        let raw_last_event_id =
            extract_raw_last_event_id(&parts.headers, query.after_event_id.as_deref());
        let (last_event_id, invalid_cursor) = match raw_last_event_id.as_deref() {
            None => (None, false),
            Some(raw) => match parse_event_id(raw) {
                Ok(id) => (Some(id), false),
                Err(_) => (None, true),
            },
        };

        let topics = query
            .topics
            .as_deref()
            .map(|t| {
                t.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        Ok(Self {
            last_event_id,
            raw_last_event_id,
            invalid_cursor,
            topics,
        })
    }
}

/// Protocol-compliant SSE stream managing initial replay / `resync_required` gap markers,
/// 15-second `ping` heartbeats, and immediate `session.revoked` close termination.
pub struct SseProtocolStream {
    pending: VecDeque<SseEventEnvelope>,
    live: Pin<Box<dyn Stream<Item = SseEventEnvelope> + Send>>,
    heartbeat: Interval,
    revocation_rx: Option<oneshot::Receiver<String>>,
    closed: bool,
}

impl SseProtocolStream {
    /// Construct a new [`SseProtocolStream`] with the default 15-second heartbeat interval.
    pub fn new<S>(
        initial_events: Vec<SseEventEnvelope>,
        live: S,
        revocation_rx: Option<oneshot::Receiver<String>>,
    ) -> Self
    where
        S: Stream<Item = SseEventEnvelope> + Send + 'static,
    {
        Self::with_heartbeat_interval(initial_events, live, revocation_rx, SSE_HEARTBEAT_INTERVAL)
    }

    /// Construct an [`SseProtocolStream`] with a custom heartbeat interval (useful in tests).
    pub fn with_heartbeat_interval<S>(
        initial_events: Vec<SseEventEnvelope>,
        live: S,
        revocation_rx: Option<oneshot::Receiver<String>>,
        heartbeat_period: Duration,
    ) -> Self
    where
        S: Stream<Item = SseEventEnvelope> + Send + 'static,
    {
        let start = Instant::now() + heartbeat_period;
        let mut heartbeat = interval_at(start, heartbeat_period);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

        Self {
            pending: VecDeque::from(initial_events),
            live: Box::pin(live),
            heartbeat,
            revocation_rx,
            closed: false,
        }
    }

    /// Helper to inject a `resync_required` event at the head of the stream.
    pub fn push_resync_required(&mut self, reason: &str, suggested_endpoints: &[&str]) {
        self.pending.push_front(resync_required_envelope(
            reason,
            suggested_endpoints,
            Utc::now(),
        ));
    }

    /// Construct an [`SseProtocolStream`] backed by a [`tokio::sync::mpsc::Receiver`].
    #[must_use]
    pub fn from_mpsc(
        initial_events: Vec<SseEventEnvelope>,
        rx: tokio::sync::mpsc::Receiver<SseEventEnvelope>,
        revocation_rx: Option<oneshot::Receiver<String>>,
        heartbeat_period: Duration,
    ) -> Self {
        let live = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        Self::with_heartbeat_interval(initial_events, live, revocation_rx, heartbeat_period)
    }

    /// Pull the next [`SseEventEnvelope`] from the stream without requiring `futures::StreamExt` at call sites.
    pub async fn next_event(&mut self) -> Option<SseEventEnvelope> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }
}

impl Stream for SseProtocolStream {
    type Item = SseEventEnvelope;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.closed {
            return Poll::Ready(None);
        }

        if let Some(rx) = self.revocation_rx.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Ready(Ok(reason)) => {
                    self.revocation_rx = None;
                    self.closed = true;
                    return Poll::Ready(Some(session_revoked_envelope(&reason, Utc::now())));
                }
                Poll::Ready(Err(_)) => {
                    self.revocation_rx = None;
                }
                Poll::Pending => {}
            }
        }

        if let Some(env) = self.pending.pop_front() {
            if env.event_type == SseEventType::SessionRevoked {
                self.closed = true;
            }
            self.heartbeat.reset();
            return Poll::Ready(Some(env));
        }

        match self.live.as_mut().poll_next(cx) {
            Poll::Ready(Some(env)) => {
                if env.event_type == SseEventType::SessionRevoked {
                    self.closed = true;
                }
                self.heartbeat.reset();
                return Poll::Ready(Some(env));
            }
            Poll::Ready(None) => {
                self.closed = true;
                return Poll::Ready(None);
            }
            Poll::Pending => {}
        }

        if self.heartbeat.poll_tick(cx).is_ready() {
            return Poll::Ready(Some(ping_envelope(Utc::now())));
        }

        Poll::Pending
    }
}

/// Build an Axum HTTP `Response` from an [`SseEventEnvelope`] stream with all required
/// SSE headers (`Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-cache, no-transform`,
/// `X-Accel-Buffering: no`, and `X-Request-Id`).
pub fn sse_response<S>(stream: S, request_id: &RequestId) -> Response
where
    S: Stream<Item = SseEventEnvelope> + Send + 'static,
{
    let mapped = futures::StreamExt::map(stream, |env| {
        let ev = to_axum_sse_event(&env).unwrap_or_else(|_| {
            Event::default()
                .id(env.event_id)
                .event(sse_event_type_str(env.event_type))
                .data("{}")
        });
        Ok::<Event, Infallible>(ev)
    });

    let mut response = Sse::new(mapped).into_response();
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    headers.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    set_request_id_header(headers, request_id);
    response
}
