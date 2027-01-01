//! Task C13: Stage C unified command-bus route convergence & `/api/v1/events/stream` SSE endpoint (`API-01`, `ID-01`, `ID-02`).

use crate::common::{
    ping_envelope, resync_required_envelope, sse_response, ApiError, AppState, AuthContext,
    SseProtocolStream, SseResumeParams, SSE_HEARTBEAT_INTERVAL,
};
use crate::routes::c01::C01HttpState;
use crate::routes::c02::C02HttpDeps;
use crate::routes::d33::D33HttpDeps;
use axum::response::Response;
use axum::routing::get;
use axum::{Extension, Router};
use chrono::Utc;
use cp_core::SseEventEnvelope;
use cp_db::repos::d33::TenantEventFeedResult;
use std::sync::Arc;
use tokio::sync::{broadcast, oneshot};

/// Live domain event broadcast hub wired into `GET /api/v1/events/stream`.
#[derive(Clone, Debug)]
pub struct SseBroadcastHub {
    tx: broadcast::Sender<SseEventEnvelope>,
}

impl Default for SseBroadcastHub {
    fn default() -> Self {
        Self::new(256)
    }
}

impl SseBroadcastHub {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    pub fn publish(&self, event: SseEventEnvelope) {
        let _ = self.tx.send(event);
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<SseEventEnvelope> {
        self.tx.subscribe()
    }
}

pub fn router() -> Router<AppState> {
    Router::new().route("/events/stream", get(events_stream))
}

async fn events_stream(
    auth: AuthContext,
    resume: SseResumeParams,
    c01_state: Option<Extension<Arc<C01HttpState>>>,
    c02_deps: Option<Extension<C02HttpDeps>>,
    d33_deps: Option<Extension<Arc<D33HttpDeps>>>,
    sse_hub: Option<Extension<Arc<SseBroadcastHub>>>,
) -> Result<Response, ApiError> {
    let c01_rx = c01_state.as_ref().map(|Extension(st)| {
        st.service
            .revocation_hub()
            .subscribe_session(auth.principal.user_id, auth.principal.session_id)
    });
    let c02_rx = c02_deps.as_ref().map(|Extension(deps)| {
        deps.broadcaster
            .subscribe_user_oneshot(auth.principal.user_id)
    });

    if let Some(Extension(deps)) = d33_deps {
        let now = deps.clock.now_utc();
        let ctx = deps
            .service
            .load_principal_visibility_context(&auth.principal)
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;
        if !ctx.active {
            return Err(ApiError::unauthorized(
                auth.request_id.clone(),
                "UNAUTHORIZED",
                "user account or API token is inactive or revoked",
            ));
        }

        let mut initial_events = Vec::new();
        let replay_result = deps
            .service
            .replay_events_for_principal(
                &auth.principal,
                resume.last_event_id,
                resume.invalid_cursor,
                &resume.topics,
                200,
            )
            .await
            .map_err(|e| ApiError::new(e, auth.request_id.clone()))?;

        match replay_result {
            TenantEventFeedResult::ResyncRequired {
                reason,
                suggested_endpoints,
            } => {
                let refs: Vec<&str> = suggested_endpoints.iter().map(String::as_str).collect();
                initial_events.push(resync_required_envelope(&reason, &refs, now));
            }
            TenantEventFeedResult::Events { events, has_more } => {
                initial_events.push(ping_envelope(now));
                initial_events.extend(events);
                if has_more {
                    initial_events.push(resync_required_envelope(
                        "replay_limit_exceeded",
                        &[],
                        now,
                    ));
                }
            }
        }

        let live_rx = deps
            .service
            .sse_publisher()
            .subscribe_filtered_mpsc(ctx, resume.topics, 256);

        let api_tok_rx = Some(
            deps.service
                .api_token_revocation_hub()
                .subscribe_principal(auth.principal.user_id, auth.principal.api_token_id),
        );
        let merged_revocation_rx = merge_revocation_receivers(c01_rx, c02_rx, api_tok_rx);

        let stream = SseProtocolStream::from_mpsc(
            initial_events,
            live_rx,
            merged_revocation_rx,
            SSE_HEARTBEAT_INTERVAL,
        );
        return Ok(sse_response(stream, &auth.request_id));
    }

    let mut initial_events = Vec::new();
    if resume.invalid_cursor {
        initial_events.push(resync_required_envelope(
            "invalid_last_event_id",
            &[],
            Utc::now(),
        ));
    } else {
        initial_events.push(ping_envelope(Utc::now()));
    }

    let merged_revocation_rx = merge_revocation_receivers(c01_rx, c02_rx, None);

    let live_stream = match sse_hub {
        Some(Extension(hub)) => {
            let rx = hub.subscribe();
            let topics = resume.topics;
            Box::pin(futures::stream::unfold(rx, move |mut rx| {
                let topics = topics.clone();
                async move {
                    loop {
                        match rx.recv().await {
                            Ok(env) => {
                                if topics.is_empty()
                                    || topics.iter().any(|t| {
                                        crate::common::sse_event_type_str(env.event_type)
                                            .starts_with(t.as_str())
                                    })
                                {
                                    return Some((env, rx));
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                return Some((
                                    resync_required_envelope("stream_lagged", &[], Utc::now()),
                                    rx,
                                ));
                            }
                            Err(broadcast::error::RecvError::Closed) => return None,
                        }
                    }
                }
            }))
                as std::pin::Pin<Box<dyn futures::Stream<Item = SseEventEnvelope> + Send>>
        }
        None => Box::pin(futures::stream::pending::<SseEventEnvelope>()),
    };

    let stream = SseProtocolStream::new(initial_events, live_stream, merged_revocation_rx);
    Ok(sse_response(stream, &auth.request_id))
}

fn merge_revocation_receivers(
    c01_rx: Option<oneshot::Receiver<String>>,
    c02_rx: Option<oneshot::Receiver<String>>,
    api_tok_rx: Option<oneshot::Receiver<String>>,
) -> Option<oneshot::Receiver<String>> {
    let receivers: Vec<oneshot::Receiver<String>> =
        [c01_rx, c02_rx, api_tok_rx].into_iter().flatten().collect();
    if receivers.is_empty() {
        return None;
    }
    if receivers.len() == 1 {
        return receivers.into_iter().next();
    }

    let (tx, rx) = oneshot::channel::<String>();
    tokio::spawn(async move {
        let mut iter = receivers.into_iter();
        let mut r1 = iter.next();
        let mut r2 = iter.next();
        let mut r3 = iter.next();
        loop {
            if r1.is_none() && r2.is_none() && r3.is_none() {
                break;
            }
            tokio::select! {
                res = async { r1.as_mut().unwrap().await }, if r1.is_some() => {
                    r1 = None;
                    if let Ok(reason) = res {
                        let _ = tx.send(reason);
                        break;
                    }
                }
                res = async { r2.as_mut().unwrap().await }, if r2.is_some() => {
                    r2 = None;
                    if let Ok(reason) = res {
                        let _ = tx.send(reason);
                        break;
                    }
                }
                res = async { r3.as_mut().unwrap().await }, if r3.is_some() => {
                    r3 = None;
                    if let Ok(reason) = res {
                        let _ = tx.send(reason);
                        break;
                    }
                }
            }
        }
    });
    Some(rx)
}
