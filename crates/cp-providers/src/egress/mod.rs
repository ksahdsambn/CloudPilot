//! Task C08: Protocol-agnostic SSRF egress validator, pinned-IP HTTP/TCP connector,
//! and versioned HMAC-SHA256 webhook signing & delivery.

pub mod validator;
pub mod webhook;

pub use ipnet;
pub use reqwest;

pub use validator::{
    is_private_or_internal_ip, is_unconditionally_blocked_ip, validate_allowlist_cidr,
    validate_socket_target, validate_socket_target_with, DnsResolver, EgressAllowlistEntry,
    EgressAllowlistPurpose, PinnedClientConfig, PolicyEgressValidator, RedirectPolicy,
    StandardEgressValidator, TokioDnsResolver, ValidatedRequestOptions,
};
pub use webhook::{
    compute_hmac_sha256_signature, deliver_signed_webhook, sign_webhook_payload,
    verify_webhook_signature, NotificationWebhookAckResponse, NotificationWebhookPayload,
    WebhookDeliveryConfig, WebhookDeliveryOutcome, WebhookDeliveryRequest, WebhookSignatureHeaders,
    DEFAULT_MAX_WEBHOOK_RESPONSE_BYTES, DEFAULT_REPLAY_WINDOW_SECS, HEADER_CLOUDPILOT_EVENT_ID,
    HEADER_CLOUDPILOT_SCHEMA_VERSION, HEADER_CLOUDPILOT_SIGNATURE, HEADER_CLOUDPILOT_TIMESTAMP,
    HEADER_IDEMPOTENCY_KEY, WEBHOOK_SCHEMA_VERSION,
};
