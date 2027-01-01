//! Task D19: SMTP/TLS email notification adapter (with C08 socket IP validator).

use crate::egress::{validate_socket_target_with, PolicyEgressValidator};
use async_trait::async_trait;
use base64::Engine as _;
use chrono::Utc;
use cp_core::{
    CoreError, CoreResult, EgressPurpose, EgressValidator, ErrorCode, NotificationChannel,
    NotificationChannelKind, NotificationMessage, NotificationReceipt, NotificationSeverity,
};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::{AsyncSmtpConnection, Certificate, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::transport::smtp::Error as LettreSmtpError;
use lettre::Message;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
pub use zeroize::Zeroizing;

pub const DEFAULT_SMTP_STARTTLS_PORT: u16 = 587;
pub const DEFAULT_SMTP_SMTPS_PORT: u16 = 465;
pub const DEFAULT_SMTP_PLAIN_PORT: u16 = 25;
pub const DEFAULT_SMTP_CONNECT_TIMEOUT_SECS: u64 = 5;
pub const DEFAULT_SMTP_REQUEST_TIMEOUT_SECS: u64 = 15;

#[derive(Clone, Debug)]
pub struct MailMessagingModuleMarker;

impl MailMessagingModuleMarker {
    #[must_use]
    pub const fn task_id() -> &'static str {
        "D19"
    }
}

pub fn _check_core_dep(_kind: NotificationChannelKind) {}

pub fn _smtp_transport_marker(_mailer: &lettre::AsyncSmtpTransport<lettre::Tokio1Executor>) {}

/// Transport security mode for SMTP connections.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    /// Upgrade plaintext TCP via `STARTTLS` before AUTH/DATA (never downgrades).
    #[default]
    #[serde(alias = "starttls", alias = "StartTls", alias = "tls")]
    StartTls,
    /// Implicit TLS (SMTPS, typically port 465) from byte 0.
    #[serde(
        alias = "smtps",
        alias = "Smtps",
        alias = "implicit_tls",
        alias = "ssl"
    )]
    Smtps,
    /// Plaintext SMTP — permitted ONLY for explicitly allowlisted internal relays
    /// or test-mode loopback sinks (`allow_loopback_in_tests`).
    #[serde(alias = "plain", alias = "Plain", alias = "none")]
    Plain,
}

impl SmtpTlsMode {
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::StartTls => DEFAULT_SMTP_STARTTLS_PORT,
            Self::Smtps => DEFAULT_SMTP_SMTPS_PORT,
            Self::Plain => DEFAULT_SMTP_PLAIN_PORT,
        }
    }
}

/// Supported SMTP authentication mechanisms.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SmtpAuthMethod {
    /// Automatically negotiate `PLAIN` or `LOGIN` when credentials are supplied.
    #[default]
    Auto,
    Plain,
    Login,
    None,
}

/// Configuration for [`SmtpMailChannel`].
///
/// Secrets (`password`) are wrapped in [`Zeroizing`] and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct SmtpMailConfig {
    pub host: String,
    pub port: u16,
    pub tls_mode: SmtpTlsMode,
    pub auth_method: SmtpAuthMethod,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub from: String,
    pub to: Vec<String>,
    pub reply_to: Option<String>,
    pub subject_prefix: Option<String>,
    pub ehlo_domain: Option<String>,
    pub extra_ca_pem: Option<String>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl fmt::Debug for SmtpMailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpMailConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("auth_method", &self.auth_method)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("from", &self.from)
            .field("to", &self.to)
            .field("reply_to", &self.reply_to)
            .field("subject_prefix", &self.subject_prefix)
            .field("ehlo_domain", &self.ehlo_domain)
            .field("has_extra_ca_pem", &self.extra_ca_pem.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl SmtpMailConfig {
    /// Validate static SMTP configuration fields and reject RFC 5322 header injection.
    pub fn validate(&self) -> CoreResult<()> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err(
                CoreError::new(ErrorCode::ValidationError, "SMTP host must not be empty")
                    .with_detail("host", "must not be empty"),
            );
        }
        validate_no_header_injection("host", host)?;

        if self.port == 0 {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "SMTP port must be between 1 and 65535",
            )
            .with_detail("port", "must be non-zero"));
        }

        validate_mailbox_field("from", &self.from)?;

        if self.to.is_empty() {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                "at least one SMTP recipient (`to`) is required",
            )
            .with_detail("to", "must contain at least one recipient"));
        }
        for recipient in &self.to {
            validate_mailbox_field("to", recipient)?;
        }

        if let Some(ref reply_to) = self.reply_to {
            if !reply_to.trim().is_empty() {
                validate_mailbox_field("reply_to", reply_to)?;
            }
        }

        if let Some(ref prefix) = self.subject_prefix {
            validate_no_header_injection("subject_prefix", prefix)?;
        }

        if let Some(ref ehlo) = self.ehlo_domain {
            validate_no_header_injection("ehlo_domain", ehlo)?;
        }

        if let Some(ref user) = self.username {
            validate_no_header_injection("username", user)?;
        }
        if let Some(ref pass) = self.password {
            if pass.contains('\0') {
                return Err(CoreError::new(
                    ErrorCode::ValidationError,
                    "SMTP password must not contain NUL bytes",
                )
                .with_detail("password", "invalid NUL byte"));
            }
        }

        match self.auth_method {
            SmtpAuthMethod::None => {}
            SmtpAuthMethod::Auto => {
                if self.username.is_some() && self.password.is_none() {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "SMTP password is required when username is specified",
                    )
                    .with_detail("password", "required with username"));
                }
                if self.username.is_none() && self.password.is_some() {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "SMTP username is required when password is specified",
                    )
                    .with_detail("username", "required with password"));
                }
            }
            SmtpAuthMethod::Plain | SmtpAuthMethod::Login => {
                if self
                    .username
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(str::is_empty)
                    || self.password.as_ref().is_none_or(|p| p.is_empty())
                {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        "SMTP username and password are required for configured auth_method",
                    )
                    .with_detail("auth", "missing username or password"));
                }
            }
        }

        Ok(())
    }

    fn client_id(&self) -> ClientId {
        match self.ehlo_domain.as_deref().map(str::trim) {
            Some(dom) if !dom.is_empty() => ClientId::Domain(dom.to_string()),
            _ => ClientId::Domain("cloudpilot.local".to_string()),
        }
    }

    fn build_tls_parameters(&self) -> CoreResult<TlsParameters> {
        let bare_host = strip_ipv6_brackets(self.host.trim()).to_string();
        let mut builder = TlsParameters::builder(bare_host);
        if let Some(ref pem) = self.extra_ca_pem {
            let cert = Certificate::from_pem(pem.as_bytes()).map_err(|e| {
                CoreError::new(
                    ErrorCode::ValidationError,
                    format!("invalid SMTP CA certificate PEM: {e}"),
                )
            })?;
            builder = builder.add_root_certificate(cert);
        }
        builder.build_rustls().map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("failed to configure SMTP TLS parameters: {e}"),
            )
        })
    }
}

/// Reject CR (`\r`), LF (`\n`), and NUL (`\0`) characters to prevent RFC 5322 / SMTP header injection.
pub fn validate_no_header_injection(field: &str, value: &str) -> CoreResult<()> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("RFC 5322 header injection rejected: `{field}` contains CR, LF, or NUL"),
        )
        .with_detail(field, "must not contain CR, LF, or NUL"));
    }
    Ok(())
}

fn validate_mailbox_field(field: &str, raw: &str) -> CoreResult<Mailbox> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("SMTP `{field}` address must not be empty"),
        )
        .with_detail(field, "must not be empty"));
    }
    validate_no_header_injection(field, trimmed)?;
    trimmed.parse::<Mailbox>().map_err(|e| {
        CoreError::new(
            ErrorCode::ValidationError,
            format!("invalid RFC 5322 mailbox in `{field}`: {e}"),
        )
        .with_detail(field, "invalid RFC 5322 mailbox")
    })
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// SMTP Mail `NotificationChannel` adapter with mandatory C08 `EgressValidator`
/// socket validation, pinned-IP TCP connection, STARTTLS/SMTPS/allowlisted-plain,
/// AUTH PLAIN/LOGIN, RFC 5322 header injection protection, and zero password leakage.
#[derive(Clone)]
pub struct SmtpMailChannel {
    config: SmtpMailConfig,
    validator: Arc<dyn EgressValidator>,
    policy_validator: Option<Arc<PolicyEgressValidator>>,
}

impl fmt::Debug for SmtpMailChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpMailChannel")
            .field("config", &self.config)
            .field("has_policy_validator", &self.policy_validator.is_some())
            .finish()
    }
}

impl SmtpMailChannel {
    /// Construct an [`SmtpMailChannel`] backed by a C08 [`PolicyEgressValidator`].
    pub fn new(config: SmtpMailConfig, validator: Arc<PolicyEgressValidator>) -> CoreResult<Self> {
        config.validate()?;
        let dyn_validator: Arc<dyn EgressValidator> = validator.clone();
        Ok(Self {
            config,
            validator: dyn_validator,
            policy_validator: Some(validator),
        })
    }

    /// Construct an [`SmtpMailChannel`] backed by any [`EgressValidator`] trait object.
    pub fn with_egress_validator(
        config: SmtpMailConfig,
        validator: Arc<dyn EgressValidator>,
    ) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            validator,
            policy_validator: None,
        })
    }

    #[must_use]
    pub fn config(&self) -> &SmtpMailConfig {
        &self.config
    }

    /// Build and sanitize an RFC 5322 [`Message`] from a [`NotificationMessage`].
    pub fn build_email_message(&self, msg: &NotificationMessage) -> CoreResult<Message> {
        self.config.validate()?;

        validate_no_header_injection("subject", &msg.title)?;
        validate_no_header_injection("category", &msg.category)?;
        validate_no_header_injection("event_id", &msg.event_id)?;
        validate_no_header_injection("delivery_id", &msg.delivery_id)?;

        let from_mailbox = validate_mailbox_field("from", &self.config.from)?;
        let mut builder = Message::builder().from(from_mailbox);

        for recipient in &self.config.to {
            let to_mailbox = validate_mailbox_field("to", recipient)?;
            builder = builder.to(to_mailbox);
        }

        if let Some(ref reply_to) = self.config.reply_to {
            if !reply_to.trim().is_empty() {
                let reply_mailbox = validate_mailbox_field("reply_to", reply_to)?;
                builder = builder.reply_to(reply_mailbox);
            }
        }

        let subject = match self.config.subject_prefix.as_deref().map(str::trim) {
            Some(prefix) if !prefix.is_empty() => format!("[{prefix}] {}", msg.title),
            _ => msg.title.clone(),
        };
        validate_no_header_injection("subject", &subject)?;

        let body_text = format_notification_body(msg);

        builder.subject(subject).body(body_text).map_err(|e| {
            CoreError::new(
                ErrorCode::ValidationError,
                format!("failed to construct RFC 5322 email message: {e}"),
            )
        })
    }

    async fn validate_and_connect_smtp(&self) -> CoreResult<AsyncSmtpConnection> {
        self.config.validate()?;
        let bare_host = strip_ipv6_brackets(self.config.host.trim());

        // 1. Validate SMTP host:port through C08 EgressValidator BEFORE connecting.
        let pinned_addrs = validate_socket_target_with(
            &*self.validator,
            bare_host,
            self.config.port,
            EgressPurpose::NotificationSmtp,
        )
        .await?;

        if pinned_addrs.is_empty() {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "egress validator returned zero pinned SMTP addresses",
            ));
        }

        let hello_name = self.config.client_id();
        let mut last_err: Option<CoreError> = None;

        // 2. Connect strictly to the validated pinned SocketAddr(s) (no second DNS lookup).
        for addr in pinned_addrs {
            let matched_cidr = if let Some(ref pv) = self.policy_validator {
                pv.verify_peer_ip(addr.ip(), EgressPurpose::NotificationSmtp)?
            } else {
                None
            };

            if self.config.tls_mode == SmtpTlsMode::Plain {
                let allow_plain = is_plaintext_permitted(
                    addr.ip(),
                    matched_cidr.is_some(),
                    self.policy_validator.is_some(),
                );
                if !allow_plain {
                    return Err(CoreError::new(
                        ErrorCode::EgressBlocked,
                        "plaintext SMTP is blocked for non-allowlisted public targets; use STARTTLS or SMTPS",
                    ));
                }
            }

            let conn_res = match self.config.tls_mode {
                SmtpTlsMode::Smtps => {
                    let tls_params = self.config.build_tls_parameters()?;
                    AsyncSmtpConnection::connect_tokio1(
                        addr,
                        Some(self.config.connect_timeout),
                        &hello_name,
                        Some(tls_params),
                        None,
                    )
                    .await
                    .map_err(|e| self.map_smtp_error(&e))
                }
                SmtpTlsMode::StartTls => {
                    let stream = self.connect_pinned_tcp(addr).await?;
                    let mut conn =
                        AsyncSmtpConnection::connect_with_transport(Box::new(stream), &hello_name)
                            .await
                            .map_err(|e| self.map_smtp_error(&e))?;

                    if !conn.can_starttls() {
                        conn.abort().await;
                        return Err(CoreError::new(
                            ErrorCode::ValidationError,
                            "SMTP server does not advertise required STARTTLS capability",
                        ));
                    }
                    let tls_params = self.config.build_tls_parameters()?;
                    if let Err(e) = conn.starttls(tls_params, &hello_name).await {
                        conn.abort().await;
                        return Err(self.map_smtp_error(&e));
                    }
                    Ok(conn)
                }
                SmtpTlsMode::Plain => {
                    let stream = self.connect_pinned_tcp(addr).await?;
                    AsyncSmtpConnection::connect_with_transport(Box::new(stream), &hello_name)
                        .await
                        .map_err(|e| self.map_smtp_error(&e))
                }
            };

            match conn_res {
                Ok(mut conn) => {
                    if let Err(e) = self.authenticate_connection(&mut conn).await {
                        conn.abort().await;
                        return Err(e);
                    }
                    return Ok(conn);
                }
                Err(e) if e.retryable && !matches!(e.code, ErrorCode::ProviderThrottled) => {
                    last_err = Some(e);
                }
                Err(e) => return Err(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            CoreError::new(
                ErrorCode::ProviderTimeout,
                "failed to connect to any validated SMTP endpoint",
            )
        }))
    }

    async fn connect_pinned_tcp(&self, addr: SocketAddr) -> CoreResult<TcpStream> {
        let stream = tokio::time::timeout(self.config.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                CoreError::new(ErrorCode::ProviderTimeout, "SMTP TCP connection timed out")
            })?
            .map_err(|e| {
                CoreError::new(
                    ErrorCode::ProviderTimeout,
                    self.scrub_secrets(&format!("SMTP TCP connection failed: {e}")),
                )
            })?;

        let peer = stream.peer_addr().map_err(|e| {
            CoreError::new(
                ErrorCode::EgressBlocked,
                format!("failed to verify connected SMTP peer address: {e}"),
            )
        })?;
        if peer != addr {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "connected SMTP peer address did not match validated pinned socket",
            ));
        }
        if let Some(ref pv) = self.policy_validator {
            pv.verify_peer_ip(peer.ip(), EgressPurpose::NotificationSmtp)?;
        }

        stream.set_nodelay(true).map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to configure TCP_NODELAY on SMTP stream: {e}"),
            )
        })?;
        Ok(stream)
    }

    async fn authenticate_connection(&self, conn: &mut AsyncSmtpConnection) -> CoreResult<()> {
        if self.config.auth_method == SmtpAuthMethod::None {
            return Ok(());
        }
        let (Some(username), Some(password)) = (
            self.config.username.as_deref(),
            self.config.password.as_ref(),
        ) else {
            return Ok(());
        };

        let mechanisms: &[Mechanism] = match self.config.auth_method {
            SmtpAuthMethod::Auto => &[Mechanism::Plain, Mechanism::Login],
            SmtpAuthMethod::Plain => &[Mechanism::Plain],
            SmtpAuthMethod::Login => &[Mechanism::Login],
            SmtpAuthMethod::None => return Ok(()),
        };

        let creds = Credentials::new(username.to_string(), password.as_str().to_string());
        conn.auth(mechanisms, &creds)
            .await
            .map(|_| ())
            .map_err(|e| self.map_smtp_error(&e))
    }

    fn map_smtp_error(&self, err: &LettreSmtpError) -> CoreError {
        let raw_msg = self.scrub_secrets(&err.to_string());
        if let Some(code) = err.status() {
            let code_str = code.to_string();
            let numeric = raw_msg
                .split(['(', ')', ' '])
                .find_map(|tok| tok.parse::<u16>().ok());
            if err.is_transient() {
                let mut core = CoreError::new(
                    ErrorCode::ProviderThrottled,
                    format!("SMTP transient error ({code_str}): {raw_msg}"),
                )
                .with_detail("smtp_status", raw_msg);
                core.retryable = true;
                return core;
            }
            if err.is_permanent() {
                let is_auth_denied = code_str.starts_with("535")
                    || code_str.starts_with("530")
                    || code_str.starts_with("534")
                    || code_str.starts_with("538")
                    || matches!(numeric, Some(530 | 534 | 535 | 538));
                let error_code = if is_auth_denied {
                    ErrorCode::ProviderAccessDenied
                } else {
                    ErrorCode::ValidationError
                };
                let mut core = CoreError::new(
                    error_code,
                    format!("SMTP permanent error ({code_str}): {raw_msg}"),
                )
                .with_detail("smtp_status", raw_msg);
                core.retryable = false;
                return core;
            }
        }

        if err.is_timeout() {
            return CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("SMTP operation timed out: {raw_msg}"),
            );
        }
        if err.is_tls() {
            let mut core = CoreError::new(
                ErrorCode::ProviderAccessDenied,
                format!("SMTP TLS handshake or certificate verification failed: {raw_msg}"),
            );
            core.retryable = false;
            return core;
        }
        if is_io_or_connection_error(err) {
            return CoreError::new(
                ErrorCode::ProviderTimeout,
                format!("SMTP network/connection failure: {raw_msg}"),
            );
        }
        if err.is_response() {
            return CoreError::new(
                ErrorCode::ValidationError,
                format!("SMTP protocol response error: {raw_msg}"),
            );
        }

        CoreError::new(
            ErrorCode::ValidationError,
            format!("SMTP delivery rejected: {raw_msg}"),
        )
    }

    fn scrub_secrets(&self, input: &str) -> String {
        let mut out = input.to_string();
        if let Some(ref pass) = self.config.password {
            if !pass.is_empty() {
                out = out.replace(pass.as_str(), "[REDACTED]");
                let b64_pass = base64::engine::general_purpose::STANDARD.encode(pass.as_bytes());
                out = out.replace(&b64_pass, "[REDACTED]");
                if let Some(ref user) = self.config.username {
                    let mut plain_tok = Vec::with_capacity(user.len() + pass.len() + 2);
                    plain_tok.push(0);
                    plain_tok.extend_from_slice(user.as_bytes());
                    plain_tok.push(0);
                    plain_tok.extend_from_slice(pass.as_bytes());
                    let b64_plain = base64::engine::general_purpose::STANDARD.encode(&plain_tok);
                    out = out.replace(&b64_plain, "[REDACTED]");
                }
            }
        }
        out
    }
}

fn is_io_or_connection_error(err: &LettreSmtpError) -> bool {
    let mut source = std::error::Error::source(err);
    while let Some(s) = source {
        if s.is::<std::io::Error>() {
            return true;
        }
        source = std::error::Error::source(s);
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.starts_with("connection error") || msg.starts_with("network error")
}

fn is_plaintext_permitted(
    peer_ip: IpAddr,
    matched_allowlist: bool,
    has_policy_validator: bool,
) -> bool {
    if matched_allowlist {
        return true;
    }
    // Loopback only reaches here if EgressValidator explicitly allowed loopback (test sink).
    if peer_ip.is_loopback() && has_policy_validator {
        return true;
    }
    if peer_ip.is_loopback() && !has_policy_validator {
        return true;
    }
    false
}

fn format_notification_body(msg: &NotificationMessage) -> String {
    let severity = match msg.severity {
        NotificationSeverity::Info => "INFO",
        NotificationSeverity::Warning => "WARNING",
        NotificationSeverity::High => "HIGH",
        NotificationSeverity::Critical => "CRITICAL",
    };

    let mut lines = vec![
        format!("CloudPilot Notification [{severity}]"),
        format!("Title: {}", msg.title),
        format!("Category: {}", msg.category),
        format!("Timestamp: {}", msg.timestamp.to_rfc3339()),
        format!("Event ID: {}", msg.event_id),
        format!("Delivery ID: {}", msg.delivery_id),
        String::new(),
        msg.summary.clone(),
    ];

    if let Some(ref resource) = msg.resource {
        if !resource.is_null() {
            lines.push(String::new());
            lines.push(format!("Resource: {resource}"));
        }
    }
    if !msg.details.is_null() {
        lines.push(format!("Details: {}", msg.details));
    }
    if let Some(ref action_url) = msg.action_url {
        if !action_url.trim().is_empty() {
            lines.push(format!("Action URL: {action_url}"));
        }
    }
    lines.join("\n")
}

#[async_trait]
impl NotificationChannel for SmtpMailChannel {
    fn kind(&self) -> NotificationChannelKind {
        NotificationChannelKind::Email
    }

    async fn send(&self, message: &NotificationMessage) -> CoreResult<NotificationReceipt> {
        let email = self.build_email_message(message)?;
        let raw_email = email.formatted();
        let envelope = email.envelope().clone();
        let delivery_id = message.delivery_id.clone();

        tokio::time::timeout(self.config.request_timeout, async move {
            let mut conn = self.validate_and_connect_smtp().await?;
            let resp = match conn.send(&envelope, &raw_email).await {
                Ok(r) => r,
                Err(e) => {
                    conn.abort().await;
                    return Err(self.map_smtp_error(&e));
                }
            };
            let joined = resp.message().collect::<Vec<_>>().join(" ");
            let server_msg = self.scrub_secrets(&joined);
            let _ = conn.quit().await;

            Ok(NotificationReceipt {
                accepted: true,
                receipt_id: format!("smtp-{delivery_id}"),
                received_at: Utc::now(),
                message: if server_msg.trim().is_empty() {
                    None
                } else {
                    Some(server_msg)
                },
            })
        })
        .await
        .map_err(|_| {
            CoreError::new(
                ErrorCode::ProviderTimeout,
                "SMTP delivery exceeded request timeout",
            )
        })?
    }

    async fn test_connection(&self) -> CoreResult<NotificationReceipt> {
        self.config.validate()?;
        tokio::time::timeout(self.config.request_timeout, async move {
            let mut conn = self.validate_and_connect_smtp().await?;
            let ok = conn.test_connected().await;
            if !ok {
                conn.abort().await;
                return Err(CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "SMTP NOOP health check failed",
                ));
            }
            let _ = conn.quit().await;
            Ok(NotificationReceipt {
                accepted: true,
                receipt_id: format!("smtp-test-{}", Utc::now().timestamp_millis()),
                received_at: Utc::now(),
                message: Some("SMTP connection and authentication verified".to_string()),
            })
        })
        .await
        .map_err(|_| {
            CoreError::new(
                ErrorCode::ProviderTimeout,
                "SMTP connection test exceeded request timeout",
            )
        })?
    }
}
