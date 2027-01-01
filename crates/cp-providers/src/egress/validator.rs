use async_trait::async_trait;
use cp_core::{
    CoreError, CoreResult, EgressPurpose, EgressValidator, ErrorCode, ValidatedEgressTarget,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, Response};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{lookup_host, TcpStream};
use url::Url;

/// Purpose scope for an admin-configured egress CIDR allowlist entry (`egress_allowlist_cidrs.purpose`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressAllowlistPurpose {
    NotificationWebhook,
    NotificationBark,
    NotificationSmtp,
    DnsWebhook,
    All,
}

impl EgressAllowlistPurpose {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::NotificationWebhook => "notification_webhook",
            Self::NotificationBark => "notification_bark",
            Self::NotificationSmtp => "notification_smtp",
            Self::DnsWebhook => "dns_webhook",
            Self::All => "all",
        }
    }

    pub fn from_db_str(raw: &str) -> CoreResult<Self> {
        match raw {
            "notification_webhook" => Ok(Self::NotificationWebhook),
            "notification_bark" => Ok(Self::NotificationBark),
            "notification_smtp" => Ok(Self::NotificationSmtp),
            "dns_webhook" => Ok(Self::DnsWebhook),
            "all" => Ok(Self::All),
            _ => Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid egress allowlist purpose: {raw}"),
            )),
        }
    }

    #[must_use]
    pub const fn matches(self, purpose: EgressPurpose) -> bool {
        if matches!(purpose, EgressPurpose::PublicProviderApi) {
            // Public provider APIs (AWS/Cloudflare/etc.) must never target private allowlisted CIDRs.
            return false;
        }
        match self {
            Self::All => true,
            Self::NotificationWebhook => matches!(purpose, EgressPurpose::NotificationWebhook),
            Self::NotificationBark => matches!(purpose, EgressPurpose::NotificationBark),
            Self::NotificationSmtp => matches!(purpose, EgressPurpose::NotificationSmtp),
            Self::DnsWebhook => matches!(purpose, EgressPurpose::DnsWebhook),
        }
    }
}

/// Admin-configured private/LAN CIDR entry permitted for self-hosted integrations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAllowlistEntry {
    pub cidr: IpNet,
    pub purpose: EgressAllowlistPurpose,
    pub description: String,
}

/// Abstract async DNS resolver so tests can simulate DNS rebinding and multi-record responses
/// deterministically without external network calls.
#[async_trait]
pub trait DnsResolver: Send + Sync + std::fmt::Debug {
    async fn resolve(&self, host: &str, port: u16) -> CoreResult<Vec<SocketAddr>>;
}

/// Production DNS resolver backed by `tokio::net::lookup_host`.
#[derive(Clone, Debug, Default)]
pub struct TokioDnsResolver;

#[async_trait]
impl DnsResolver for TokioDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> CoreResult<Vec<SocketAddr>> {
        let bare = strip_ipv6_brackets(host);
        let addrs: Vec<SocketAddr> = lookup_host((bare, port))
            .await
            .map_err(|e| {
                CoreError::new(
                    ErrorCode::EgressBlocked,
                    format!("egress DNS lookup failed for host: {e}"),
                )
            })?
            .collect();
        Ok(addrs)
    }
}

/// Redirect handling policy for validated HTTP egress requests.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum RedirectPolicy {
    /// Block all HTTP 3xx redirects (`reqwest::redirect::Policy::none()`).
    #[default]
    BlockAll,
    /// Manually follow up to `max_hops` redirects, re-validating every hop through the SSRF guard
    /// and pinning its resolved IPs.
    ValidatedHops(u8),
}

/// Configuration for building a pinned-IP `reqwest::Client`.
#[derive(Clone, Debug)]
pub struct PinnedClientConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub user_agent: String,
}

impl Default for PinnedClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            user_agent: concat!("cloudpilot/", env!("CARGO_PKG_VERSION")).to_string(),
        }
    }
}

/// Request options for [`PolicyEgressValidator::send_validated_request`].
#[derive(Clone, Debug, Default)]
pub struct ValidatedRequestOptions {
    pub client: PinnedClientConfig,
    pub redirect_policy: RedirectPolicy,
}

/// Default zero-allowlist SSRF egress validator (`crates/cloudpilot/src/runtime/server.rs` contract).
#[derive(Clone, Debug, Default)]
pub struct StandardEgressValidator;

#[async_trait]
impl EgressValidator for StandardEgressValidator {
    async fn validate_url(
        &self,
        raw_url: &str,
        purpose: EgressPurpose,
    ) -> CoreResult<ValidatedEgressTarget> {
        PolicyEgressValidator::default()
            .validate_url(raw_url, purpose)
            .await
    }

    async fn resolve_and_verify_socket(
        &self,
        host: &str,
        port: u16,
        purpose: EgressPurpose,
    ) -> CoreResult<Vec<SocketAddr>> {
        PolicyEgressValidator::default()
            .resolve_and_verify_socket(host, port, purpose)
            .await
    }
}

/// Configurable SSRF egress validator supporting admin-configured private CIDRs,
/// pluggable DNS resolver, pinned-IP HTTP clients, and validated TCP connections.
#[derive(Clone, Debug)]
pub struct PolicyEgressValidator {
    allowlist: Vec<EgressAllowlistEntry>,
    allow_http_for_allowlisted_bark: bool,
    allow_loopback_in_tests: bool,
    allow_http_in_tests: bool,
    dns_timeout: Duration,
    resolver: Arc<dyn DnsResolver>,
}

impl Default for PolicyEgressValidator {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            allow_http_for_allowlisted_bark: true,
            allow_loopback_in_tests: false,
            allow_http_in_tests: false,
            dns_timeout: Duration::from_secs(5),
            resolver: Arc::new(TokioDnsResolver),
        }
    }
}

impl PolicyEgressValidator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_allowlist(mut self, entries: Vec<EgressAllowlistEntry>) -> Self {
        self.allowlist = entries;
        self
    }

    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.resolver = resolver;
        self
    }

    #[must_use]
    pub const fn with_dns_timeout(mut self, timeout: Duration) -> Self {
        self.dns_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_http_allowed_for_allowlisted_bark(mut self, allow: bool) -> Self {
        self.allow_http_for_allowlisted_bark = allow;
        self
    }

    /// Test-only escape hatch allowing local `127.0.0.1`/`::1` mock servers in isolated tests.
    /// Never exposed through HTTP APIs or `StandardEgressValidator`.
    #[must_use]
    pub const fn with_test_loopback_allowed(mut self, allow: bool) -> Self {
        self.allow_loopback_in_tests = allow;
        self
    }

    /// Test-only escape hatch allowing plain `http://` mock servers in isolated tests.
    #[must_use]
    pub const fn with_test_http_allowed(mut self, allow: bool) -> Self {
        self.allow_http_in_tests = allow;
        self
    }

    #[must_use]
    pub fn allowlist(&self) -> &[EgressAllowlistEntry] {
        &self.allowlist
    }

    /// Shared socket-level validation helper usable by both HTTPS Webhooks and D19 SMTP connections.
    pub async fn validate_socket_target(
        &self,
        host: &str,
        port: u16,
        purpose: EgressPurpose,
    ) -> CoreResult<Vec<SocketAddr>> {
        self.resolve_and_verify_socket(host, port, purpose).await
    }

    /// Verify a connected peer socket IP before reading/writing application bytes.
    pub fn verify_peer_ip(&self, ip: IpAddr, purpose: EgressPurpose) -> CoreResult<Option<IpNet>> {
        evaluate_ip_against_policy(ip, purpose, &self.allowlist, self.allow_loopback_in_tests)
    }

    /// Resolve, validate every IP, connect directly to a pinned validated `SocketAddr` (preventing
    /// DNS rebinding TOCTOU), and verify `stream.peer_addr()`.
    pub async fn connect_validated_tcp(
        &self,
        host: &str,
        port: u16,
        purpose: EgressPurpose,
        connect_timeout: Duration,
    ) -> CoreResult<(TcpStream, SocketAddr)> {
        let pinned_addrs = self.validate_socket_target(host, port, purpose).await?;
        let mut last_err: Option<String> = None;

        for addr in pinned_addrs {
            self.verify_peer_ip(addr.ip(), purpose)?;
            match tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    let peer = stream.peer_addr().map_err(|e| {
                        CoreError::new(
                            ErrorCode::EgressBlocked,
                            format!("failed to read connected peer address: {e}"),
                        )
                    })?;
                    self.verify_peer_ip(peer.ip(), purpose)?;
                    return Ok((stream, peer));
                }
                Ok(Err(e)) => {
                    last_err = Some(e.to_string());
                }
                Err(_) => {
                    last_err = Some("connection timed out".to_string());
                }
            }
        }

        Err(CoreError::new(
            ErrorCode::ProviderTimeout,
            format!(
                "failed to connect to validated egress target: {}",
                last_err.unwrap_or_else(|| "no reachable address".to_string())
            ),
        ))
    }

    /// Build a `reqwest::Client` whose DNS resolution for `target.host` is pinned strictly to the
    /// pre-validated `target.resolved_ips` (eliminating DNS rebinding between validation and connect)
    /// and with HTTP redirects disabled (`Policy::none()`).
    pub fn build_pinned_http_client(
        &self,
        target: &ValidatedEgressTarget,
        cfg: &PinnedClientConfig,
    ) -> CoreResult<Client> {
        let mut builder = Client::builder()
            .tls_backend_rustls()
            .redirect(Policy::none())
            .connect_timeout(cfg.connect_timeout)
            .timeout(cfg.request_timeout)
            .user_agent(cfg.user_agent.clone());

        let pinned: Vec<SocketAddr> = target
            .resolved_ips
            .iter()
            .map(|ip| SocketAddr::new(*ip, target.port))
            .collect();

        if pinned.is_empty() {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "cannot build egress HTTP client without resolved target IPs",
            ));
        }

        let bare_host = strip_ipv6_brackets(&target.host);
        if bare_host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(bare_host, &pinned);
        }

        builder.build().map_err(|e| {
            CoreError::new(
                ErrorCode::InternalError,
                format!("failed to construct pinned egress HTTP client: {e}"),
            )
        })
    }

    /// Execute an HTTP request against `raw_url` with full SSRF validation, pinned-IP client,
    /// post-connect `remote_addr` verification, and strict redirect blocking (or validated hops).
    pub async fn send_validated_request(
        &self,
        method: Method,
        raw_url: &str,
        purpose: EgressPurpose,
        headers: reqwest::header::HeaderMap,
        body: Option<Vec<u8>>,
        options: &ValidatedRequestOptions,
    ) -> CoreResult<Response> {
        let mut current_url = raw_url.to_string();
        let mut current_method = method;
        let mut current_body = body;
        let redirect_policy = options.redirect_policy;
        let max_hops = match redirect_policy {
            RedirectPolicy::BlockAll => 0_u8,
            RedirectPolicy::ValidatedHops(n) => n,
        };

        for hop in 0..=max_hops {
            let target = self.validate_url(&current_url, purpose).await?;
            let client = self.build_pinned_http_client(&target, &options.client)?;

            let mut req = client
                .request(current_method.clone(), &target.normalized_url)
                .headers(headers.clone());
            if let Some(ref bytes) = current_body {
                req = req.body(bytes.clone());
            }

            let resp = req.send().await.map_err(|e| {
                if e.is_timeout() {
                    CoreError::new(
                        ErrorCode::ProviderTimeout,
                        format!("egress HTTP request timed out: {e}"),
                    )
                } else {
                    CoreError::new(
                        ErrorCode::InternalError,
                        format!("egress HTTP request failed: {e}"),
                    )
                }
            })?;

            if let Some(peer) = resp.remote_addr() {
                self.verify_peer_ip(peer.ip(), purpose)?;
            }

            if resp.status().is_redirection() {
                if matches!(redirect_policy, RedirectPolicy::BlockAll) {
                    return Err(CoreError::new(
                        ErrorCode::EgressBlocked,
                        format!(
                            "HTTP redirect ({}) blocked by egress SSRF policy",
                            resp.status().as_u16()
                        ),
                    ));
                }
                if hop >= max_hops {
                    return Err(CoreError::new(
                        ErrorCode::EgressBlocked,
                        "maximum validated HTTP redirect hops exceeded",
                    ));
                }
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        CoreError::new(
                            ErrorCode::EgressBlocked,
                            "HTTP redirect missing valid Location header",
                        )
                    })?;

                let base = Url::parse(&target.normalized_url).map_err(|e| {
                    CoreError::new(ErrorCode::EgressBlocked, format!("invalid base URL: {e}"))
                })?;
                let next_url = base.join(location).map_err(|e| {
                    CoreError::new(
                        ErrorCode::EgressBlocked,
                        format!("invalid redirect Location URL: {e}"),
                    )
                })?;

                if matches!(resp.status().as_u16(), 301..=303) && current_method != Method::HEAD {
                    current_method = Method::GET;
                    current_body = None;
                }
                current_url = next_url.to_string();
                continue;
            }

            return Ok(resp);
        }

        Err(CoreError::new(
            ErrorCode::EgressBlocked,
            "egress redirect handling aborted",
        ))
    }

    async fn resolve_and_verify_with_matched(
        &self,
        host: &str,
        port: u16,
        purpose: EgressPurpose,
    ) -> CoreResult<(Vec<SocketAddr>, Option<IpNet>)> {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "egress host must not be empty",
            ));
        }
        if port == 0 {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "egress port must be non-zero",
            ));
        }

        let bare = strip_ipv6_brackets(trimmed).trim_end_matches('.');
        if bare.is_empty() {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "egress host must not be empty",
            ));
        }

        if is_localhost_hostname(bare) && !self.allow_loopback_in_tests {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "localhost egress targets are blocked",
            ));
        }

        let mut matched_cidr: Option<IpNet> = None;

        if let Ok(literal_ip) = bare.parse::<IpAddr>() {
            matched_cidr = evaluate_ip_against_policy(
                literal_ip,
                purpose,
                &self.allowlist,
                self.allow_loopback_in_tests,
            )?;
            return Ok((vec![SocketAddr::new(literal_ip, port)], matched_cidr));
        }

        let addrs = tokio::time::timeout(self.dns_timeout, self.resolver.resolve(bare, port))
            .await
            .map_err(|_| {
                CoreError::new(
                    ErrorCode::ProviderTimeout,
                    "egress DNS resolution timed out",
                )
            })??;

        if addrs.is_empty() {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "egress DNS resolution returned zero addresses",
            ));
        }

        for addr in &addrs {
            let cidr = evaluate_ip_against_policy(
                addr.ip(),
                purpose,
                &self.allowlist,
                self.allow_loopback_in_tests,
            )?;
            if matched_cidr.is_none() {
                matched_cidr = cidr;
            }
        }

        Ok((addrs, matched_cidr))
    }
}

#[async_trait]
impl EgressValidator for PolicyEgressValidator {
    async fn validate_url(
        &self,
        raw_url: &str,
        purpose: EgressPurpose,
    ) -> CoreResult<ValidatedEgressTarget> {
        let trimmed = raw_url.trim();
        let url = Url::parse(trimmed).map_err(|e| {
            CoreError::new(
                ErrorCode::EgressBlocked,
                format!("invalid egress target URL: {e}"),
            )
        })?;

        if !url.username().is_empty() || url.password().is_some() {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "egress URLs must not contain embedded credentials",
            ));
        }

        let scheme = url.scheme().to_ascii_lowercase();
        let default_port = match (purpose, scheme.as_str()) {
            (EgressPurpose::NotificationSmtp, "smtps") => 465_u16,
            (EgressPurpose::NotificationSmtp, "smtp") => 587_u16,
            (EgressPurpose::NotificationSmtp, _) => {
                return Err(CoreError::new(
                    ErrorCode::EgressBlocked,
                    format!("unsupported scheme '{scheme}' for SMTP egress"),
                ));
            }
            (_, "https") => 443_u16,
            (EgressPurpose::NotificationBark, "http") => 80_u16,
            (_, "http") if self.allow_http_in_tests => 80_u16,
            (_, other) => {
                return Err(CoreError::new(
                    ErrorCode::EgressBlocked,
                    format!("egress URL scheme '{other}' is blocked (https required)"),
                ));
            }
        };

        let host_str = url
            .host_str()
            .ok_or_else(|| CoreError::new(ErrorCode::EgressBlocked, "egress URL missing host"))?;
        let bare_host = strip_ipv6_brackets(host_str)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if bare_host.is_empty() {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "egress URL host is empty",
            ));
        }

        let port = url.port().unwrap_or(default_port);
        let (addrs, allowlist_matched) = self
            .resolve_and_verify_with_matched(&bare_host, port, purpose)
            .await?;

        if scheme == "http"
            && matches!(purpose, EgressPurpose::NotificationBark)
            && !self.allow_http_in_tests
            && (!self.allow_http_for_allowlisted_bark || allowlist_matched.is_none())
        {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                "plaintext http:// Bark endpoint requires admin allowlist exception; use https://",
            ));
        }

        let resolved_ips: Vec<IpAddr> = addrs.into_iter().map(|a| a.ip()).collect();

        Ok(ValidatedEgressTarget {
            normalized_url: url.to_string(),
            host: bare_host,
            port,
            resolved_ips,
            allowlist_matched,
        })
    }

    async fn resolve_and_verify_socket(
        &self,
        host: &str,
        port: u16,
        purpose: EgressPurpose,
    ) -> CoreResult<Vec<SocketAddr>> {
        let (addrs, _) = self
            .resolve_and_verify_with_matched(host, port, purpose)
            .await?;
        Ok(addrs)
    }
}

/// Shared socket validation helper using default zero-allowlist `StandardEgressValidator`
/// (usable directly by HTTPS webhooks and D19 SMTP connections).
pub async fn validate_socket_target(host: &str, port: u16) -> CoreResult<Vec<SocketAddr>> {
    StandardEgressValidator
        .resolve_and_verify_socket(host, port, EgressPurpose::NotificationSmtp)
        .await
}

/// Shared socket validation helper accepting an explicit [`EgressValidator`] (e.g., backed by
/// admin `egress_allowlist_cidrs`) and [`EgressPurpose`].
pub async fn validate_socket_target_with(
    validator: &dyn EgressValidator,
    host: &str,
    port: u16,
    purpose: EgressPurpose,
) -> CoreResult<Vec<SocketAddr>> {
    validator
        .resolve_and_verify_socket(host, port, purpose)
        .await
}

/// Validate that a candidate admin allowlist CIDR is canonical and does NOT overlap
/// cloud metadata, link-local, loopback, unspecified, multicast, broadcast, or `/0`.
pub fn validate_allowlist_cidr(cidr: IpNet) -> CoreResult<IpNet> {
    if cidr.prefix_len() == 0 {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            "allowlist CIDR must not be /0",
        ));
    }
    if cidr != cidr.trunc() {
        return Err(CoreError::new(
            ErrorCode::ValidationError,
            format!("CIDR '{cidr}' has host bits set to the right of prefix mask"),
        ));
    }

    match cidr {
        IpNet::V4(net) => {
            let forbidden_v4: &[(&str, Ipv4Net)] = &[
                (
                    "cloud metadata 169.254.169.254",
                    Ipv4Net::new(Ipv4Addr::new(169, 254, 169, 254), 32).expect("valid"),
                ),
                (
                    "AWS ECS metadata 169.254.170.2",
                    Ipv4Net::new(Ipv4Addr::new(169, 254, 170, 2), 32).expect("valid"),
                ),
                (
                    "link-local 169.254.0.0/16",
                    Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16).expect("valid"),
                ),
                (
                    "loopback 127.0.0.0/8",
                    Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 0), 8).expect("valid"),
                ),
                (
                    "unspecified 0.0.0.0/8",
                    Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 8).expect("valid"),
                ),
                (
                    "multicast 224.0.0.0/4",
                    Ipv4Net::new(Ipv4Addr::new(224, 0, 0, 0), 4).expect("valid"),
                ),
                (
                    "broadcast 255.255.255.255/32",
                    Ipv4Net::new(Ipv4Addr::new(255, 255, 255, 255), 32).expect("valid"),
                ),
            ];
            for (label, blocked) in forbidden_v4 {
                if v4_nets_overlap(net, *blocked) {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!("allowlist CIDR '{net}' overlaps unconditionally blocked {label}"),
                    ));
                }
            }
        }
        IpNet::V6(net) => {
            let forbidden_v6: &[(&str, Ipv6Net)] = &[
                (
                    "cloud metadata fd00:ec2::254",
                    Ipv6Net::new("fd00:ec2::254".parse().expect("valid"), 128).expect("valid"),
                ),
                (
                    "link-local fe80::/10",
                    Ipv6Net::new("fe80::".parse().expect("valid"), 10).expect("valid"),
                ),
                (
                    "loopback ::1/128",
                    Ipv6Net::new(Ipv6Addr::LOCALHOST, 128).expect("valid"),
                ),
                (
                    "unspecified ::/128",
                    Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 128).expect("valid"),
                ),
                (
                    "multicast ff00::/8",
                    Ipv6Net::new("ff00::".parse().expect("valid"), 8).expect("valid"),
                ),
                (
                    "IPv4-mapped ::ffff:0:0/96",
                    Ipv6Net::new("::ffff:0:0".parse().expect("valid"), 96).expect("valid"),
                ),
            ];
            for (label, blocked) in forbidden_v6 {
                if v6_nets_overlap(net, *blocked) {
                    return Err(CoreError::new(
                        ErrorCode::ValidationError,
                        format!("allowlist CIDR '{net}' overlaps unconditionally blocked {label}"),
                    ));
                }
            }
        }
    }

    Ok(cidr)
}

#[must_use]
pub fn is_unconditionally_blocked_ip(ip: IpAddr) -> Option<&'static str> {
    for candidate in expand_embedded_ips(ip) {
        if let Some(reason) = check_unconditional_single(candidate, false) {
            return Some(reason);
        }
    }
    None
}

#[must_use]
pub fn is_private_or_internal_ip(ip: IpAddr) -> Option<&'static str> {
    for candidate in expand_embedded_ips(ip) {
        if let Some(reason) = check_private_single(candidate) {
            return Some(reason);
        }
    }
    None
}

fn evaluate_ip_against_policy(
    ip: IpAddr,
    purpose: EgressPurpose,
    allowlist: &[EgressAllowlistEntry],
    allow_loopback_in_tests: bool,
) -> CoreResult<Option<IpNet>> {
    let expanded = expand_embedded_ips(ip);

    for candidate in &expanded {
        if let Some(reason) = check_unconditional_single(*candidate, allow_loopback_in_tests) {
            return Err(CoreError::new(
                ErrorCode::EgressBlocked,
                format!("egress target IP blocked ({reason})"),
            ));
        }
    }

    let mut matched_cidr: Option<IpNet> = None;
    for candidate in &expanded {
        if let Some(reason) = check_private_single(*candidate) {
            let allow_match = allowlist
                .iter()
                .find(|entry| entry.purpose.matches(purpose) && entry.cidr.contains(candidate));
            match allow_match {
                Some(entry) => {
                    if matched_cidr.is_none() {
                        matched_cidr = Some(entry.cidr);
                    }
                }
                None => {
                    return Err(CoreError::new(
                        ErrorCode::EgressBlocked,
                        format!("egress target private/internal IP blocked ({reason})"),
                    ));
                }
            }
        }
    }

    Ok(matched_cidr)
}

fn check_unconditional_single(ip: IpAddr, allow_loopback_in_tests: bool) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4 == Ipv4Addr::new(169, 254, 170, 2)
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
            {
                return Some("cloud metadata endpoint");
            }
            if v4.is_link_local() {
                return Some("IPv4 link-local 169.254.0.0/16");
            }
            if v4.is_loopback() {
                if allow_loopback_in_tests {
                    return None;
                }
                return Some("IPv4 loopback 127.0.0.0/8");
            }
            if v4.is_unspecified() || octets[0] == 0 {
                return Some("IPv4 unspecified/this-network 0.0.0.0/8");
            }
            if v4.is_multicast() {
                return Some("IPv4 multicast 224.0.0.0/4");
            }
            if v4.is_broadcast() {
                return Some("IPv4 broadcast 255.255.255.255");
            }
            None
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if v6 == "fd00:ec2::254".parse::<Ipv6Addr>().expect("valid") {
                return Some("IPv6 cloud metadata fd00:ec2::254");
            }
            if (segs[0] & 0xffc0) == 0xfe80 {
                return Some("IPv6 link-local fe80::/10");
            }
            if v6.is_loopback() {
                if allow_loopback_in_tests {
                    return None;
                }
                return Some("IPv6 loopback ::1");
            }
            if v6.is_unspecified() {
                return Some("IPv6 unspecified ::");
            }
            if v6.is_multicast() {
                return Some("IPv6 multicast ff00::/8");
            }
            None
        }
    }
}

fn check_private_single(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_private() {
                return Some("RFC1918 private IPv4");
            }
            if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
                return Some("CGNAT 100.64.0.0/10");
            }
            if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
                return Some("benchmarking 198.18.0.0/15");
            }
            if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
                return Some("IETF protocol assignment 192.0.0.0/24");
            }
            if octets[0] >= 240 {
                return Some("reserved IPv4 240.0.0.0/4");
            }
            None
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if (segs[0] & 0xfe00) == 0xfc00 {
                return Some("IPv6 ULA fc00::/7");
            }
            if (segs[0] & 0xffc0) == 0xfec0 {
                return Some("IPv6 site-local fec0::/10");
            }
            None
        }
    }
}

fn expand_embedded_ips(ip: IpAddr) -> Vec<IpAddr> {
    let mut out = vec![ip];
    if let IpAddr::V6(v6) = ip {
        if let Some(mapped) = v6.to_ipv4_mapped() {
            out.push(IpAddr::V4(mapped));
        }
        if v6 != Ipv6Addr::UNSPECIFIED && v6 != Ipv6Addr::LOCALHOST {
            if let Some(compat) = v6.to_ipv4() {
                let addr = IpAddr::V4(compat);
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
        let segs = v6.segments();
        if segs[0] == 0x0064
            && segs[1] == 0x0ff9b
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0
        {
            let v4 = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xff) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xff) as u8,
            );
            let addr = IpAddr::V4(v4);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
        if segs[0] == 0x2002 {
            let v4 = Ipv4Addr::new(
                (segs[1] >> 8) as u8,
                (segs[1] & 0xff) as u8,
                (segs[2] >> 8) as u8,
                (segs[2] & 0xff) as u8,
            );
            let addr = IpAddr::V4(v4);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
        if segs[0] == 0x2001 && segs[1] == 0x0000 {
            let s6 = !segs[6];
            let s7 = !segs[7];
            let v4 = Ipv4Addr::new(
                (s6 >> 8) as u8,
                (s6 & 0xff) as u8,
                (s7 >> 8) as u8,
                (s7 & 0xff) as u8,
            );
            let addr = IpAddr::V4(v4);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_localhost_hostname(bare_host: &str) -> bool {
    let lower = bare_host.to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

fn v4_nets_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b) || b.contains(&a)
}

fn v6_nets_overlap(a: Ipv6Net, b: Ipv6Net) -> bool {
    a.contains(&b) || b.contains(&a)
}
