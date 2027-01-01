use super::config::RuntimeConfig;
use reqwest::redirect::Policy;
use reqwest::Client;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpClientConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub pool_idle_timeout: Duration,
    pub pool_max_idle_per_host: usize,
    pub tcp_keepalive: Duration,
    pub http2_keepalive_interval: Duration,
    pub http2_keepalive_timeout: Duration,
    pub user_agent: String,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
            pool_idle_timeout: Duration::from_secs(90),
            pool_max_idle_per_host: 32,
            tcp_keepalive: Duration::from_secs(60),
            http2_keepalive_interval: Duration::from_secs(30),
            http2_keepalive_timeout: Duration::from_secs(10),
            user_agent: concat!("cloudpilot/", env!("CARGO_PKG_VERSION")).to_string(),
        }
    }
}

impl From<&RuntimeConfig> for HttpClientConfig {
    fn from(cfg: &RuntimeConfig) -> Self {
        Self {
            connect_timeout: cfg.http_client_connect_timeout,
            request_timeout: cfg.http_client_request_timeout,
            pool_idle_timeout: cfg.http_client_pool_idle_timeout,
            pool_max_idle_per_host: cfg.http_client_pool_max_idle_per_host,
            ..Self::default()
        }
    }
}

/// Build the shared `reqwest::Client` with `rustls` TLS, pooled keepalive,
/// bounded connect/request timeouts, and redirects disabled (`Policy::none()`)
/// so SSRF/egress validation cannot be bypassed via HTTP 30x redirects.
pub fn build_shared_http_client(cfg: &HttpClientConfig) -> anyhow::Result<Client> {
    let client = Client::builder()
        .tls_backend_rustls()
        .redirect(Policy::none())
        .connect_timeout(cfg.connect_timeout)
        .timeout(cfg.request_timeout)
        .pool_idle_timeout(Some(cfg.pool_idle_timeout))
        .pool_max_idle_per_host(cfg.pool_max_idle_per_host)
        .tcp_keepalive(Some(cfg.tcp_keepalive))
        .http2_keep_alive_interval(Some(cfg.http2_keepalive_interval))
        .http2_keep_alive_timeout(cfg.http2_keepalive_timeout)
        .http2_keep_alive_while_idle(true)
        .user_agent(cfg.user_agent.clone())
        .build()?;
    Ok(client)
}
