use axum::http::HeaderMap;
use cp_core::{CoreError, ErrorCode};
use cp_db::db::DbPoolConfig;
use ipnet::IpNet;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub field: String,
    pub message: String,
}

impl ConfigError {
    #[must_use]
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid config '{}': {}", self.field, self.message)
    }
}

impl std::error::Error for ConfigError {}

impl From<ConfigError> for CoreError {
    fn from(err: ConfigError) -> Self {
        CoreError::new(ErrorCode::ValidationError, err.to_string())
            .with_detail(err.field, err.message)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConcurrencyBudgetConfig {
    pub interactive_limit: usize,
    pub background_collection_limit: usize,
    pub protection_priority_limit: usize,
    pub per_account_limit: usize,
    pub per_account_region_limit: usize,
    pub max_waiters_per_lane: usize,
    pub acquire_timeout: Duration,
}

impl Default for ConcurrencyBudgetConfig {
    fn default() -> Self {
        Self {
            interactive_limit: 64,
            background_collection_limit: 16,
            protection_priority_limit: 8,
            per_account_limit: 8,
            per_account_region_limit: 4,
            max_waiters_per_lane: 256,
            acquire_timeout: Duration::from_millis(500),
        }
    }
}

impl ConcurrencyBudgetConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.interactive_limit == 0 {
            return Err(ConfigError::new(
                "budgets.interactive_limit",
                "must be greater than 0",
            ));
        }
        if self.background_collection_limit == 0 {
            return Err(ConfigError::new(
                "budgets.background_collection_limit",
                "must be greater than 0",
            ));
        }
        if self.protection_priority_limit == 0 {
            return Err(ConfigError::new(
                "budgets.protection_priority_limit",
                "must be greater than 0",
            ));
        }
        if self.per_account_limit == 0 {
            return Err(ConfigError::new(
                "budgets.per_account_limit",
                "must be greater than 0",
            ));
        }
        if self.per_account_region_limit == 0 {
            return Err(ConfigError::new(
                "budgets.per_account_region_limit",
                "must be greater than 0",
            ));
        }
        if self.per_account_region_limit > self.per_account_limit {
            return Err(ConfigError::new(
                "budgets.per_account_region_limit",
                "cannot exceed per_account_limit",
            ));
        }
        if self.max_waiters_per_lane == 0 {
            return Err(ConfigError::new(
                "budgets.max_waiters_per_lane",
                "must be greater than 0",
            ));
        }
        if self.acquire_timeout.is_zero() {
            return Err(ConfigError::new(
                "budgets.acquire_timeout",
                "must be greater than zero",
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct RuntimeConfig {
    pub listen_addr: SocketAddr,
    pub trusted_proxies: Vec<IpNet>,
    pub database_url: Option<String>,
    pub db_max_connections: u32,
    pub db_min_connections: u32,
    pub db_acquire_timeout: Duration,
    pub db_idle_timeout: Duration,
    pub require_db_for_readiness: bool,
    pub static_web_dir: Option<PathBuf>,
    pub request_timeout: Duration,
    pub http_client_connect_timeout: Duration,
    pub http_client_request_timeout: Duration,
    pub http_client_pool_idle_timeout: Duration,
    pub http_client_pool_max_idle_per_host: usize,
    pub max_concurrent_requests: usize,
    pub budgets: ConcurrencyBudgetConfig,
    pub shutdown_grace: Duration,
    pub bootstrapped: bool,
    pub maintenance_mode: bool,
    pub dns_enabled: bool,
    pub notifications_enabled: bool,
    pub public_base_url: Option<String>,
    pub secrets_dir: PathBuf,
    pub system_database_url: Option<String>,
    pub scanner_database_url: Option<String>,
    pub backup_dir: PathBuf,
    pub backup_key_file: Option<PathBuf>,
    pub cookie_secure: Option<bool>,
}

impl fmt::Debug for RuntimeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeConfig")
            .field("listen_addr", &self.listen_addr)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("database_url", &self.redacted_database_url())
            .field("db_max_connections", &self.db_max_connections)
            .field("db_min_connections", &self.db_min_connections)
            .field("db_acquire_timeout", &self.db_acquire_timeout)
            .field("db_idle_timeout", &self.db_idle_timeout)
            .field("require_db_for_readiness", &self.require_db_for_readiness)
            .field("static_web_dir", &self.static_web_dir)
            .field("request_timeout", &self.request_timeout)
            .field(
                "http_client_connect_timeout",
                &self.http_client_connect_timeout,
            )
            .field(
                "http_client_request_timeout",
                &self.http_client_request_timeout,
            )
            .field(
                "http_client_pool_idle_timeout",
                &self.http_client_pool_idle_timeout,
            )
            .field(
                "http_client_pool_max_idle_per_host",
                &self.http_client_pool_max_idle_per_host,
            )
            .field("max_concurrent_requests", &self.max_concurrent_requests)
            .field("budgets", &self.budgets)
            .field("shutdown_grace", &self.shutdown_grace)
            .field("bootstrapped", &self.bootstrapped)
            .field("maintenance_mode", &self.maintenance_mode)
            .field("dns_enabled", &self.dns_enabled)
            .field("notifications_enabled", &self.notifications_enabled)
            .field("public_base_url", &self.public_base_url)
            .field("secrets_dir", &self.secrets_dir)
            .finish()
    }
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([0, 0, 0, 0], 8080)),
            trusted_proxies: Vec::new(),
            database_url: None,
            db_max_connections: 32,
            db_min_connections: 2,
            db_acquire_timeout: Duration::from_secs(5),
            db_idle_timeout: Duration::from_secs(300),
            require_db_for_readiness: false,
            static_web_dir: None,
            request_timeout: Duration::from_secs(30),
            http_client_connect_timeout: Duration::from_secs(5),
            http_client_request_timeout: Duration::from_secs(15),
            http_client_pool_idle_timeout: Duration::from_secs(90),
            http_client_pool_max_idle_per_host: 32,
            max_concurrent_requests: 512,
            budgets: ConcurrencyBudgetConfig::default(),
            shutdown_grace: Duration::from_secs(30),
            bootstrapped: false,
            maintenance_mode: false,
            dns_enabled: true,
            notifications_enabled: true,
            public_base_url: None,
            secrets_dir: PathBuf::from("/run/secrets"),
            system_database_url: None,
            scanner_database_url: None,
            backup_dir: PathBuf::from("/var/lib/cloudpilot/backups"),
            backup_key_file: None,
            cookie_secure: None,
        }
    }
}

impl RuntimeConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_env_map(vars: &BTreeMap<String, String>) -> Result<Self, ConfigError> {
        Self::from_lookup(|k| vars.get(k).cloned())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::default();

        let listen_raw = lookup_non_empty(&lookup, "CP_LISTEN_ADDR");
        let bind_raw = lookup_non_empty(&lookup, "CP_BIND_ADDR");
        let port_raw = lookup_non_empty(&lookup, "CP_PORT");

        match (listen_raw, bind_raw, port_raw) {
            (Some(listen_str), bind_opt, port_opt) => {
                let parsed: SocketAddr = listen_str.parse().map_err(|e| {
                    ConfigError::new("CP_LISTEN_ADDR", format!("invalid socket addr: {e}"))
                })?;
                if let Some(bind_str) = bind_opt {
                    let bind_ip: IpAddr = bind_str.parse().map_err(|e| {
                        ConfigError::new("CP_BIND_ADDR", format!("invalid IP address: {e}"))
                    })?;
                    if bind_ip != parsed.ip() {
                        return Err(ConfigError::new(
                            "CP_BIND_ADDR",
                            "conflicts with CP_LISTEN_ADDR IP",
                        ));
                    }
                }
                if let Some(port_str) = port_opt {
                    let port: u16 = port_str.parse().map_err(|e| {
                        ConfigError::new("CP_PORT", format!("invalid port number: {e}"))
                    })?;
                    if port != parsed.port() {
                        return Err(ConfigError::new(
                            "CP_PORT",
                            "conflicts with CP_LISTEN_ADDR port",
                        ));
                    }
                }
                cfg.listen_addr = parsed;
            }
            (None, bind_opt, port_opt) => {
                let ip = match bind_opt {
                    Some(b) => b.parse::<IpAddr>().map_err(|e| {
                        ConfigError::new("CP_BIND_ADDR", format!("invalid IP address: {e}"))
                    })?,
                    None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                };
                let port = match port_opt {
                    Some(p) => p.parse::<u16>().map_err(|e| {
                        ConfigError::new("CP_PORT", format!("invalid port number: {e}"))
                    })?,
                    None => 8080,
                };
                cfg.listen_addr = SocketAddr::new(ip, port);
            }
        }

        if let Some(proxies_raw) = lookup_non_empty(&lookup, "CP_TRUSTED_PROXIES") {
            cfg.trusted_proxies = parse_trusted_proxies(&proxies_raw)?;
        }

        if let Some(db_url_file) = lookup_non_empty(&lookup, "CP_DATABASE_URL_FILE") {
            let content = std::fs::read_to_string(&db_url_file).map_err(|e| {
                ConfigError::new(
                    "CP_DATABASE_URL_FILE",
                    format!("failed to read '{db_url_file}': {e}"),
                )
            })?;
            let trimmed = content.trim().to_string();
            if trimmed.is_empty() {
                return Err(ConfigError::new(
                    "CP_DATABASE_URL_FILE",
                    "database URL file is empty",
                ));
            }
            cfg.database_url = Some(trimmed);
        } else if let Some(db_url) = lookup_non_empty(&lookup, "CP_DATABASE_URL")
            .or_else(|| lookup_non_empty(&lookup, "DATABASE_URL"))
        {
            cfg.database_url = Some(db_url);
        } else if let Some(db_host) = lookup_non_empty(&lookup, "CP_DB_HOST") {
            let db_port: u16 = match lookup_non_empty(&lookup, "CP_DB_PORT") {
                Some(p) => parse_num("CP_DB_PORT", &p)?,
                None => 5432,
            };
            let db_name =
                lookup_non_empty(&lookup, "CP_DB_NAME").unwrap_or_else(|| "cloudpilot".to_string());
            let db_user =
                lookup_non_empty(&lookup, "CP_DB_USER").unwrap_or_else(|| "cloudpilot".to_string());
            let db_password =
                if let Some(pw_file) = lookup_non_empty(&lookup, "CP_DB_PASSWORD_FILE") {
                    let content = std::fs::read_to_string(&pw_file).map_err(|e| {
                        ConfigError::new(
                            "CP_DB_PASSWORD_FILE",
                            format!("failed to read '{pw_file}': {e}"),
                        )
                    })?;
                    let trimmed = content.trim_end_matches(['\r', '\n']).to_string();
                    if trimmed.is_empty() {
                        return Err(ConfigError::new(
                            "CP_DB_PASSWORD_FILE",
                            "database password file is empty",
                        ));
                    }
                    Some(trimmed)
                } else {
                    lookup_non_empty(&lookup, "CP_DB_PASSWORD")
                };

            let host_fmt = if db_host.contains(':') && !db_host.starts_with('[') {
                format!("[{db_host}]")
            } else {
                db_host
            };
            let mut url = Url::parse(&format!("postgres://{host_fmt}:{db_port}/{db_name}"))
                .map_err(|e| {
                    ConfigError::new("CP_DB_HOST", format!("invalid database host/name: {e}"))
                })?;
            url.set_username(&db_user)
                .map_err(|()| ConfigError::new("CP_DB_USER", "invalid database username"))?;
            if let Some(pw) = db_password {
                url.set_password(Some(&pw)).map_err(|()| {
                    ConfigError::new("CP_DB_PASSWORD", "invalid database password")
                })?;
            }
            cfg.database_url = Some(url.to_string());
        }

        if cfg.database_url.is_some() {
            cfg.require_db_for_readiness = true;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_REQUIRE_DB_FOR_READINESS") {
            cfg.require_db_for_readiness = parse_bool("CP_REQUIRE_DB_FOR_READINESS", &v)?;
        }

        if let Some(v) = lookup_non_empty(&lookup, "CP_DB_MAX_CONNECTIONS") {
            cfg.db_max_connections = parse_num("CP_DB_MAX_CONNECTIONS", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_DB_MIN_CONNECTIONS") {
            cfg.db_min_connections = parse_num("CP_DB_MIN_CONNECTIONS", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_DB_ACQUIRE_TIMEOUT_MS") {
            cfg.db_acquire_timeout =
                Duration::from_millis(parse_num("CP_DB_ACQUIRE_TIMEOUT_MS", &v)?);
        } else if let Some(v) = lookup_non_empty(&lookup, "CP_DB_ACQUIRE_TIMEOUT_SECS") {
            cfg.db_acquire_timeout =
                Duration::from_secs(parse_num("CP_DB_ACQUIRE_TIMEOUT_SECS", &v)?);
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_DB_IDLE_TIMEOUT_SECS") {
            cfg.db_idle_timeout = Duration::from_secs(parse_num("CP_DB_IDLE_TIMEOUT_SECS", &v)?);
        }

        if let Some(dir) = lookup_non_empty(&lookup, "CP_STATIC_WEB_DIR")
            .or_else(|| lookup_non_empty(&lookup, "CP_STATIC_DIR"))
        {
            cfg.static_web_dir = Some(PathBuf::from(dir));
        }

        if let Some(v) = lookup_non_empty(&lookup, "CP_REQUEST_TIMEOUT_MS") {
            cfg.request_timeout = Duration::from_millis(parse_num("CP_REQUEST_TIMEOUT_MS", &v)?);
        } else if let Some(v) = lookup_non_empty(&lookup, "CP_REQUEST_TIMEOUT_SECS") {
            cfg.request_timeout = Duration::from_secs(parse_num("CP_REQUEST_TIMEOUT_SECS", &v)?);
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_HTTP_CONNECT_TIMEOUT_MS") {
            cfg.http_client_connect_timeout =
                Duration::from_millis(parse_num("CP_HTTP_CONNECT_TIMEOUT_MS", &v)?);
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_HTTP_REQUEST_TIMEOUT_MS") {
            cfg.http_client_request_timeout =
                Duration::from_millis(parse_num("CP_HTTP_REQUEST_TIMEOUT_MS", &v)?);
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_HTTP_POOL_IDLE_TIMEOUT_SECS") {
            cfg.http_client_pool_idle_timeout =
                Duration::from_secs(parse_num("CP_HTTP_POOL_IDLE_TIMEOUT_SECS", &v)?);
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_HTTP_POOL_MAX_IDLE_PER_HOST") {
            cfg.http_client_pool_max_idle_per_host =
                parse_num("CP_HTTP_POOL_MAX_IDLE_PER_HOST", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_MAX_CONCURRENT_REQUESTS") {
            cfg.max_concurrent_requests = parse_num("CP_MAX_CONCURRENT_REQUESTS", &v)?;
        }

        if let Some(v) = lookup_non_empty(&lookup, "CP_BUDGET_INTERACTIVE") {
            cfg.budgets.interactive_limit = parse_num("CP_BUDGET_INTERACTIVE", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_BUDGET_BACKGROUND") {
            cfg.budgets.background_collection_limit = parse_num("CP_BUDGET_BACKGROUND", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_BUDGET_PROTECTION_RESERVE") {
            cfg.budgets.protection_priority_limit = parse_num("CP_BUDGET_PROTECTION_RESERVE", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_BUDGET_PER_ACCOUNT") {
            cfg.budgets.per_account_limit = parse_num("CP_BUDGET_PER_ACCOUNT", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_BUDGET_PER_ACCOUNT_REGION") {
            cfg.budgets.per_account_region_limit = parse_num("CP_BUDGET_PER_ACCOUNT_REGION", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_BUDGET_MAX_WAITERS") {
            cfg.budgets.max_waiters_per_lane = parse_num("CP_BUDGET_MAX_WAITERS", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_BUDGET_ACQUIRE_TIMEOUT_MS") {
            cfg.budgets.acquire_timeout =
                Duration::from_millis(parse_num("CP_BUDGET_ACQUIRE_TIMEOUT_MS", &v)?);
        }

        if let Some(v) = lookup_non_empty(&lookup, "CP_SHUTDOWN_GRACE_MS") {
            cfg.shutdown_grace = Duration::from_millis(parse_num("CP_SHUTDOWN_GRACE_MS", &v)?);
        } else if let Some(v) = lookup_non_empty(&lookup, "CP_SHUTDOWN_GRACE_SECS") {
            cfg.shutdown_grace = Duration::from_secs(parse_num("CP_SHUTDOWN_GRACE_SECS", &v)?);
        }

        if let Some(v) = lookup_non_empty(&lookup, "CP_BOOTSTRAPPED") {
            cfg.bootstrapped = parse_bool("CP_BOOTSTRAPPED", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_MAINTENANCE_MODE") {
            cfg.maintenance_mode = parse_bool("CP_MAINTENANCE_MODE", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_DNS_ENABLED") {
            cfg.dns_enabled = parse_bool("CP_DNS_ENABLED", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_NOTIFICATIONS_ENABLED") {
            cfg.notifications_enabled = parse_bool("CP_NOTIFICATIONS_ENABLED", &v)?;
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_PUBLIC_BASE_URL")
            .or_else(|| lookup_non_empty(&lookup, "CP_PUBLIC_ORIGIN"))
        {
            cfg.public_base_url = Some(v);
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_SECRETS_DIR") {
            cfg.secrets_dir = PathBuf::from(v);
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_SYSTEM_DATABASE_URL") {
            cfg.system_database_url = Some(v);
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_SCANNER_DATABASE_URL") {
            cfg.scanner_database_url = Some(v);
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_BACKUP_DIR") {
            cfg.backup_dir = PathBuf::from(v);
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_BACKUP_KEY_FILE") {
            cfg.backup_key_file = Some(PathBuf::from(v));
        }
        if let Some(v) = lookup_non_empty(&lookup, "CP_COOKIE_SECURE") {
            cfg.cookie_secure = Some(parse_bool("CP_COOKIE_SECURE", &v)?);
        }

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_concurrent_requests == 0 {
            return Err(ConfigError::new(
                "max_concurrent_requests",
                "must be greater than 0",
            ));
        }
        if self.db_max_connections == 0 {
            return Err(ConfigError::new(
                "db_max_connections",
                "must be greater than 0",
            ));
        }
        if self.db_min_connections > self.db_max_connections {
            return Err(ConfigError::new(
                "db_min_connections",
                "cannot exceed db_max_connections",
            ));
        }
        if self.db_acquire_timeout.is_zero() {
            return Err(ConfigError::new(
                "db_acquire_timeout",
                "must be greater than zero",
            ));
        }
        if self.db_idle_timeout.is_zero() {
            return Err(ConfigError::new(
                "db_idle_timeout",
                "must be greater than zero",
            ));
        }
        if self.request_timeout.is_zero() {
            return Err(ConfigError::new(
                "request_timeout",
                "must be greater than zero",
            ));
        }
        if self.http_client_connect_timeout.is_zero() {
            return Err(ConfigError::new(
                "http_client_connect_timeout",
                "must be greater than zero",
            ));
        }
        if self.http_client_request_timeout.is_zero() {
            return Err(ConfigError::new(
                "http_client_request_timeout",
                "must be greater than zero",
            ));
        }
        if self.http_client_pool_idle_timeout.is_zero() {
            return Err(ConfigError::new(
                "http_client_pool_idle_timeout",
                "must be greater than zero",
            ));
        }
        if self.http_client_pool_max_idle_per_host == 0 {
            return Err(ConfigError::new(
                "http_client_pool_max_idle_per_host",
                "must be greater than 0",
            ));
        }
        if self.shutdown_grace.is_zero() {
            return Err(ConfigError::new(
                "shutdown_grace",
                "must be greater than zero",
            ));
        }
        self.budgets.validate()?;

        if let Some(ref db_url) = self.database_url {
            let parsed = Url::parse(db_url).map_err(|e| {
                ConfigError::new("database_url", format!("invalid database URL: {e}"))
            })?;
            if !matches!(parsed.scheme(), "postgres" | "postgresql") {
                return Err(ConfigError::new(
                    "database_url",
                    "database URL scheme must be postgres or postgresql",
                ));
            }
            if parsed.host_str().is_none() {
                return Err(ConfigError::new(
                    "database_url",
                    "database URL must include a host",
                ));
            }
        } else if self.require_db_for_readiness {
            return Err(ConfigError::new(
                "database_url",
                "database_url must be provided when require_db_for_readiness is true",
            ));
        }

        if let Some(ref base_url) = self.public_base_url {
            let parsed = Url::parse(base_url).map_err(|e| {
                ConfigError::new("public_base_url", format!("invalid public base URL: {e}"))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(ConfigError::new(
                    "public_base_url",
                    "must be an http or https URL with a host",
                ));
            }
        }

        if let Some(ref dir) = self.static_web_dir {
            validate_static_dir(dir)?;
        }

        Ok(())
    }

    #[must_use]
    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|net| net.contains(&ip))
    }

    /// Resolve effective client IP from forwarded headers ONLY if `peer_ip` is in `trusted_proxies`.
    #[must_use]
    pub fn resolve_client_ip(&self, peer_ip: IpAddr, headers: &HeaderMap) -> IpAddr {
        if !self.is_trusted_proxy(peer_ip) {
            return peer_ip;
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let hops: Vec<IpAddr> = xff
                .split(',')
                .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                .collect();
            for hop in hops.into_iter().rev() {
                if !self.is_trusted_proxy(hop) {
                    return hop;
                }
            }
        }
        if let Some(xri) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return xri;
        }
        peer_ip
    }

    #[must_use]
    pub fn effective_cookie_secure(&self) -> bool {
        if let Some(explicit) = self.cookie_secure {
            return explicit;
        }
        !matches!(
            self.public_base_url.as_deref(),
            Some(url) if url.starts_with("http://")
        )
    }

    #[must_use]
    pub fn to_db_pool_config(&self) -> Option<DbPoolConfig> {
        self.database_url.as_ref().map(|url| DbPoolConfig {
            database_url: url.clone(),
            max_connections: self.db_max_connections,
            min_connections: self.db_min_connections,
            acquire_timeout: self.db_acquire_timeout,
            idle_timeout: self.db_idle_timeout,
            ..DbPoolConfig::default()
        })
    }

    #[must_use]
    pub fn redacted_database_url(&self) -> Option<String> {
        self.database_url.as_deref().map(redact_url_password)
    }
}

fn validate_static_dir(dir: &Path) -> Result<(), ConfigError> {
    if dir.as_os_str().is_empty() {
        return Err(ConfigError::new(
            "static_web_dir",
            "static web directory path cannot be empty",
        ));
    }
    if !dir.is_dir() {
        return Err(ConfigError::new(
            "static_web_dir",
            format!(
                "static web directory '{}' does not exist or is not a directory",
                dir.display()
            ),
        ));
    }
    Ok(())
}

fn redact_url_password(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut parsed) => {
            if parsed.password().is_some() {
                let _ = parsed.set_password(Some("***"));
            }
            parsed.to_string()
        }
        Err(_) => "<redacted>".to_string(),
    }
}

fn lookup_non_empty<F>(lookup: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(key).and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn parse_num<T>(field: &str, raw: &str) -> Result<T, ConfigError>
where
    T: std::str::FromStr,
    <T as std::str::FromStr>::Err: fmt::Display,
{
    raw.parse::<T>()
        .map_err(|e| ConfigError::new(field, format!("invalid numeric value '{raw}': {e}")))
}

fn parse_bool(field: &str, raw: &str) -> Result<bool, ConfigError> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(ConfigError::new(
            field,
            format!("invalid boolean value '{raw}'"),
        )),
    }
}

fn parse_trusted_proxies(raw: &str) -> Result<Vec<IpNet>, ConfigError> {
    let mut out = Vec::new();
    for token in raw.split(',') {
        let item = token.trim();
        if item.is_empty() {
            return Err(ConfigError::new(
                "CP_TRUSTED_PROXIES",
                "empty proxy entry in comma-separated list",
            ));
        }
        if let Ok(net) = item.parse::<IpNet>() {
            out.push(net);
        } else if let Ok(ip) = item.parse::<IpAddr>() {
            out.push(IpNet::from(ip));
        } else {
            return Err(ConfigError::new(
                "CP_TRUSTED_PROXIES",
                format!("invalid IP or CIDR '{item}'"),
            ));
        }
    }
    Ok(out)
}
