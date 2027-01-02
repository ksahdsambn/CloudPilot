use super::budgets::ConcurrencyBudgets;
use super::config::RuntimeConfig;
use super::http_client::{build_shared_http_client, HttpClientConfig};
use super::metrics::{MetricsSnapshotContext, RuntimeMetrics};
use axum::{
    body::Body,
    extract::{Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use cp_core::{
    AccountId, ApiTokenId, AuthIdentityType, AuthPrincipal, AwsAccountId, Clock, CloudCallContext,
    CoreError, CoreResult, CredentialId, CredentialStatus, DnsProvider, DnsProviderKind,
    EgressPurpose, EgressValidator, ErrorCode, ErrorResponse, LightsailBlueprintInfo,
    LightsailBundleInfo, LightsailClient, LightsailInstanceInfo, LightsailOperationInfo,
    LightsailRegionInfo, RequestId, Role, Route53Client, SecretCipher, ServiceQuotaItem,
    ServiceQuotasClient, UserId, UserStatus, ValidatedEgressTarget,
};
use cp_db::db::{
    connect_pool_with_hygiene, run_migrations, verify_migrations_applied, DbPoolConfig, DbPools,
    DbRole,
};
use cp_db::repos::{
    c01::C01Repo, c02::C02Repo, c03::C03Repo, c04::C04Repo, c05::C05Repo, c06::C06Repo,
    c07::C07Repo, c08::C08Repo, c09::C09Repo, c09::ReconcileJobRow, c11::C11Repo, d01::D01Repo,
    d02::D02Repo, d03::D03Repo, d03::DestructionDependentDnsBinding, d04::D04Repo, d05::D05Repo,
    d06::D06Repo, d07::D07Repo, d08::D08Repo, d09::D09Repo, d10::D10Repo, d16::D16Repo,
    d22::D22Repo, d22::UpsertCreditBalanceInput, d28::D28Repo, d29::D29Repo, d30::D30Repo,
    d31::D31Repo, d32::D32Repo, d33::D33Repo, d34::D34Repo,
};
use cp_domain::access::AccessService;
use cp_domain::authz::{C02AuthzService, RevocationBroadcaster};
use cp_domain::compute::{
    actions::ComputeActionsService,
    create::ComputeCreateService,
    destroy::{ComputeDestroyService, DnsWithdrawalHook},
    network::{ComputeNetworkService, DiskMutationClient},
    rotate::IpRotationService,
    snapshots::SnapshotService,
};
use cp_domain::identity::{CookieSameSite, IdentityConfig, IdentityService};
use cp_domain::metering::{collect::TrafficCollector, ledger::TrafficLedgerService};
use cp_domain::orchestration::{
    events::{
        build_live_channel_registry, load_policy_egress_validator_with,
        register_live_channel_factories, EventOrchestrationService, SseEventPublisher,
    },
    lifecycle::{
        CostSyncTickSummary, LifecycleCostSyncHook, LifecycleOrchestrator, LifecycleTickOptions,
    },
    ownership::OwnershipOrchestrationService,
};
use cp_domain::policies::{
    destruction::{
        system_scheduler_principal, D16PreNoticeDispatcher, DestructionCountdownService,
    },
    traffic::TrafficPolicyService,
};
use cp_http::common::async_trait;
use cp_http::common::AppState;
use cp_http::routes::{
    build_router,
    c01::C01HttpState,
    c02::C02HttpDeps,
    c03::QuotaHttpDeps,
    c04::{AccountDeleteHook, C04Service, ProbeClientsProvider, ResolvedCloudCredential},
    c05::{sync_and_reconcile_account, AccountSyncDispatcher, C05RouteState},
    c06::C06HttpService,
    c07::C07HttpContext,
    c09::C09HttpServices,
    c11::{C11Authenticator, C11HttpState},
    c12::C12CommandDeps,
    c13::SseBroadcastHub,
    d01::D01HttpDeps,
    d02::D02HttpService,
    d03::D03HttpDeps,
    d04::D04HttpDeps,
    d05::D05RouteState,
    d07::D07HttpState,
    d08::D08HttpServices,
    d09::D09HttpDeps,
    d10::D10HttpDeps,
    d11::build_cloudflare_provider_from_config,
    d13::validate_alidns_credentials,
    d14::build_dnspod_provider,
    d15::validate_custom_webhook_provider_config,
    d16::D16HttpDeps,
    d22::{CostClientsResolver, D22HttpServices},
    d28::D28HttpServices,
    d29::D29HttpServices,
    d30::D30HttpDeps,
    d31::D31HttpDeps,
    d32::D32HttpDeps,
    d33::D33HttpDeps,
    d34::D34HttpServices,
};
use cp_jobs::commands::{PgCommandBus, PreflightJobExecutor};
use cp_jobs::jobs::{
    reconcile_job_read_only_with_started, ExecutorOutcome, JobExecutionContext, JobExecutor,
    JobWorker, LeaseReaper, PgJobQueue, ReconcileOutcome, RetryPolicy,
};
use cp_jobs::operations::{
    load_backup_key_from_secrets_dir, load_backup_key_ring, CloudReconcileProbe,
    ReconcileProbeOutcome,
};
use cp_providers::aws::credentials::{
    build_sdk_config_from_credentials, read_only_retry_config, read_only_timeout_config,
    sdk::sha256_token_bytes, StsClientFactory, SystemClock as ProviderSystemClock,
};
use cp_providers::aws::inventory::{
    AwsSdkInventoryProvider, CompanionInventorySource, DiscoveredDisk, DiscoveredKeyPair,
    DiscoveredSnapshot, DiscoveredStaticIp, InventorySyncConfig, LightsailInventoryProvider,
    SyncTriggerKind,
};
use cp_providers::aws::{AwsLightsailClient, AwsSdkCredentialSource, ResolvedAwsSdkCredentials};
use cp_providers::cost::{evaluate_credit_alerts, sync_account_cost_and_credits};
use cp_providers::dns::{
    alidns::AlidnsDnsProvider,
    core::{
        DnsProviderFactory, DnsProviderRegistry, DnsRetryPolicy, ManagedRecordExpectation,
        WithdrawBindingRequest,
    },
    route53::Route53DnsProvider,
    webhook::WebhookDnsProvider,
};
use cp_providers::egress::{PolicyEgressValidator, StandardEgressValidator};
use cp_providers::secrets::{AesGcmSecretCipher, KeyFilePolicy, MasterKeyRing};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Notify, Semaphore};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeError {
    ShuttingDown,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShuttingDown => {
                write!(f, "runtime is shutting down and no longer accepting tasks")
            }
        }
    }
}

impl std::error::Error for RuntimeError {}

impl From<RuntimeError> for CoreError {
    fn from(err: RuntimeError) -> Self {
        CoreError::new(ErrorCode::MaintenanceMode, err.to_string())
    }
}

#[derive(Debug, Default)]
pub struct InFlightTracker {
    count: AtomicUsize,
    notify: Notify,
}

impl InFlightTracker {
    #[must_use]
    pub fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    pub fn enter(self: &Arc<Self>) -> TaskGuard {
        self.count.fetch_add(1, Ordering::SeqCst);
        TaskGuard {
            tracker: Arc::clone(self),
        }
    }

    pub async fn wait_until_zero(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.count.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Debug)]
pub struct TaskGuard {
    tracker: Arc<InFlightTracker>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if self.tracker.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.tracker.notify.notify_waiters();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ShutdownReport {
    pub drained_cleanly: bool,
    pub remaining_tasks: usize,
    pub elapsed: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbHealthState {
    Ok,
    NotConfigured,
    Unavailable,
}

impl DbHealthState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NotConfigured => "not_configured",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HealthStatus {
    pub status: String,
    pub bootstrapped: bool,
    pub checks: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
pub struct RuntimeProviders {
    pub sts_factory: Option<Arc<dyn StsClientFactory>>,
    pub probe_provider: Option<Arc<dyn ProbeClientsProvider>>,
    pub lightsail_client: Option<Arc<dyn LightsailClient>>,
    pub service_quotas_client: Option<Arc<dyn ServiceQuotasClient>>,
    pub companion_source: Option<Arc<dyn CompanionInventorySource>>,
    pub clock: Option<Arc<dyn Clock>>,
    pub cipher: Option<Arc<dyn SecretCipher>>,
    pub backup_key_ring: Option<MasterKeyRing>,
    pub target_restore_database_url: Option<String>,
}

#[derive(Clone, Default)]
pub struct RuntimeExtendedProviders {
    pub base: RuntimeProviders,
    pub route53_client: Option<Arc<dyn Route53Client>>,
    pub cost_clients_resolver: Option<Arc<dyn CostClientsResolver>>,
    pub dns_registry: Option<Arc<dyn DnsProviderRegistry>>,
    pub dns_factories: HashMap<DnsProviderKind, Arc<dyn DnsProviderFactory>>,
    pub allow_test_loopback_http: bool,
}

impl From<RuntimeProviders> for RuntimeExtendedProviders {
    fn from(base: RuntimeProviders) -> Self {
        Self {
            base,
            ..Self::default()
        }
    }
}

pub struct RuntimeServices {
    pub app_pool: PgPool,
    pub system_pool: PgPool,
    pub scanner_pool: PgPool,
    pub c01_state: Arc<C01HttpState>,
    pub c02_deps: C02HttpDeps,
    pub c03_deps: QuotaHttpDeps,
    pub c04_service: Arc<C04Service>,
    pub c05_state: Arc<C05RouteState>,
    pub c06_service: Arc<C06HttpService>,
    pub c07_ctx: Arc<C07HttpContext>,
    pub c08_repo: Arc<C08Repo>,
    pub c09_services: Arc<C09HttpServices>,
    pub c11_state: Arc<C11HttpState>,
    pub c12_deps: C12CommandDeps,
    pub sse_hub: Arc<SseBroadcastHub>,
    pub d01_deps: D01HttpDeps,
    pub d02_service: Arc<D02HttpService>,
    pub d03_deps: Arc<D03HttpDeps>,
    pub d04_deps: Arc<D04HttpDeps>,
    pub d05_state: Arc<D05RouteState>,
    pub d07_state: Arc<D07HttpState>,
    pub d08_services: Arc<D08HttpServices>,
    pub d09_deps: D09HttpDeps,
    pub d10_deps: D10HttpDeps,
    pub d16_deps: Arc<D16HttpDeps>,
    pub d22_services: Arc<D22HttpServices>,
    pub d28_services: Arc<D28HttpServices>,
    pub d29_services: Arc<D29HttpServices>,
    pub d30_deps: Arc<D30HttpDeps>,
    pub d31_deps: Arc<D31HttpDeps>,
    pub d32_deps: Arc<D32HttpDeps>,
    pub d33_deps: Arc<D33HttpDeps>,
    pub d34_services: Arc<D34HttpServices>,
    pub allow_test_loopback_http: bool,
    pub lifecycle_orchestrator: Arc<LifecycleOrchestrator>,
    pub lightsail_client: Arc<dyn LightsailClient>,
    pub job_queue: PgJobQueue,
    pub job_executor: Arc<dyn JobExecutor>,
}

pub struct AppRuntime {
    pub config: RuntimeConfig,
    pub budgets: Arc<ConcurrencyBudgets>,
    pub http_client: reqwest::Client,
    pub db_pool: Option<PgPool>,
    pub metrics: Arc<RuntimeMetrics>,
    pub started_at: DateTime<Utc>,
    start_instant: Instant,
    pub shutdown: CancellationToken,
    accepting_work: Arc<AtomicBool>,
    bootstrapped: Arc<AtomicBool>,
    maintenance_mode: Arc<AtomicBool>,
    in_flight_tasks: Arc<InFlightTracker>,
    request_gate: Arc<Semaphore>,
    pub egress_validator: Arc<dyn EgressValidator>,
    pub app_state: AppState,
    pub services: Option<Arc<RuntimeServices>>,
}

impl fmt::Debug for AppRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppRuntime")
            .field("config", &self.config)
            .field("has_db_pool", &self.db_pool.is_some())
            .field("started_at", &self.started_at)
            .field("accepting_work", &self.is_accepting_work())
            .field("bootstrapped", &self.is_bootstrapped())
            .field("maintenance_mode", &self.is_maintenance_mode())
            .field("in_flight_tasks", &self.in_flight_tasks.count())
            .finish()
    }
}

impl AppRuntime {
    async fn connect_role_pool(
        url_opt: Option<&str>,
        fallback: &PgPool,
        config: &RuntimeConfig,
        role: DbRole,
    ) -> anyhow::Result<PgPool> {
        let Some(url) = url_opt else {
            return Ok(fallback.clone());
        };
        let mut cfg = DbPoolConfig::new(url);
        cfg.max_connections = config.db_max_connections.clamp(2, 16);
        cfg.acquire_timeout = config.db_acquire_timeout;
        cfg.expected_role = Some(role);
        Ok(connect_pool_with_hygiene(&cfg).await?)
    }

    async fn ensure_migrations_applied(
        config: &RuntimeConfig,
        system_pool: &PgPool,
    ) -> anyhow::Result<()> {
        if verify_migrations_applied(system_pool).await.is_ok() {
            return Ok(());
        }
        tracing::info!(
            "database schema uninitialized or behind embedded migrations; running automatic migrations"
        );
        if let Ok(mig_url) = std::env::var("CP_MIGRATOR_DATABASE_URL") {
            let trimmed = mig_url.trim();
            if !trimmed.is_empty() {
                let mut mig_cfg = DbPoolConfig::new(trimmed);
                mig_cfg.max_connections = 2;
                mig_cfg.acquire_timeout = config.db_acquire_timeout;
                mig_cfg.expected_role = Some(DbRole::Migrator);
                let mig_pool = connect_pool_with_hygiene(&mig_cfg).await?;
                let res = run_migrations(&mig_pool).await;
                mig_pool.close().await;
                res?;
                return Ok(());
            }
        }
        run_migrations(system_pool).await?;
        Ok(())
    }

    pub async fn connect(
        config: RuntimeConfig,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        let Some(db_cfg) = config.to_db_pool_config() else {
            return Self::with_db_pool(config, None, shutdown);
        };
        let app_pool = connect_pool_with_hygiene(&db_cfg).await?;
        let system_pool = Self::connect_role_pool(
            config.system_database_url.as_deref(),
            &app_pool,
            &config,
            DbRole::System,
        )
        .await?;
        Self::ensure_migrations_applied(&config, &system_pool).await?;
        let scanner_pool = Self::connect_role_pool(
            config.scanner_database_url.as_deref(),
            &app_pool,
            &config,
            DbRole::Scanner,
        )
        .await?;
        Self::connect_with_pools_and_providers(
            config,
            app_pool,
            system_pool,
            scanner_pool,
            RuntimeProviders::default(),
            shutdown,
        )
        .await
    }

    pub async fn connect_with_retry(
        config: RuntimeConfig,
        shutdown: CancellationToken,
        max_wait: Duration,
    ) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        let Some(db_cfg) = config.to_db_pool_config() else {
            return Self::with_db_pool(config, None, shutdown);
        };
        let deadline = tokio::time::Instant::now() + max_wait;
        let mut backoff = Duration::from_millis(200);
        let app_pool = loop {
            match connect_pool_with_hygiene(&db_cfg).await {
                Ok(pool) => break pool,
                Err(err) => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline || shutdown.is_cancelled() {
                        return Err(anyhow::anyhow!(
                            "database connection failed after waiting: {err}"
                        ));
                    }
                    let sleep_for = backoff.min(deadline.saturating_duration_since(now));
                    tracing::warn!(
                        wait_ms = sleep_for.as_millis() as u64,
                        error = %err,
                        "database not ready yet, waiting before retry"
                    );
                    tokio::select! {
                        _ = shutdown.cancelled() => {
                            anyhow::bail!("cancelled while waiting for database");
                        }
                        _ = tokio::time::sleep(sleep_for) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                }
            }
        };
        let system_pool = Self::connect_role_pool(
            config.system_database_url.as_deref(),
            &app_pool,
            &config,
            DbRole::System,
        )
        .await?;
        Self::ensure_migrations_applied(&config, &system_pool).await?;
        let scanner_pool = Self::connect_role_pool(
            config.scanner_database_url.as_deref(),
            &app_pool,
            &config,
            DbRole::Scanner,
        )
        .await?;
        Self::connect_with_pools_and_providers(
            config,
            app_pool,
            system_pool,
            scanner_pool,
            RuntimeProviders::default(),
            shutdown,
        )
        .await
    }

    pub async fn connect_with_db_pools(
        config: RuntimeConfig,
        pools: &DbPools,
        providers: RuntimeProviders,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Arc<Self>> {
        Self::connect_with_pools_and_providers(
            config,
            pools.app.clone(),
            pools.system.clone(),
            pools.scanner.clone(),
            providers,
            shutdown,
        )
        .await
    }

    pub async fn connect_with_db_pools_extended(
        config: RuntimeConfig,
        pools: &DbPools,
        providers: RuntimeExtendedProviders,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Arc<Self>> {
        Self::connect_with_pools_and_extended_providers(
            config,
            pools.app.clone(),
            pools.system.clone(),
            pools.scanner.clone(),
            providers,
            shutdown,
        )
        .await
    }

    pub async fn connect_with_pools_and_providers(
        config: RuntimeConfig,
        app_pool: PgPool,
        system_pool: PgPool,
        scanner_pool: PgPool,
        providers: RuntimeProviders,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Arc<Self>> {
        Self::connect_with_pools_and_extended_providers(
            config,
            app_pool,
            system_pool,
            scanner_pool,
            RuntimeExtendedProviders::from(providers),
            shutdown,
        )
        .await
    }

    pub async fn connect_with_pools_and_extended_providers(
        config: RuntimeConfig,
        app_pool: PgPool,
        system_pool: PgPool,
        scanner_pool: PgPool,
        ext_providers: RuntimeExtendedProviders,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Arc<Self>> {
        let providers = ext_providers.base;
        config.validate()?;
        let http_client = build_shared_http_client(&HttpClientConfig::from(&config))?;
        let budgets = ConcurrencyBudgets::new(config.budgets.clone());
        let metrics = Arc::new(RuntimeMetrics::new());
        let request_gate = Arc::new(Semaphore::new(config.max_concurrent_requests));
        let accepting_work = Arc::new(AtomicBool::new(!shutdown.is_cancelled()));
        let bootstrapped = Arc::new(AtomicBool::new(config.bootstrapped));
        let maintenance_mode = Arc::new(AtomicBool::new(config.maintenance_mode));

        let clock: Arc<dyn Clock> = providers
            .clock
            .clone()
            .unwrap_or_else(|| Arc::new(ProviderSystemClock));

        let (cipher, csrf_hmac_key) = resolve_runtime_cipher_and_hmac(&config, providers.cipher)?;
        let backup_key_ring = resolve_runtime_backup_key_ring(&config, providers.backup_key_ring);

        let mut id_cfg = IdentityConfig {
            cookie_secure: config.effective_cookie_secure(),
            cookie_same_site: CookieSameSite::Lax,
            ..IdentityConfig::default()
        };
        if let Some(ref base_url) = config.public_base_url {
            if let Ok(parsed) = url::Url::parse(base_url) {
                if let Some(url::Host::Domain(host)) = parsed.host() {
                    id_cfg.webauthn_rp_id = host.to_string();
                    id_cfg.webauthn_rp_origin = base_url.trim_end_matches('/').to_string();
                }
            }
        }

        let c01_repo = C01Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let identity_service = Arc::new(
            IdentityService::new(c01_repo, Arc::clone(&cipher), Arc::clone(&clock), id_cfg)?
                .with_hmac_key(csrf_hmac_key.to_vec())?,
        );
        if let Ok(st) = identity_service.get_bootstrap_status().await {
            if st.bootstrapped {
                bootstrapped.store(true, Ordering::SeqCst);
            }
        }
        let c01_state = Arc::new(
            C01HttpState::new(Arc::clone(&identity_service))
                .with_bootstrapped_flag(Arc::clone(&bootstrapped)),
        );

        let c11_repo = C11Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let access_service = Arc::new(AccessService::new(c11_repo, Arc::clone(&clock)));
        let c11_state = Arc::new(C11HttpState::new(Arc::clone(&access_service)));
        let authenticator = Arc::new(
            C11Authenticator::new(Arc::clone(&access_service))
                .with_session_fallback(c01_state.authenticator()),
        );

        let mut allowed_origins = Vec::new();
        if let Some(ref base_url) = config.public_base_url {
            allowed_origins.push(base_url.trim_end_matches('/').to_string());
        }
        let app_state = AppState::default()
            .with_authenticator(authenticator)
            .with_allowed_origins(allowed_origins);

        let broadcaster = RevocationBroadcaster::new(128);
        let c02_repo = C02Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let c02_authz = C02AuthzService::new(c02_repo.clone(), broadcaster.clone());
        let c02_deps = C02HttpDeps::new(c02_repo.clone(), broadcaster.clone());
        let c03_repo = C03Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let c03_deps = QuotaHttpDeps::from_repo(c03_repo.clone());

        let mut c04_builder = C04Service::new(C04Repo::new(app_pool.clone()), Arc::clone(&cipher))
            .with_clock(Arc::clone(&clock))
            .with_delete_hook(Arc::new(RuntimeAccountDeleteHook {
                app_pool: app_pool.clone(),
            }));
        if let Some(ref sts_factory) = providers.sts_factory {
            c04_builder = c04_builder.with_sts_factory(Arc::clone(sts_factory));
        }
        if let Some(ref probe_provider) = providers.probe_provider {
            c04_builder = c04_builder.with_probe_provider(Arc::clone(probe_provider));
        }
        let c04_service = Arc::new(c04_builder);

        let aws_live_lightsail: Option<Arc<AwsLightsailClient>> =
            if providers.lightsail_client.is_none() {
                let cred_source: Arc<dyn AwsSdkCredentialSource> =
                    Arc::new(C04AwsCredentialSource {
                        c04_service: Arc::clone(&c04_service),
                    });
                Some(Arc::new(AwsLightsailClient::with_credential_source(
                    cred_source,
                    c04_service.default_region.clone(),
                )))
            } else {
                None
            };

        let lightsail_client: Arc<dyn LightsailClient> =
            providers.lightsail_client.clone().unwrap_or_else(|| {
                Arc::clone(
                    aws_live_lightsail
                        .as_ref()
                        .expect("live aws_live_lightsail built when provider absent"),
                ) as Arc<dyn LightsailClient>
            });
        let companion_source: Option<Arc<dyn CompanionInventorySource>> =
            providers.companion_source.clone().or_else(|| {
                aws_live_lightsail
                    .as_ref()
                    .map(|ls| Arc::clone(ls) as Arc<dyn CompanionInventorySource>)
            });

        let c05_repo = C05Repo::with_scanner_pool(app_pool.clone(), scanner_pool.clone());
        let sync_dispatcher = Arc::new(RuntimeAccountSyncDispatcher {
            c04_service: Arc::clone(&c04_service),
            c05_repo: c05_repo.clone(),
            system_pool: system_pool.clone(),
            lightsail_client: Some(Arc::clone(&lightsail_client)),
            service_quotas_client: providers.service_quotas_client.clone(),
            companion_source: companion_source.clone(),
            clock: Arc::clone(&clock),
        });
        let c05_state = Arc::new(
            C05RouteState::new(c05_repo).with_dispatcher(Arc::clone(&sync_dispatcher) as _),
        );

        let c06_repo = C06Repo::with_pools(app_pool.clone(), system_pool.clone());
        let c06_service = Arc::new(
            C06HttpService::new(c06_repo.clone()).with_lightsail(Arc::clone(&lightsail_client)),
        );
        let c07_ctx = Arc::new(C07HttpContext::from_repo(
            C07Repo::new(app_pool.clone()).with_system_pool(system_pool.clone()),
        ));
        let c08_repo = Arc::new(C08Repo::new(app_pool.clone()));

        let c09_repo = C09Repo::with_system_pool(app_pool.clone(), system_pool.clone())
            .with_initial_maintenance(config.maintenance_mode, None);
        let job_queue = PgJobQueue::new(c06_repo.clone());
        let reconcile_probe: Arc<dyn CloudReconcileProbe> =
            Arc::new(LightsailCloudReconcileProbe {
                queue: job_queue.clone(),
                lightsail: Arc::clone(&lightsail_client),
            });
        let mut c09_builder = C09HttpServices::new(c09_repo.clone(), config.backup_dir.clone())
            .with_reconcile_probe(reconcile_probe)
            .with_feature_flags(
                config.dns_enabled,
                config.notifications_enabled,
                bootstrapped.load(Ordering::SeqCst),
            );
        if let Some(ref db_url) = config.database_url {
            c09_builder = c09_builder.with_database_url(db_url.clone());
        }
        if let Some(ring) = backup_key_ring {
            c09_builder = c09_builder.with_backup_key_ring(ring);
        }
        if let Some(ref target_url) = providers.target_restore_database_url {
            c09_builder = c09_builder.with_target_restore_database_url(target_url.clone());
        }
        let c09_services = Arc::new(c09_builder);

        let bus = Arc::new(
            PgCommandBus::new(app_pool.clone(), system_pool.clone())
                .with_clock(Arc::clone(&clock))
                .with_c09_repo(c09_repo),
        );
        let c12_deps = C12CommandDeps::new(Arc::clone(&bus));
        let sse_hub = Arc::new(SseBroadcastHub::new(256));

        // D01: Instance creation & launch templates
        let d01_repo = D01Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let d01_service = Arc::new(
            ComputeCreateService::new(d01_repo.clone(), c02_repo.clone(), c03_repo)
                .with_lightsail(Arc::clone(&lightsail_client))
                .with_cipher(Arc::clone(&cipher))
                .with_clock(Arc::clone(&clock)),
        );
        let d01_worker_service = Arc::new(
            ComputeCreateService::new(
                d01_repo,
                c02_repo.clone(),
                C03Repo::new(system_pool.clone()).with_system_pool(system_pool.clone()),
            )
            .with_lightsail(Arc::clone(&lightsail_client))
            .with_cipher(Arc::clone(&cipher))
            .with_clock(Arc::clone(&clock)),
        );
        let d01_deps =
            D01HttpDeps::from_service(Arc::clone(&d01_service)).with_command_bus(Arc::clone(&bus));

        // D02: Power lifecycle, sync, unmonitor, metadata
        let d02_repo = D02Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let d02_actions = ComputeActionsService::new(
            d02_repo.clone(),
            c02_repo.clone(),
            Arc::clone(&lightsail_client),
            Arc::clone(&clock),
        );
        let d02_service = Arc::new(D02HttpService {
            repo: d02_repo.clone(),
            c06_repo: c06_repo.clone(),
            actions: d02_actions,
            bus: Arc::clone(&bus),
            c02_authz: c02_authz.clone(),
        });

        // D33: Event orchestration, outbox worker, 5-channel live registry, tenant-filtered SSE
        let d33_repo = D33Repo::with_pools(app_pool.clone(), system_pool.clone());
        let sse_publisher = Arc::new(SseEventPublisher::new(Arc::clone(&clock)));
        let allow_test_loopback_http = ext_providers.allow_test_loopback_http;
        let d33_validator = Arc::new(
            load_policy_egress_validator_with(&d33_repo, |v| {
                if allow_test_loopback_http {
                    v.with_test_loopback_allowed(true)
                        .with_test_http_allowed(true)
                } else {
                    v
                }
            })
            .await?,
        );
        let d33_registry = build_live_channel_registry(d33_validator, Arc::clone(&clock));
        let event_orchestrator = Arc::new(EventOrchestrationService::new(
            d33_repo.clone(),
            Arc::clone(&cipher),
            d33_registry,
            Arc::clone(&sse_publisher),
            Arc::clone(&clock),
        ));
        let d33_deps = Arc::new(D33HttpDeps::new(
            Arc::clone(&event_orchestrator),
            Arc::clone(&clock),
        ));
        let dynamic_egress: Arc<dyn EgressValidator> = Arc::new(RuntimeDynamicEgressValidator {
            d33_repo: d33_repo.clone(),
            allow_test_loopback_http,
        });

        // D10: DNS providers, zones, grants, bindings, orchestrator
        let mut dns_factories = build_default_dns_factories(
            d33_repo,
            Arc::clone(&clock),
            ext_providers.route53_client.clone(),
            allow_test_loopback_http,
        );
        for (kind, factory) in &ext_providers.dns_factories {
            dns_factories.insert(*kind, Arc::clone(factory));
        }

        let d10_repo = D10Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let mut d10_builder = D10HttpDeps::new(d10_repo.clone(), Arc::clone(&cipher))
            .with_clock(Arc::clone(&clock))
            .with_egress_validator(Arc::clone(&dynamic_egress));
        if let Some(ref custom_reg) = ext_providers.dns_registry {
            d10_builder = d10_builder.with_custom_registry(Arc::clone(custom_reg));
        }
        for factory in dns_factories.values() {
            d10_builder = d10_builder.with_factory(Arc::clone(factory));
        }
        let d10_deps = d10_builder;
        let d10_dns_withdrawal_hook: Arc<dyn DnsWithdrawalHook> =
            Arc::new(RuntimeD10DnsWithdrawalHook {
                d10_deps: d10_deps.clone(),
            });

        // D03: Safe destruction, tombstoning, dependent cleanup
        let d03_repo = D03Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let d03_service = Arc::new(
            ComputeDestroyService::new(
                d03_repo.clone(),
                c02_authz.clone(),
                Arc::clone(&access_service),
                Arc::clone(&lightsail_client),
                Arc::clone(&clock),
            )
            .with_dns_hook(Arc::clone(&d10_dns_withdrawal_hook)),
        );
        let d03_deps = Arc::new(D03HttpDeps::new(
            d03_repo.clone(),
            Arc::clone(&d03_service),
            Arc::clone(&bus),
            Arc::clone(&clock),
        ));

        // D04: SSH keys & instance access
        let d04_repo = D04Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let d04_deps = Arc::new(
            D04HttpDeps::new(d04_repo, Arc::clone(&bus), Arc::clone(&cipher))
                .with_lightsail(Arc::clone(&lightsail_client))
                .with_clock(Arc::clone(&clock)),
        );

        // D05: Static IPs, disks, firewalls
        let d05_repo = D05Repo::new(app_pool.clone());
        let mut d05_svc_builder = ComputeNetworkService::new(
            d05_repo,
            c02_repo.clone(),
            Arc::clone(&lightsail_client),
            Arc::clone(&clock),
        );
        if let Some(ref comp) = companion_source {
            d05_svc_builder = d05_svc_builder.with_companions(Arc::clone(comp));
        }
        if let Some(ref aws_ls) = aws_live_lightsail {
            let disk_client: Arc<dyn DiskMutationClient> =
                Arc::new(AwsLightsailDiskAdapter(Arc::clone(aws_ls)));
            d05_svc_builder = d05_svc_builder.with_disk_client(disk_client);
        }
        let d05_state = Arc::new(D05RouteState::new(
            Arc::new(d05_svc_builder),
            c02_authz.clone(),
        ));

        // D06: Snapshots & retention policies
        let d06_repo = D06Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let d06_snapshot_service = Arc::new(SnapshotService::new(
            d06_repo,
            Arc::clone(&lightsail_client),
            Arc::clone(&clock),
        ));

        // D07: 300s metering
        let d07_repo = D07Repo::with_scanner_pool(app_pool.clone(), scanner_pool.clone());
        let d07_collector = Arc::new(TrafficCollector::new(
            Arc::clone(&lightsail_client),
            d07_repo.clone(),
            Arc::clone(&clock),
        ));
        let d07_state = Arc::new(
            D07HttpState::new(d07_repo)
                .with_clock(Arc::clone(&clock))
                .with_authz(c02_authz.clone())
                .with_collector(Arc::clone(&d07_collector)),
        );

        // D08: Traffic shared-pool ledger
        let d08_repo =
            D08Repo::with_pools(app_pool.clone(), scanner_pool.clone(), system_pool.clone());
        let d08_ledger = Arc::new(TrafficLedgerService::new(d08_repo, Arc::clone(&clock)));
        let d08_services = Arc::new(
            D08HttpServices::new(Arc::clone(&d08_ledger)).with_authz(Arc::new(c02_authz.clone())),
        );

        // D09: Automation schedules
        let d09_repo = D09Repo::with_pools(app_pool.clone(), system_pool.clone());
        let d09_deps = D09HttpDeps::new(d09_repo.clone())
            .with_clock(Arc::clone(&clock))
            .with_command_bus(Arc::clone(&bus));

        // D16: Notifications & outbox (shares live 5-channel PolicyEgressValidator registry with D33)
        let d16_repo = D16Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
        let d16_deps = Arc::new(
            D16HttpDeps::new(d16_repo.clone(), Arc::clone(&cipher), csrf_hmac_key)
                .with_clock(Arc::clone(&clock))
                .with_registry(Arc::clone(event_orchestrator.worker().registry()))
                .with_egress_validator(dynamic_egress),
        );

        // D22: Cost Explorer, Credits, Budgets
        let d22_repo =
            D22Repo::with_pools(app_pool.clone(), scanner_pool.clone(), system_pool.clone());
        let mut d22_builder = D22HttpServices::new(d22_repo)
            .with_clock(Arc::clone(&clock))
            .with_c04_service(Arc::clone(&c04_service));
        if let Some(ref resolver) = ext_providers.cost_clients_resolver {
            d22_builder = d22_builder.with_clients_resolver(Arc::clone(resolver));
        }
        let d22_services = Arc::new(d22_builder);

        // D28: Traffic threshold policies & circuit breakers
        let d28_repo = D28Repo::with_pools(app_pool.clone(), system_pool.clone());
        let d28_policy = Arc::new(TrafficPolicyService::new(
            d28_repo.clone(),
            Arc::clone(&clock),
        ));
        let d28_services = Arc::new(D28HttpServices::new(
            Arc::clone(&d28_policy),
            Arc::new(c02_authz.clone()),
            Arc::clone(&bus),
        ));

        // D29: Dynamic IP rotation
        let d29_repo = D29Repo::with_pools(app_pool.clone(), system_pool.clone());
        let mut d29_builder = IpRotationService::new(
            d29_repo.clone(),
            c02_repo,
            Arc::clone(&lightsail_client),
            Arc::clone(&d10_deps.orchestrator),
            Arc::clone(&clock),
        )
        .with_d10_repo(d10_repo)
        .with_dns_factories(Arc::clone(&cipher), dns_factories);
        if let Some(ref custom_reg) = ext_providers.dns_registry {
            d29_builder = d29_builder.with_dns_registry(Arc::clone(custom_reg));
        }
        let d29_rotation = Arc::new(d29_builder);
        let d29_services = Arc::new(D29HttpServices::new(
            d29_repo,
            c06_repo,
            Arc::clone(&d29_rotation),
            Arc::new(c02_authz.clone()),
            Arc::clone(&bus),
        ));

        // D30: Destruction countdowns & maintenance locks
        let d30_repo = D30Repo::with_pools(app_pool.clone(), system_pool.clone());
        let d30_notice_dispatcher = Arc::new(D16PreNoticeDispatcher::new(
            d30_repo.clone(),
            d16_repo,
            Arc::clone(&d16_deps.registry),
            Arc::clone(&cipher),
        ));
        let d30_service = Arc::new(
            DestructionCountdownService::new(
                d30_repo,
                d03_repo,
                c02_authz,
                Arc::clone(&lightsail_client),
                Arc::clone(&clock),
            )
            .with_pre_notice_dispatcher(d30_notice_dispatcher)
            .with_compute_destroy(Arc::clone(&d03_service))
            .with_dns_hook(d10_dns_withdrawal_hook),
        );
        let d30_deps = Arc::new(D30HttpDeps::new(
            Arc::clone(&d30_service),
            Arc::clone(&bus),
            Arc::clone(&clock),
        ));

        // D32: End-to-end LifecycleOrchestrator
        let d32_repo = D32Repo::with_pools(app_pool.clone(), system_pool.clone());
        let cost_sync_hook: Arc<dyn LifecycleCostSyncHook> = Arc::new(RuntimeD22CostSyncHook {
            d22_services: Arc::clone(&d22_services),
        });
        let lifecycle_orchestrator = Arc::new(
            LifecycleOrchestrator::new(d32_repo, Arc::clone(&clock))
                .with_metering_collector(Arc::clone(&d07_collector))
                .with_ledger_service(Arc::clone(&d08_ledger))
                .with_traffic_policy(Arc::clone(&d28_policy))
                .with_ip_rotation(Arc::clone(&d29_rotation))
                .with_d09_repo(d09_repo)
                .with_snapshot_service(d06_snapshot_service)
                .with_destruction_service(d30_service)
                .with_cost_sync_hook(cost_sync_hook),
        );
        let d32_deps = Arc::new(D32HttpDeps::new(Arc::clone(&lifecycle_orchestrator)));

        // D31: Ownership transfer cascade & zero-leakage global search
        let d31_repo = D31Repo::with_pools(app_pool.clone(), system_pool.clone());
        let d31_service = Arc::new(
            OwnershipOrchestrationService::new(d31_repo, Arc::clone(&clock))
                .with_broadcaster(broadcaster),
        );
        let d31_deps = Arc::new(D31HttpDeps::new(
            d31_service,
            Arc::clone(&bus),
            Arc::clone(&clock),
        ));

        // D34: Role-scoped overview dashboard
        let d34_repo = D34Repo::new(app_pool.clone());
        let d34_services = Arc::new(D34HttpServices::from_repo(d34_repo, Arc::clone(&clock)));

        let preflight_executor = Some(Arc::new(
            PreflightJobExecutor::new(Arc::clone(&bus), Arc::clone(&lightsail_client))
                .with_d01_service(d01_worker_service)
                .with_d02_repo(d02_repo)
                .with_d03_service(d03_service)
                .with_d28_repo(d28_repo)
                .with_d29_service(d29_rotation),
        ));
        let job_executor: Arc<dyn JobExecutor> = Arc::new(RuntimeJobExecutor {
            sync_dispatcher,
            preflight_executor,
        });

        let services = Arc::new(RuntimeServices {
            app_pool: app_pool.clone(),
            system_pool,
            scanner_pool,
            c01_state,
            c02_deps,
            c03_deps,
            c04_service,
            c05_state,
            c06_service,
            c07_ctx,
            c08_repo,
            c09_services,
            c11_state,
            c12_deps,
            sse_hub,
            d01_deps,
            d02_service,
            d03_deps,
            d04_deps,
            d05_state,
            d07_state,
            d08_services,
            d09_deps,
            d10_deps,
            d16_deps,
            d22_services,
            d28_services,
            d29_services,
            d30_deps,
            d31_deps,
            d32_deps,
            d33_deps,
            d34_services,
            allow_test_loopback_http,
            lifecycle_orchestrator,
            lightsail_client,
            job_queue,
            job_executor,
        });

        Ok(Arc::new(Self {
            config,
            budgets,
            http_client,
            db_pool: Some(app_pool),
            metrics,
            started_at: Utc::now(),
            start_instant: Instant::now(),
            shutdown,
            accepting_work,
            bootstrapped,
            maintenance_mode,
            in_flight_tasks: Arc::new(InFlightTracker::default()),
            request_gate,
            egress_validator: Arc::new(StandardEgressValidator),
            app_state,
            services: Some(services),
        }))
    }

    pub fn new_without_db(
        config: RuntimeConfig,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Arc<Self>> {
        Self::with_db_pool(config, None, shutdown)
    }

    pub fn with_db_pool(
        config: RuntimeConfig,
        db_pool: Option<PgPool>,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        let http_client = build_shared_http_client(&HttpClientConfig::from(&config))?;
        let budgets = ConcurrencyBudgets::new(config.budgets.clone());
        let metrics = Arc::new(RuntimeMetrics::new());
        let request_gate = Arc::new(Semaphore::new(config.max_concurrent_requests));
        let accepting_work = Arc::new(AtomicBool::new(!shutdown.is_cancelled()));
        let bootstrapped = Arc::new(AtomicBool::new(config.bootstrapped));
        let maintenance_mode = Arc::new(AtomicBool::new(config.maintenance_mode));

        Ok(Arc::new(Self {
            config,
            budgets,
            http_client,
            db_pool,
            metrics,
            started_at: Utc::now(),
            start_instant: Instant::now(),
            shutdown,
            accepting_work,
            bootstrapped,
            maintenance_mode,
            in_flight_tasks: Arc::new(InFlightTracker::default()),
            request_gate,
            egress_validator: Arc::new(StandardEgressValidator),
            app_state: AppState::default(),
            services: None,
        }))
    }

    #[must_use]
    pub fn is_accepting_work(&self) -> bool {
        self.accepting_work.load(Ordering::SeqCst) && !self.shutdown.is_cancelled()
    }

    #[must_use]
    pub fn is_bootstrapped(&self) -> bool {
        self.bootstrapped.load(Ordering::SeqCst)
    }

    pub fn set_bootstrapped(&self, value: bool) {
        self.bootstrapped.store(value, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_maintenance_mode(&self) -> bool {
        self.maintenance_mode.load(Ordering::SeqCst)
    }

    pub fn set_maintenance_mode(&self, value: bool) {
        self.maintenance_mode.store(value, Ordering::SeqCst);
    }

    #[must_use]
    pub fn in_flight_task_count(&self) -> usize {
        self.in_flight_tasks.count()
    }

    #[must_use]
    pub fn uptime_seconds(&self) -> u64 {
        self.start_instant.elapsed().as_secs()
    }

    pub fn try_begin_task(&self) -> Result<TaskGuard, RuntimeError> {
        if !self.is_accepting_work() {
            return Err(RuntimeError::ShuttingDown);
        }
        let guard = self.in_flight_tasks.enter();
        if !self.is_accepting_work() {
            drop(guard);
            return Err(RuntimeError::ShuttingDown);
        }
        Ok(guard)
    }

    pub fn spawn_tracked_task<F>(&self, fut: F) -> Result<tokio::task::JoinHandle<()>, RuntimeError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let guard = self.try_begin_task()?;
        Ok(tokio::spawn(async move {
            let _guard = guard;
            fut.await;
        }))
    }

    pub fn begin_shutdown(&self) {
        self.accepting_work.store(false, Ordering::SeqCst);
        self.shutdown.cancel();
    }

    pub async fn drain_tasks(&self) -> ShutdownReport {
        self.drain_tasks_within(self.config.shutdown_grace, Instant::now())
            .await
    }

    pub async fn drain_tasks_within(&self, grace: Duration, started: Instant) -> ShutdownReport {
        self.accepting_work.store(false, Ordering::SeqCst);
        let drained_cleanly = if self.in_flight_tasks.count() == 0 {
            true
        } else if grace.is_zero() {
            false
        } else {
            tokio::time::timeout(grace, self.in_flight_tasks.wait_until_zero())
                .await
                .is_ok()
        };
        let remaining_tasks = self.in_flight_tasks.count();
        if let Some(ref pool) = self.db_pool {
            let _ = tokio::time::timeout(Duration::from_secs(2), pool.close()).await;
        }
        ShutdownReport {
            drained_cleanly,
            remaining_tasks,
            elapsed: started.elapsed(),
        }
    }

    pub async fn check_db_ready(&self) -> DbHealthState {
        let Some(ref pool) = self.db_pool else {
            return if self.config.require_db_for_readiness || self.config.database_url.is_some() {
                DbHealthState::Unavailable
            } else {
                DbHealthState::NotConfigured
            };
        };

        let started = Instant::now();
        let check = tokio::time::timeout(
            self.config.db_acquire_timeout,
            sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(pool),
        )
        .await;

        let ok = matches!(check, Ok(Ok(1)));
        self.metrics.record_db_health_check(started.elapsed(), ok);
        if ok {
            DbHealthState::Ok
        } else {
            DbHealthState::Unavailable
        }
    }

    #[must_use]
    pub fn metrics_context(&self) -> MetricsSnapshotContext {
        let (db_pool_size, db_pool_idle) = match self.db_pool {
            Some(ref pool) => (pool.size(), pool.num_idle() as u32),
            None => (0, 0),
        };
        MetricsSnapshotContext {
            bootstrapped: self.is_bootstrapped(),
            maintenance_mode: self.is_maintenance_mode(),
            uptime_seconds: self.uptime_seconds(),
            tasks_in_flight: self.in_flight_tasks.count(),
            db_pool_size,
            db_pool_idle,
            budgets: self.budgets.snapshot(),
        }
    }
}

pub fn build_runtime_router(runtime: Arc<AppRuntime>) -> Router {
    build_runtime_router_with(runtime, Router::new())
}

pub fn build_runtime_router_with(runtime: Arc<AppRuntime>, extra: Router) -> Router {
    let mut api_router = build_router(runtime.app_state.clone());
    if let Some(ref svc) = runtime.services {
        api_router = api_router
            .layer(Extension(Arc::clone(&svc.c01_state)))
            .layer(Extension(svc.c02_deps.clone()))
            .layer(Extension(svc.c03_deps.clone()))
            .layer(Extension(Arc::clone(&svc.c04_service)))
            .layer(Extension(Arc::clone(&svc.c05_state)))
            .layer(Extension(Arc::clone(&svc.c06_service)))
            .layer(Extension(Arc::clone(&svc.c07_ctx)))
            .layer(Extension(Arc::clone(&svc.c08_repo)))
            .layer(Extension(Arc::clone(&svc.c09_services)))
            .layer(Extension(Arc::clone(&svc.c11_state)))
            .layer(Extension(svc.c12_deps.clone()))
            .layer(Extension(Arc::clone(&svc.sse_hub)))
            .layer(Extension(svc.d01_deps.clone()))
            .layer(Extension(Arc::clone(&svc.d02_service)))
            .layer(Extension(Arc::clone(&svc.d03_deps)))
            .layer(Extension(Arc::clone(&svc.d04_deps)))
            .layer(Extension(Arc::clone(&svc.d05_state)))
            .layer(Extension(Arc::clone(&svc.d07_state)))
            .layer(Extension(Arc::clone(&svc.d08_services)))
            .layer(Extension(svc.d09_deps.clone()))
            .layer(Extension(svc.d10_deps.clone()))
            .layer(Extension(Arc::clone(&svc.d16_deps)))
            .layer(Extension(Arc::clone(&svc.d22_services)))
            .layer(Extension(Arc::clone(&svc.d28_services)))
            .layer(Extension(Arc::clone(&svc.d29_services)))
            .layer(Extension(Arc::clone(&svc.d30_deps)))
            .layer(Extension(Arc::clone(&svc.d31_deps)))
            .layer(Extension(Arc::clone(&svc.d32_deps)))
            .layer(Extension(Arc::clone(&svc.d33_deps)))
            .layer(Extension(Arc::clone(&svc.d34_services)))
            .layer(middleware::from_fn_with_state(
                Arc::clone(svc),
                runtime_hook_middleware,
            ));
    }

    let mut router = Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route("/metrics", get(metrics_handler))
        .with_state(Arc::clone(&runtime))
        .merge(api_router)
        .merge(extra);

    if let Some(ref static_dir) = runtime.config.static_web_dir {
        let static_root = static_dir.clone();
        router = router.fallback(move |req: Request| {
            let root = static_root.clone();
            async move { serve_static_asset(&root, req).await }
        });
    }

    router
        .layer(middleware::from_fn_with_state(
            Arc::clone(&runtime),
            bootstrap_gate_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            runtime,
            request_lifecycle_middleware,
        ))
}

async fn healthz_handler(State(runtime): State<Arc<AppRuntime>>) -> impl IntoResponse {
    let draining = !runtime.is_accepting_work();
    let mut checks = BTreeMap::new();
    checks.insert("process".to_string(), "ok".to_string());
    checks.insert(
        "shutdown".to_string(),
        if draining { "draining" } else { "active" }.to_string(),
    );
    checks.insert(
        "dns".to_string(),
        if runtime.config.dns_enabled {
            "enabled"
        } else {
            "disabled"
        }
        .to_string(),
    );
    checks.insert(
        "notifications".to_string(),
        if runtime.config.notifications_enabled {
            "enabled"
        } else {
            "disabled"
        }
        .to_string(),
    );

    let body = HealthStatus {
        status: if draining { "degraded" } else { "ok" }.to_string(),
        bootstrapped: runtime.is_bootstrapped(),
        checks,
    };
    (StatusCode::OK, Json(body))
}

async fn readyz_handler(State(runtime): State<Arc<AppRuntime>>) -> impl IntoResponse {
    let bootstrapped = runtime.is_bootstrapped();
    let mut checks = BTreeMap::new();
    checks.insert(
        "bootstrap".to_string(),
        if bootstrapped {
            "initialized"
        } else {
            "uninitialized"
        }
        .to_string(),
    );
    checks.insert(
        "mode".to_string(),
        if runtime.is_maintenance_mode() {
            "maintenance"
        } else if bootstrapped {
            "normal"
        } else {
            "uninitialized"
        }
        .to_string(),
    );
    checks.insert(
        "dns".to_string(),
        if runtime.config.dns_enabled {
            "enabled"
        } else {
            "disabled"
        }
        .to_string(),
    );
    checks.insert(
        "notifications".to_string(),
        if runtime.config.notifications_enabled {
            "enabled"
        } else {
            "disabled"
        }
        .to_string(),
    );

    if !runtime.is_accepting_work() {
        checks.insert("shutdown".to_string(), "draining".to_string());
        let body = HealthStatus {
            status: "unhealthy".to_string(),
            bootstrapped,
            checks,
        };
        return (StatusCode::SERVICE_UNAVAILABLE, Json(body));
    }
    checks.insert("shutdown".to_string(), "active".to_string());

    let db_state = runtime.check_db_ready().await;
    checks.insert("database".to_string(), db_state.as_str().to_string());
    if db_state == DbHealthState::Unavailable {
        let body = HealthStatus {
            status: "unhealthy".to_string(),
            bootstrapped,
            checks,
        };
        return (StatusCode::SERVICE_UNAVAILABLE, Json(body));
    }

    let body = HealthStatus {
        status: "ok".to_string(),
        bootstrapped,
        checks,
    };
    (StatusCode::OK, Json(body))
}

#[derive(Deserialize)]
struct MetricsQuery {
    format: Option<String>,
}

async fn metrics_handler(
    State(runtime): State<Arc<AppRuntime>>,
    Query(query): Query<MetricsQuery>,
    headers: HeaderMap,
) -> Response {
    let ctx = runtime.metrics_context();
    let wants_json = query.format.as_deref() == Some("json")
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|accept| accept.contains("application/json"));

    if wants_json {
        let val: Value = runtime.metrics.render_json(&ctx);
        (StatusCode::OK, Json(val)).into_response()
    } else {
        let body = runtime.metrics.render_prometheus(&ctx);
        (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response()
    }
}

async fn request_lifecycle_middleware(
    State(runtime): State<Arc<AppRuntime>>,
    mut req: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = req.method().clone();
    let req_id = extract_or_create_request_id(req.headers());
    req.extensions_mut().insert(req_id.clone());

    let Ok(_req_permit) = runtime.request_gate.clone().try_acquire_owned() else {
        let err = CoreError::new(
            ErrorCode::RateLimited,
            "server concurrent request limit reached",
        );
        let resp = error_json_response(StatusCode::TOO_MANY_REQUESTS, &err, &req_id);
        runtime
            .metrics
            .record_http_request(&method, resp.status(), started.elapsed());
        return resp;
    };

    let _task_guard = runtime.in_flight_tasks.enter();
    let _in_flight_guard = HttpInFlightGuard::enter(&runtime.metrics);

    let timeout_dur = runtime.config.request_timeout;
    let mut resp = match tokio::time::timeout(timeout_dur, next.run(req)).await {
        Ok(res) => res,
        Err(_) => {
            let err = CoreError::new(ErrorCode::ProviderTimeout, "HTTP request timed out");
            error_json_response(StatusCode::GATEWAY_TIMEOUT, &err, &req_id)
        }
    };

    if let Ok(hv) = HeaderValue::from_str(&req_id.0) {
        resp.headers_mut().insert("x-request-id", hv);
    }
    runtime
        .metrics
        .record_http_request(&method, resp.status(), started.elapsed());
    resp
}

struct HttpInFlightGuard<'a>(&'a RuntimeMetrics);

impl<'a> HttpInFlightGuard<'a> {
    fn enter(metrics: &'a RuntimeMetrics) -> Self {
        metrics.inc_http_in_flight();
        Self(metrics)
    }
}

impl Drop for HttpInFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.dec_http_in_flight();
    }
}

async fn bootstrap_gate_middleware(
    State(runtime): State<Arc<AppRuntime>>,
    req: Request,
    next: Next,
) -> Response {
    if runtime.is_bootstrapped() {
        return next.run(req).await;
    }

    let path = req.uri().path();
    let allowed = !path.starts_with("/api/")
        || path == "/api/v1/system/health/live"
        || path == "/api/v1/system/health/ready"
        || path == "/api/v1/auth/bootstrap"
        || path.starts_with("/api/v1/auth/bootstrap/");

    if allowed {
        next.run(req).await
    } else {
        let req_id = req
            .extensions()
            .get::<RequestId>()
            .cloned()
            .unwrap_or_default();
        let err = CoreError::new(
            ErrorCode::NotBootstrapped,
            "CloudPilot is not initialized yet; complete bootstrap first",
        );
        error_json_response(StatusCode::SERVICE_UNAVAILABLE, &err, &req_id)
    }
}

fn extract_or_create_request_id(headers: &HeaderMap) -> RequestId {
    if let Some(raw) = headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if !raw.is_empty()
            && raw.len() <= 64
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return RequestId(raw.to_string());
        }
    }
    RequestId::new()
}

fn error_json_response(status: StatusCode, err: &CoreError, req_id: &RequestId) -> Response {
    let body = ErrorResponse::from_core_error(err, req_id.to_string());
    let mut resp = (status, Json(body)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&req_id.0) {
        resp.headers_mut().insert("x-request-id", hv);
    }
    resp
}

async fn serve_static_asset(static_root: &Path, req: Request) -> Response {
    let req_id = req
        .extensions()
        .get::<RequestId>()
        .cloned()
        .unwrap_or_default();
    let path = req.uri().path();
    if path.starts_with("/api/") {
        let err = CoreError::new(ErrorCode::NotFound, "API endpoint not found");
        return error_json_response(StatusCode::NOT_FOUND, &err, &req_id);
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        let err = CoreError::new(ErrorCode::NotFound, "method not allowed for static asset");
        return error_json_response(StatusCode::METHOD_NOT_ALLOWED, &err, &req_id);
    }

    let trimmed = path.trim_start_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("%2e") || trimmed.contains('\\') {
        let err = CoreError::new(ErrorCode::Forbidden, "invalid static asset path");
        return error_json_response(StatusCode::FORBIDDEN, &err, &req_id);
    }
    let mut rel = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => rel.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                let err = CoreError::new(ErrorCode::Forbidden, "invalid static asset path");
                return error_json_response(StatusCode::FORBIDDEN, &err, &req_id);
            }
        }
    }

    let Ok(canon_root) = tokio::fs::canonicalize(static_root).await else {
        let err = CoreError::new(ErrorCode::NotFound, "static web directory unavailable");
        return error_json_response(StatusCode::NOT_FOUND, &err, &req_id);
    };

    let candidate = if rel.as_os_str().is_empty() {
        canon_root.join("index.html")
    } else {
        canon_root.join(&rel)
    };

    let target = match tokio::fs::canonicalize(&candidate).await {
        Ok(p) if p.starts_with(&canon_root) && p.is_file() => p,
        _ => {
            if rel.extension().is_none() {
                let fallback = canon_root.join("index.html");
                match tokio::fs::canonicalize(&fallback).await {
                    Ok(p) if p.starts_with(&canon_root) && p.is_file() => p,
                    _ => {
                        let err = CoreError::new(ErrorCode::NotFound, "static asset not found");
                        return error_json_response(StatusCode::NOT_FOUND, &err, &req_id);
                    }
                }
            } else {
                let err = CoreError::new(ErrorCode::NotFound, "static asset not found");
                return error_json_response(StatusCode::NOT_FOUND, &err, &req_id);
            }
        }
    };

    let content_type = content_type_for_path(&target);
    if *req.method() == Method::HEAD {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, content_type)],
            Body::empty(),
        )
            .into_response();
    }

    match tokio::fs::read(&target).await {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, content_type)],
            bytes,
        )
            .into_response(),
        Err(_) => {
            let err = CoreError::new(ErrorCode::NotFound, "failed to read static asset");
            error_json_response(StatusCode::NOT_FOUND, &err, &req_id)
        }
    }
}

fn content_type_for_path(path: &Path) -> &'static str {
    match path.extension().and_then(|s| s.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("wasm") => "application/wasm",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Spawn OS signal handlers (`SIGINT` and Unix `SIGTERM`) that trigger `shutdown.cancel()`.
pub fn install_signal_handlers(shutdown: CancellationToken) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut sigterm =
                signal(SignalKind::terminate()).expect("failed to register SIGTERM handler");
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("received SIGINT, initiating graceful shutdown");
                }
                _ = sigterm.recv() => {
                    tracing::info!("received SIGTERM, initiating graceful shutdown");
                }
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("received SIGINT, initiating graceful shutdown");
                }
            }
        }
        shutdown.cancel();
    });
}

pub async fn serve(cfg: RuntimeConfig, shutdown: CancellationToken) -> anyhow::Result<()> {
    let runtime = AppRuntime::connect(cfg, shutdown).await?;
    let report = serve_with_runtime(runtime).await?;
    if !report.drained_cleanly {
        tracing::warn!(
            remaining_tasks = report.remaining_tasks,
            elapsed_ms = report.elapsed.as_millis() as u64,
            "graceful shutdown grace period expired before all tasks drained"
        );
    }
    Ok(())
}

pub async fn serve_with_runtime(runtime: Arc<AppRuntime>) -> anyhow::Result<ShutdownReport> {
    let listener = TcpListener::bind(runtime.config.listen_addr).await?;
    serve_on_listener(listener, runtime, None).await
}

pub async fn serve_on_listener(
    listener: TcpListener,
    runtime: Arc<AppRuntime>,
    bound_tx: Option<oneshot::Sender<SocketAddr>>,
) -> anyhow::Result<ShutdownReport> {
    let bound_addr = listener.local_addr()?;
    if let Some(tx) = bound_tx {
        let _ = tx.send(bound_addr);
    }
    tracing::info!(addr = %bound_addr, "CloudPilot HTTP server listening");

    let app = build_runtime_router(Arc::clone(&runtime));
    if let Some(ref svc) = runtime.services {
        let worker = JobWorker::new(
            format!("cloudpilot-worker-{}", AccountId::new_v4().0),
            svc.job_queue.clone(),
            Arc::clone(&svc.job_executor),
        )
        .with_lightsail(Arc::clone(&svc.lightsail_client));
        let worker_shutdown = runtime.shutdown.clone();
        let _ = runtime.spawn_tracked_task(async move {
            let _ = worker.run_until_shutdown(worker_shutdown).await;
        });

        let reaper = LeaseReaper::new(svc.job_queue.clone());
        let reaper_shutdown = runtime.shutdown.clone();
        let _ = runtime.spawn_tracked_task(async move {
            let _ = reaper.run_until_shutdown(reaper_shutdown).await;
        });

        let orchestrator = Arc::clone(&svc.lifecycle_orchestrator);
        let orch_shutdown = runtime.shutdown.clone();
        let _ = runtime.spawn_tracked_task(async move {
            let tick_dur = Duration::from_secs(60);
            let mut ticker =
                tokio::time::interval_at(tokio::time::Instant::now() + tick_dur, tick_dur);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = orch_shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = orchestrator
                            .run_lifecycle_tick(LifecycleTickOptions::default())
                            .await
                        {
                            tracing::warn!(error = %err, "lifecycle orchestrator tick failed");
                        }
                    }
                }
            }
        });

        let event_orch = Arc::clone(&svc.d33_deps.service);
        let outbox_shutdown = runtime.shutdown.clone();
        let _ = runtime.spawn_tracked_task(async move {
            let tick_dur = Duration::from_secs(1);
            let mut ticker =
                tokio::time::interval_at(tokio::time::Instant::now() + tick_dur, tick_dur);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = outbox_shutdown.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(err) = event_orch.run_cycle(false, 50).await {
                            tracing::warn!(error = %err, "notification outbox worker cycle failed");
                        }
                    }
                }
            }
        });
    }

    let shutdown_signal = runtime.shutdown.clone();
    let accepting_work = Arc::clone(&runtime.accepting_work);
    let grace = runtime.config.shutdown_grace;

    let mut server_task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                shutdown_signal.cancelled().await;
                accepting_work.store(false, Ordering::SeqCst);
            })
            .await
    });

    tokio::select! {
        res = &mut server_task => {
            res??;
            let report = runtime.drain_tasks().await;
            Ok(report)
        }
        _ = runtime.shutdown.cancelled() => {
            let drain_start = Instant::now();
            runtime.accepting_work.store(false, Ordering::SeqCst);
            let remaining = match tokio::time::timeout(grace, &mut server_task).await {
                Ok(join_res) => {
                    join_res??;
                    grace.saturating_sub(drain_start.elapsed())
                }
                Err(_) => {
                    tracing::warn!(
                        grace_ms = grace.as_millis() as u64,
                        "HTTP server graceful drain exceeded shutdown_grace; aborting remaining connections"
                    );
                    server_task.abort();
                    Duration::ZERO
                }
            };
            let report = runtime.drain_tasks_within(remaining, drain_start).await;
            Ok(report)
        }
    }
}

#[allow(dead_code)]
fn _health_response_json(status: &HealthStatus) -> Value {
    json!(status)
}

fn resolve_runtime_cipher_and_hmac(
    config: &RuntimeConfig,
    injected_cipher: Option<Arc<dyn SecretCipher>>,
) -> anyhow::Result<(Arc<dyn SecretCipher>, [u8; 32])> {
    if let Some(cipher) = injected_cipher {
        let key_bytes = sha256_token_bytes(b"cloudpilot-injected-csrf-hmac-v1");
        let mut hmac_key = [0u8; 32];
        hmac_key.copy_from_slice(&key_bytes[..32]);
        return Ok((cipher, hmac_key));
    }

    let ring = if config.secrets_dir.join("master_key").exists() {
        MasterKeyRing::from_secrets_dir(&config.secrets_dir, None, KeyFilePolicy::strict())?
    } else {
        tracing::warn!(
            secrets_dir = %config.secrets_dir.display(),
            "master_key not found in secrets_dir; using ephemeral process master key"
        );
        let key = cp_providers::secrets::MasterKey::generate()?;
        MasterKeyRing::from_keys(1, vec![(1, key)])?
    };

    let active_ver = ring.active_version();
    let active_key = ring
        .get_key(active_ver)
        .ok_or_else(|| anyhow::anyhow!("missing active master key version {active_ver}"))?;
    let mut material = Vec::with_capacity(64);
    material.extend_from_slice(b"cloudpilot-csrf-hmac-v1:");
    material.extend_from_slice(active_key.as_bytes());
    let derived = sha256_token_bytes(&material);
    let mut hmac_key = [0u8; 32];
    hmac_key.copy_from_slice(&derived[..32]);

    let cipher: Arc<dyn SecretCipher> = Arc::new(AesGcmSecretCipher::new(ring)?);
    Ok((cipher, hmac_key))
}

fn resolve_runtime_backup_key_ring(
    config: &RuntimeConfig,
    injected: Option<MasterKeyRing>,
) -> Option<MasterKeyRing> {
    if injected.is_some() {
        return injected;
    }
    if let Some(ref key_file) = config.backup_key_file {
        if key_file.exists() {
            return load_backup_key_ring(key_file, 1, KeyFilePolicy::strict()).ok();
        }
    }
    if config.secrets_dir.join("backup_key").exists() {
        return load_backup_key_from_secrets_dir(&config.secrets_dir, KeyFilePolicy::strict()).ok();
    }
    None
}

struct DynTraitInventoryProvider {
    lightsail: Arc<dyn LightsailClient>,
    quotas: Arc<dyn ServiceQuotasClient>,
    companions: Option<Arc<dyn CompanionInventorySource>>,
}

#[async_trait]
impl LightsailInventoryProvider for DynTraitInventoryProvider {
    async fn discover_regions(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailRegionInfo>> {
        self.lightsail.get_regions(ctx).await
    }

    async fn get_instances_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailInstanceInfo>> {
        self.lightsail.get_instances(ctx).await
    }

    async fn get_instance_single(
        &self,
        ctx: &CloudCallContext,
        name: &str,
    ) -> CoreResult<Option<LightsailInstanceInfo>> {
        match self.lightsail.get_instance(ctx, name).await {
            Ok(opt) => Ok(opt),
            Err(err) if err.code == ErrorCode::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn get_static_ips_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredStaticIp>> {
        match &self.companions {
            Some(c) => c.get_static_ips(ctx).await,
            None => Ok(Vec::new()),
        }
    }

    async fn get_disks_all_pages(&self, ctx: &CloudCallContext) -> CoreResult<Vec<DiscoveredDisk>> {
        match &self.companions {
            Some(c) => c.get_disks(ctx).await,
            None => Ok(Vec::new()),
        }
    }

    async fn get_instance_snapshots_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredSnapshot>> {
        match &self.companions {
            Some(c) => c.get_instance_snapshots(ctx).await,
            None => Ok(Vec::new()),
        }
    }

    async fn get_key_pairs_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<DiscoveredKeyPair>> {
        match &self.companions {
            Some(c) => c.get_key_pairs(ctx).await,
            None => Ok(Vec::new()),
        }
    }

    async fn get_bundles_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBundleInfo>> {
        self.lightsail.get_bundles(ctx).await
    }

    async fn get_blueprints_all_pages(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<LightsailBlueprintInfo>> {
        self.lightsail.get_blueprints(ctx).await
    }

    async fn get_lightsail_quotas(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<Vec<ServiceQuotaItem>> {
        self.quotas.list_service_quotas(ctx, "lightsail").await
    }
}

struct RuntimeAccountSyncDispatcher {
    c04_service: Arc<C04Service>,
    c05_repo: C05Repo,
    system_pool: PgPool,
    lightsail_client: Option<Arc<dyn LightsailClient>>,
    service_quotas_client: Option<Arc<dyn ServiceQuotasClient>>,
    companion_source: Option<Arc<dyn CompanionInventorySource>>,
    clock: Arc<dyn Clock>,
}

impl RuntimeAccountSyncDispatcher {
    fn system_principal() -> AuthPrincipal {
        AuthPrincipal {
            user_id: UserId::new_v4(),
            external_id: UserId::new_v4().0,
            username: "system_sync".to_string(),
            role: Role::SuperAdmin,
            status: UserStatus::Active,
            token_version: 1,
            identity_type: AuthIdentityType::System,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: None,
        }
    }

    async fn run_sync(
        &self,
        account_id: AccountId,
        regions: Vec<String>,
        full_reconcile: bool,
        trigger: SyncTriggerKind,
    ) -> CoreResult<()> {
        let sys_principal = Self::system_principal();
        let summary = self
            .c04_service
            .repo
            .find_account_summary_by_id(&sys_principal, account_id)
            .await?
            .ok_or_else(|| CoreError::new(ErrorCode::NotFound, "cloud account not found"))?;
        let creds = self
            .c04_service
            .repo
            .list_credentials(&sys_principal, account_id)
            .await?;
        let active_cred = creds
            .into_iter()
            .find(|c| c.status == CredentialStatus::Active)
            .ok_or_else(|| {
                CoreError::new(
                    ErrorCode::ProviderAccessDenied,
                    "cloud account has no active credential binding",
                )
            })?;

        let resolved = self
            .c04_service
            .resolve_runtime_session(&sys_principal, account_id, active_cred.id, RequestId::new())
            .await?;

        let base_ctx = CloudCallContext {
            account_id,
            aws_account_id: summary.account.aws_account_id.clone(),
            region: self.c04_service.default_region.clone(),
            credential_id: active_cred.id,
            credential_version: active_cred.credential_version,
            request_id: RequestId::new(),
        };
        let sync_cfg = InventorySyncConfig {
            full_reconcile,
            target_regions: if regions.is_empty() {
                None
            } else {
                Some(regions)
            },
            trigger,
            ..InventorySyncConfig::default()
        };

        let now = self.clock.now_utc();
        if let (Some(ls), Some(sq)) = (&self.lightsail_client, &self.service_quotas_client) {
            let provider = Arc::new(DynTraitInventoryProvider {
                lightsail: Arc::clone(ls),
                quotas: Arc::clone(sq),
                companions: self.companion_source.clone(),
            });
            let _report =
                sync_and_reconcile_account(&self.c05_repo, provider, &base_ctx, &sync_cfg, now)
                    .await?;
        } else {
            let sdk_cfg = match resolved {
                ResolvedCloudCredential::AccessKey {
                    access_key_id,
                    secret_access_key,
                    ..
                } => {
                    build_sdk_config_from_credentials(
                        &self.c04_service.default_region,
                        &access_key_id,
                        &secret_access_key,
                        None,
                        None,
                        read_only_retry_config(),
                        read_only_timeout_config(),
                    )
                    .await
                }
                ResolvedCloudCredential::AssumedSession { session, .. } => {
                    build_sdk_config_from_credentials(
                        &self.c04_service.default_region,
                        &session.access_key_id,
                        &session.secret_access_key,
                        Some(&session.session_token),
                        Some(session.expiration),
                        read_only_retry_config(),
                        read_only_timeout_config(),
                    )
                    .await
                }
            };
            let provider = Arc::new(AwsSdkInventoryProvider::from_sdk_config(sdk_cfg));
            let _report =
                sync_and_reconcile_account(&self.c05_repo, provider, &base_ctx, &sync_cfg, now)
                    .await?;
        }

        if let Ok(mut tx) = cp_db::db::begin_worker_tx(&self.system_pool).await {
            let _ = sqlx::query(
                "UPDATE jobs
                 SET status = 'succeeded', finished_at = $2, updated_at = $2
                 WHERE cloud_account_id = $1
                   AND action_type = 'account_sync'
                   AND status = 'queued'",
            )
            .bind(account_id.0)
            .bind(self.clock.now_utc())
            .execute(&mut *tx)
            .await;
            let _ = tx.commit().await;
        }

        Ok(())
    }
}

#[async_trait]
impl AccountSyncDispatcher for RuntimeAccountSyncDispatcher {
    async fn dispatch_sync(
        &self,
        account_id: AccountId,
        regions: Vec<String>,
        full_reconcile: bool,
        trigger: SyncTriggerKind,
    ) -> CoreResult<()> {
        self.run_sync(account_id, regions, full_reconcile, trigger)
            .await
    }
}

struct RuntimeJobExecutor {
    sync_dispatcher: Arc<RuntimeAccountSyncDispatcher>,
    preflight_executor: Option<Arc<PreflightJobExecutor>>,
}

#[async_trait]
impl JobExecutor for RuntimeJobExecutor {
    async fn execute(&self, ctx: &JobExecutionContext) -> ExecutorOutcome {
        if ctx.job.action_type == "account_sync" {
            if let Some(account_id) = ctx.job.cloud_account_id {
                let regions: Vec<String> = ctx
                    .job
                    .input_ref
                    .get("regions")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let full_reconcile = ctx
                    .job
                    .input_ref
                    .get("full_reconcile")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                return match self
                    .sync_dispatcher
                    .run_sync(
                        account_id,
                        regions,
                        full_reconcile,
                        SyncTriggerKind::ManualRefresh,
                    )
                    .await
                {
                    Ok(()) => ExecutorOutcome::Succeeded {
                        result: Some(json!({ "synced": true })),
                    },
                    Err(error) => ExecutorOutcome::Failed { error },
                };
            }
        }

        if let Some(ref preflight) = self.preflight_executor {
            return preflight.execute(ctx).await;
        }

        ExecutorOutcome::Failed {
            error: CoreError::new(
                ErrorCode::ValidationError,
                format!(
                    "no Lightsail job executor configured for action_type '{}'",
                    ctx.job.action_type
                ),
            ),
        }
    }
}

struct C04AwsCredentialSource {
    c04_service: Arc<C04Service>,
}

#[async_trait]
impl AwsSdkCredentialSource for C04AwsCredentialSource {
    async fn resolve_sdk_credentials(
        &self,
        ctx: &CloudCallContext,
    ) -> CoreResult<ResolvedAwsSdkCredentials> {
        let sys = RuntimeAccountSyncDispatcher::system_principal();
        let cred_id = if ctx.credential_id.0.is_nil() {
            let creds = self
                .c04_service
                .repo
                .list_credentials(&sys, ctx.account_id)
                .await?;
            creds
                .into_iter()
                .find(|c| c.status == CredentialStatus::Active)
                .map(|c| c.id)
                .ok_or_else(|| {
                    CoreError::new(
                        ErrorCode::ProviderAccessDenied,
                        "cloud account has no active credential binding",
                    )
                })?
        } else {
            ctx.credential_id
        };
        let resolved = self
            .c04_service
            .resolve_runtime_session(&sys, ctx.account_id, cred_id, ctx.request_id.clone())
            .await?;
        Ok(match resolved {
            ResolvedCloudCredential::AccessKey {
                access_key_id,
                secret_access_key,
                ..
            } => ResolvedAwsSdkCredentials::AccessKey {
                access_key_id,
                secret_access_key,
            },
            ResolvedCloudCredential::AssumedSession { session, .. } => {
                ResolvedAwsSdkCredentials::AssumedSession(session)
            }
        })
    }
}

struct AwsLightsailDiskAdapter(Arc<AwsLightsailClient>);

#[async_trait]
impl DiskMutationClient for AwsLightsailDiskAdapter {
    async fn create_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        availability_zone: &str,
        size_gb: i32,
        tags: &BTreeMap<String, String>,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.0
            .create_disk(ctx, disk_name, availability_zone, size_gb, tags)
            .await
    }

    async fn attach_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        instance_name: &str,
        disk_path: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.0
            .attach_disk(ctx, disk_name, instance_name, disk_path)
            .await
    }

    async fn detach_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.0.detach_disk(ctx, disk_name).await
    }

    async fn delete_disk(
        &self,
        ctx: &CloudCallContext,
        disk_name: &str,
        force_delete_add_ons: bool,
    ) -> CoreResult<Vec<LightsailOperationInfo>> {
        self.0
            .delete_disk(ctx, disk_name, force_delete_add_ons)
            .await
    }
}

#[derive(Clone)]
struct RuntimeD10DnsWithdrawalHook {
    d10_deps: D10HttpDeps,
}

#[async_trait]
impl DnsWithdrawalHook for RuntimeD10DnsWithdrawalHook {
    async fn withdraw_binding(
        &self,
        _ctx: &CloudCallContext,
        binding: &DestructionDependentDnsBinding,
    ) -> CoreResult<()> {
        let adapter = if let Some(ref reg) = self.d10_deps.custom_registry {
            reg.resolve_provider(binding.dns_provider_id).await.ok()
        } else {
            None
        };
        let adapter = match adapter {
            Some(a) => a,
            None => match self
                .d10_deps
                .registry
                .resolve_provider(binding.dns_provider_id)
                .await
            {
                Ok(a) => a,
                Err(_) => {
                    let sys = system_scheduler_principal();
                    let Some(secret_rec) = self
                        .d10_deps
                        .repo
                        .get_provider_with_secrets(&sys, binding.dns_provider_id)
                        .await?
                    else {
                        return Ok(());
                    };
                    let Some(factory) = self
                        .d10_deps
                        .factories
                        .get(&secret_rec.provider.provider_type)
                    else {
                        return Ok(());
                    };
                    let plaintext = self.d10_deps.cipher.decrypt(
                        b"dns_provider:credentials:v1",
                        &secret_rec.encrypted_secrets,
                    )?;
                    let creds: BTreeMap<String, String> = serde_json::from_slice(&plaintext)
                        .map_err(|_| {
                            CoreError::new(
                                ErrorCode::EncryptionError,
                                "failed to deserialize decrypted DNS provider credentials",
                            )
                        })?;
                    let built = factory
                        .build_provider(
                            secret_rec.provider.endpoint_url.as_deref(),
                            &secret_rec.provider.config_json,
                            &creds,
                        )
                        .await?;
                    self.d10_deps
                        .registry
                        .register(binding.dns_provider_id, Arc::clone(&built));
                    built
                }
            },
        };

        let sys = system_scheduler_principal();
        let Some(ctx_rec) = self
            .d10_deps
            .repo
            .load_binding_context(&sys, binding.id)
            .await?
        else {
            return Ok(());
        };
        let managed_records: Vec<ManagedRecordExpectation> = ctx_rec
            .managed_records
            .into_iter()
            .map(|r| ManagedRecordExpectation {
                record_type: r.record_type,
                provider_record_id: r.provider_record_id,
                expected_value: r.expected_value,
                last_known_value: r.last_known_value,
                is_managed: r.is_managed,
            })
            .collect();
        let _ = self
            .d10_deps
            .orchestrator
            .withdraw_binding(
                adapter.as_ref(),
                &WithdrawBindingRequest {
                    zone: ctx_rec.zone.zone_name,
                    fqdn: ctx_rec.binding.fqdn,
                    record_mode: ctx_rec.binding.record_mode,
                    managed_records,
                    preserve_shared_recordset: self.d10_deps.preserve_shared_recordset,
                    expected_version: None,
                    retry_policy: DnsRetryPolicy::default(),
                },
            )
            .await?;
        Ok(())
    }
}

struct LightsailCloudReconcileProbe {
    queue: PgJobQueue,
    lightsail: Arc<dyn LightsailClient>,
}

impl fmt::Debug for LightsailCloudReconcileProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LightsailCloudReconcileProbe").finish()
    }
}

#[async_trait]
impl CloudReconcileProbe for LightsailCloudReconcileProbe {
    async fn inspect_job(&self, job: &ReconcileJobRow) -> CoreResult<ReconcileProbeOutcome> {
        let Some(rec) = self.queue.find_job_system(job.id).await? else {
            return Ok(ReconcileProbeOutcome::AmbiguousOrUnavailable {
                reason: "job_not_found".to_string(),
            });
        };
        let Some(target) = self.queue.get_job_target_context(&rec.entity).await? else {
            return Ok(ReconcileProbeOutcome::AmbiguousOrUnavailable {
                reason: "target_context_missing".to_string(),
            });
        };
        match reconcile_job_read_only_with_started(
            &rec.entity,
            rec.started_at,
            &target,
            self.lightsail.as_ref(),
            &RetryPolicy::default(),
        )
        .await
        {
            ReconcileOutcome::ConfirmedSucceeded {
                mut cloud_result, ..
            } => {
                cp_jobs::jobs::persist_reconciled_single_instance_if_applicable(
                    &self.queue,
                    self.lightsail.as_ref(),
                    &rec.entity,
                    &target,
                    &mut cloud_result,
                )
                .await?;
                Ok(ReconcileProbeOutcome::ConfirmedSucceeded {
                    cloud_result: Some(cloud_result),
                })
            }
            ReconcileOutcome::ConfirmedNotApplied { reason } => {
                Ok(ReconcileProbeOutcome::ConfirmedFailed {
                    error_code: "RECONCILED_NOT_APPLIED".to_string(),
                    message: reason,
                })
            }
            ReconcileOutcome::Inconclusive { reason } => {
                Ok(ReconcileProbeOutcome::AmbiguousOrUnavailable { reason })
            }
        }
    }
}

struct RuntimeD22CostSyncHook {
    d22_services: Arc<D22HttpServices>,
}

#[async_trait]
impl LifecycleCostSyncHook for RuntimeD22CostSyncHook {
    async fn sync_costs_and_budgets(&self, now: DateTime<Utc>) -> CoreResult<CostSyncTickSummary> {
        let mut summary = CostSyncTickSummary::default();
        let Some(ref resolver) = self.d22_services.clients_resolver else {
            return Ok(summary);
        };
        let sys = system_scheduler_principal();
        let req_id = RequestId::new();
        let targets = self
            .d22_services
            .repo
            .list_enabled_accounts_for_sync(Some(&sys), None)
            .await?;
        let month = NaiveDate::from_ymd_opt(now.date_naive().year(), now.date_naive().month(), 1)
            .unwrap_or_else(|| now.date_naive());

        for target in targets {
            let ctx = CloudCallContext {
                account_id: target.cloud_account_id,
                aws_account_id: target.aws_account_id.clone(),
                region: "us-east-1".to_string(),
                credential_id: target
                    .active_credential_id
                    .unwrap_or_else(cp_core::CredentialId::new_v4),
                credential_version: 1,
                request_id: req_id.clone(),
            };
            let bundle = match resolver.resolve_clients(&sys, &target, &req_id).await {
                Ok(b) => b,
                Err(err) => {
                    summary
                        .notes
                        .push(format!("{}: {}", target.aws_account_id.0, err.message));
                    continue;
                }
            };
            let sync_out = sync_account_cost_and_credits(
                &bundle,
                &ctx,
                target.payer_account_id.clone(),
                target.lightsail_monthly_estimate,
                now,
            )
            .await;

            self.d22_services
                .repo
                .upsert_cost_snapshots(Some(&sys), &sync_out.snapshots)
                .await?;
            let credit_inputs: Vec<UpsertCreditBalanceInput> = sync_out
                .credits
                .iter()
                .cloned()
                .map(|c| UpsertCreditBalanceInput {
                    credit: c,
                    applicable_products: vec!["Amazon Lightsail".to_string()],
                })
                .collect();
            self.d22_services
                .repo
                .upsert_credit_balances(Some(&sys), &credit_inputs)
                .await?;
            self.d22_services
                .repo
                .upsert_aws_budgets_cache(
                    Some(&sys),
                    target.cloud_account_id,
                    Some(&sync_out.payer_account_id),
                    &sync_out.aws_budgets,
                    month,
                    now,
                )
                .await?;

            let credit_alerts = evaluate_credit_alerts(
                &sync_out.credits,
                now,
                self.d22_services.credit_expiry_warn_days,
                self.d22_services.credit_low_balance_threshold.as_ref(),
            );
            for ca in credit_alerts {
                let ev_type = match ca.kind {
                    cp_providers::cost::CreditAlertKind::Expired => "cost.credit_expired",
                    cp_providers::cost::CreditAlertKind::ExpiringSoon => "cost.credit_expiring",
                    cp_providers::cost::CreditAlertKind::LowBalance => "cost.credit_low_balance",
                };
                if self
                    .d22_services
                    .repo
                    .dispatch_deduped_cost_alert(
                        Some(&sys),
                        &ca.dedupe_key,
                        ev_type,
                        ca.severity,
                        None,
                        None,
                        Some(ca.cloud_account_id),
                        json!({
                            "event": ev_type,
                            "payer_account_id": ca.payer_account_id.0,
                            "credit_source_id": ca.credit_source_id,
                            "credit_name": ca.credit_name,
                            "remaining_amount": ca.remaining_amount,
                            "expires_at": ca.expires_at,
                            "message": ca.message,
                        }),
                        Some(&req_id),
                    )
                    .await?
                    .is_some()
                {
                    summary.alerts_triggered += 1;
                }
            }
            summary.notes.extend(sync_out.notes);
            summary.accounts_synced += 1;
        }
        Ok(summary)
    }
}

async fn runtime_hook_middleware(
    State(svc): State<Arc<RuntimeServices>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let resp = next.run(req).await;
    if !resp.status().is_success() {
        return resp;
    }

    let now = svc.d33_deps.clock.now_utc();

    // D33: Refresh PolicyEgressValidator allowlist when C08 egress allowlist changes
    if path.starts_with("/api/v1/system/egress-allowlist")
        && matches!(method, Method::PUT | Method::POST | Method::DELETE)
    {
        let allow_test = svc.allow_test_loopback_http;
        if let Ok(validator) = load_policy_egress_validator_with(svc.d33_deps.service.repo(), |v| {
            if allow_test {
                v.with_test_loopback_allowed(true)
                    .with_test_http_allowed(true)
            } else {
                v
            }
        })
        .await
        {
            register_live_channel_factories(
                svc.d33_deps.service.worker().registry(),
                Arc::new(validator),
                Arc::clone(&svc.d33_deps.clock),
            );
        }
        return resp;
    }

    // D33: Trigger ApiTokenRevocationHub teardown on HTTP token revoke / rotate
    if let Some(rest) = path.strip_prefix("/api/v1/api-tokens/") {
        let mut token_and_reason: Option<(sqlx::types::Uuid, &'static str)> = None;
        if method == Method::DELETE && !rest.contains('/') {
            if let Ok(id) = sqlx::types::Uuid::parse_str(rest) {
                token_and_reason = Some((id, "api_token_revoked"));
            }
        } else if method == Method::POST {
            if let Some(id_str) = rest.strip_suffix("/revoke") {
                if let Ok(id) = sqlx::types::Uuid::parse_str(id_str) {
                    token_and_reason = Some((id, "api_token_revoked"));
                }
            } else if let Some(id_str) = rest.strip_suffix("/rotate") {
                if let Ok(id) = sqlx::types::Uuid::parse_str(id_str) {
                    token_and_reason = Some((id, "api_token_rotated"));
                }
            }
        }
        if let Some((token_uuid, reason)) = token_and_reason {
            if let Ok(mut tx) = cp_db::db::begin_worker_tx(&svc.system_pool).await {
                let _ = sqlx::query("SELECT set_config('app.system_scope', 'auth', true)")
                    .execute(&mut *tx)
                    .await;
                let owner_uid: Option<sqlx::types::Uuid> =
                    sqlx::query_scalar("SELECT user_id FROM api_tokens WHERE id = $1")
                        .bind(token_uuid)
                        .fetch_optional(&mut *tx)
                        .await
                        .ok()
                        .flatten();
                let _ = tx.commit().await;
                if let Some(uid) = owner_uid {
                    svc.d33_deps
                        .service
                        .sse_publisher()
                        .publish_session_revoked(
                            UserId(uid),
                            None,
                            Some(ApiTokenId(token_uuid)),
                            reason,
                        );
                }
            }
        }
        return resp;
    }

    // D33: Also close API-token SSE streams on user disable / admin password reset
    if method == Method::POST {
        if let Some(rest) = path.strip_prefix("/api/v1/users/") {
            let user_and_reason = if let Some(id_str) = rest.strip_suffix("/disable") {
                sqlx::types::Uuid::parse_str(id_str)
                    .ok()
                    .map(|id| (id, "user_disabled"))
            } else if let Some(id_str) = rest.strip_suffix("/password-reset") {
                sqlx::types::Uuid::parse_str(id_str)
                    .ok()
                    .map(|id| (id, "admin_password_reset"))
            } else {
                None
            };
            if let Some((uid, reason)) = user_and_reason {
                svc.d33_deps
                    .service
                    .api_token_revocation_hub()
                    .publish_user_tokens_revoked(UserId(uid), reason, now);
            }
        }
    }

    resp
}

struct RuntimeDynamicEgressValidator {
    d33_repo: D33Repo,
    allow_test_loopback_http: bool,
}

impl RuntimeDynamicEgressValidator {
    async fn load(&self) -> CoreResult<PolicyEgressValidator> {
        let allow_test = self.allow_test_loopback_http;
        load_policy_egress_validator_with(&self.d33_repo, |v| {
            if allow_test {
                v.with_test_loopback_allowed(true)
                    .with_test_http_allowed(true)
            } else {
                v
            }
        })
        .await
    }
}

#[async_trait]
impl EgressValidator for RuntimeDynamicEgressValidator {
    async fn validate_url(
        &self,
        raw_url: &str,
        purpose: EgressPurpose,
    ) -> CoreResult<ValidatedEgressTarget> {
        self.load().await?.validate_url(raw_url, purpose).await
    }

    async fn resolve_and_verify_socket(
        &self,
        host: &str,
        port: u16,
        purpose: EgressPurpose,
    ) -> CoreResult<Vec<SocketAddr>> {
        self.load()
            .await?
            .resolve_and_verify_socket(host, port, purpose)
            .await
    }
}

struct RuntimeCloudflareFactory {
    d33_repo: D33Repo,
    allow_test_loopback_http: bool,
}

#[async_trait]
impl DnsProviderFactory for RuntimeCloudflareFactory {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Cloudflare
    }

    async fn build_provider(
        &self,
        endpoint_url: Option<&str>,
        _config_json: &Value,
        credentials: &BTreeMap<String, String>,
    ) -> CoreResult<Arc<dyn DnsProvider>> {
        let api_token = credentials
            .get("api_token")
            .or_else(|| credentials.get("token"))
            .map(String::as_str)
            .unwrap_or("");
        let zone_id = credentials.get("zone_id").map(String::as_str);
        let allow_test = self.allow_test_loopback_http;
        let validator = load_policy_egress_validator_with(&self.d33_repo, |v| {
            if allow_test {
                v.with_test_loopback_allowed(true)
                    .with_test_http_allowed(true)
            } else {
                v
            }
        })
        .await?;
        let provider = build_cloudflare_provider_from_config(
            endpoint_url,
            api_token,
            zone_id,
            Some(validator),
        )?;
        Ok(Arc::new(provider))
    }
}

struct RuntimeAlidnsFactory {
    d33_repo: D33Repo,
    allow_test_loopback_http: bool,
}

#[async_trait]
impl DnsProviderFactory for RuntimeAlidnsFactory {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Alidns
    }

    async fn build_provider(
        &self,
        endpoint_url: Option<&str>,
        _config_json: &Value,
        credentials: &BTreeMap<String, String>,
    ) -> CoreResult<Arc<dyn DnsProvider>> {
        let allow_test = self.allow_test_loopback_http;
        let validator = Arc::new(
            load_policy_egress_validator_with(&self.d33_repo, |v| {
                if allow_test {
                    v.with_test_loopback_allowed(true)
                        .with_test_http_allowed(true)
                } else {
                    v
                }
            })
            .await?,
        );
        let cfg = validate_alidns_credentials(credentials, endpoint_url)?
            .with_egress_validator(validator);
        Ok(Arc::new(AlidnsDnsProvider::new(cfg)?))
    }
}

struct RuntimeDnspodFactory {
    d33_repo: D33Repo,
    clock: Arc<dyn Clock>,
    allow_test_loopback_http: bool,
}

#[async_trait]
impl DnsProviderFactory for RuntimeDnspodFactory {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Dnspod
    }

    async fn build_provider(
        &self,
        endpoint_url: Option<&str>,
        _config_json: &Value,
        credentials: &BTreeMap<String, String>,
    ) -> CoreResult<Arc<dyn DnsProvider>> {
        let allow_test = self.allow_test_loopback_http;
        let validator = Arc::new(
            load_policy_egress_validator_with(&self.d33_repo, |v| {
                if allow_test {
                    v.with_test_loopback_allowed(true)
                        .with_test_http_allowed(true)
                } else {
                    v
                }
            })
            .await?,
        );
        let _ = &self.clock;
        let provider = build_dnspod_provider(endpoint_url, credentials, validator)?;
        Ok(Arc::new(provider))
    }
}

struct RuntimeWebhookDnsFactory {
    d33_repo: D33Repo,
    clock: Arc<dyn Clock>,
    allow_test_loopback_http: bool,
}

#[async_trait]
impl DnsProviderFactory for RuntimeWebhookDnsFactory {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::CustomWebhook
    }

    async fn build_provider(
        &self,
        endpoint_url: Option<&str>,
        _config_json: &Value,
        credentials: &BTreeMap<String, String>,
    ) -> CoreResult<Arc<dyn DnsProvider>> {
        let allow_test = self.allow_test_loopback_http;
        let validator = load_policy_egress_validator_with(&self.d33_repo, |v| {
            if allow_test {
                v.with_test_loopback_allowed(true)
                    .with_test_http_allowed(true)
            } else {
                v
            }
        })
        .await?;
        let cfg = validate_custom_webhook_provider_config(endpoint_url, credentials)?;
        let provider = WebhookDnsProvider::new(cfg, validator)?.with_clock(Arc::clone(&self.clock));
        Ok(Arc::new(provider))
    }
}

struct RuntimeRoute53Factory {
    client: Arc<dyn Route53Client>,
}

#[async_trait]
impl DnsProviderFactory for RuntimeRoute53Factory {
    fn kind(&self) -> DnsProviderKind {
        DnsProviderKind::Route53
    }

    async fn build_provider(
        &self,
        _endpoint_url: Option<&str>,
        _config_json: &Value,
        credentials: &BTreeMap<String, String>,
    ) -> CoreResult<Arc<dyn DnsProvider>> {
        let aws_id = credentials
            .get("aws_account_id")
            .cloned()
            .unwrap_or_else(|| "111122223333".to_string());
        let region = credentials
            .get("region")
            .cloned()
            .unwrap_or_else(|| "us-east-1".to_string());
        let ctx = CloudCallContext {
            account_id: AccountId::new_v4(),
            aws_account_id: AwsAccountId(aws_id),
            region,
            credential_id: CredentialId::new_v4(),
            credential_version: 1,
            request_id: RequestId::new(),
        };
        Ok(Arc::new(Route53DnsProvider::new(
            Arc::clone(&self.client),
            ctx,
        )))
    }
}

fn build_default_dns_factories(
    d33_repo: D33Repo,
    clock: Arc<dyn Clock>,
    route53_client: Option<Arc<dyn Route53Client>>,
    allow_test_loopback_http: bool,
) -> HashMap<DnsProviderKind, Arc<dyn DnsProviderFactory>> {
    let mut map: HashMap<DnsProviderKind, Arc<dyn DnsProviderFactory>> = HashMap::new();
    map.insert(
        DnsProviderKind::Cloudflare,
        Arc::new(RuntimeCloudflareFactory {
            d33_repo: d33_repo.clone(),
            allow_test_loopback_http,
        }),
    );
    map.insert(
        DnsProviderKind::Alidns,
        Arc::new(RuntimeAlidnsFactory {
            d33_repo: d33_repo.clone(),
            allow_test_loopback_http,
        }),
    );
    map.insert(
        DnsProviderKind::Dnspod,
        Arc::new(RuntimeDnspodFactory {
            d33_repo: d33_repo.clone(),
            clock: Arc::clone(&clock),
            allow_test_loopback_http,
        }),
    );
    map.insert(
        DnsProviderKind::CustomWebhook,
        Arc::new(RuntimeWebhookDnsFactory {
            d33_repo,
            clock,
            allow_test_loopback_http,
        }),
    );
    if let Some(client) = route53_client {
        map.insert(
            DnsProviderKind::Route53,
            Arc::new(RuntimeRoute53Factory { client }),
        );
    }
    map
}

struct RuntimeAccountDeleteHook {
    app_pool: PgPool,
}

#[async_trait]
impl AccountDeleteHook for RuntimeAccountDeleteHook {
    async fn delete_account(
        &self,
        principal: &AuthPrincipal,
        account_id: AccountId,
        request_id: &str,
        source_ip: Option<std::net::IpAddr>,
    ) -> CoreResult<Vec<CredentialId>> {
        let mut tx = cp_db::db::begin_rls_tx(
            &self.app_pool,
            cp_db::db::DbContext::for_principal(principal),
        )
        .await?;

        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_accounts WHERE id = $1 AND deleted_at IS NULL FOR UPDATE)",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("database error: {e}")))?;

        if !exists {
            return Err(CoreError::new(
                ErrorCode::NotFound,
                "cloud account not found",
            ));
        }

        let inst_cnt: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM instances WHERE cloud_account_id = $1 AND deleted_at IS NULL",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("database error: {e}")))?;

        let companion_cnt: i64 = sqlx::query_scalar(
            "SELECT
                (SELECT count(*) FROM static_ips WHERE cloud_account_id = $1 AND deleted_at IS NULL)
              + (SELECT count(*) FROM snapshots WHERE cloud_account_id = $1 AND deleted_at IS NULL)
              + (SELECT count(*) FROM attached_disks WHERE cloud_account_id = $1 AND deleted_at IS NULL)
              + (SELECT count(*) FROM dns_bindings WHERE cloud_account_id = $1 AND deleted_at IS NULL)",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("database error: {e}")))?;

        let pool_rule_cnt: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM traffic_rules WHERE cloud_account_id = $1 AND enabled = true",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("database error: {e}")))?;

        let pending_job_cnt: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs WHERE cloud_account_id = $1 AND status IN ('queued', 'running', 'retrying', 'waiting_verification', 'unknown_outcome')",
        )
        .bind(account_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("database error: {e}")))?;

        if inst_cnt > 0 || companion_cnt > 0 || pool_rule_cnt > 0 || pending_job_cnt > 0 {
            return Err(CoreError::new(
                ErrorCode::ResourceConflict,
                "cannot delete cloud account while dependent instances, traffic rules, companion resources, or pending jobs exist",
            )
            .with_detail("instances", inst_cnt.to_string())
            .with_detail("companion_resources", companion_cnt.to_string())
            .with_detail("traffic_rules", pool_rule_cnt.to_string())
            .with_detail("pending_jobs", pending_job_cnt.to_string()));
        }

        let cred_ids: Vec<sqlx::types::Uuid> = sqlx::query_scalar(
            "SELECT id FROM cloud_credential_bindings WHERE cloud_account_id = $1 AND deleted_at IS NULL",
        )
        .bind(account_id.0)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("database error: {e}")))?;

        sqlx::query(
            "UPDATE cloud_credential_bindings
             SET status = 'disabled',
                 encrypted_secret_payload = NULL,
                 nonce = NULL,
                 external_id_value = NULL,
                 deleted_at = now()
             WHERE cloud_account_id = $1 AND deleted_at IS NULL",
        )
        .bind(account_id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("database error: {e}")))?;

        sqlx::query(
            "UPDATE cloud_accounts
             SET is_enabled = false, deleted_at = now(), updated_at = now()
             WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(account_id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("database error: {e}")))?;

        let (identity_type_str, entry_point) = match principal.identity_type {
            AuthIdentityType::Session => ("session", "ui"),
            AuthIdentityType::ApiToken => ("api_token", "api_token"),
            AuthIdentityType::Cli => ("cli", "cli"),
            AuthIdentityType::Scheduler => ("scheduler", "scheduler"),
            AuthIdentityType::System => ("system", "worker"),
        };
        let source_ip_net = source_ip.map(ipnet::IpNet::from);
        sqlx::query(
            "INSERT INTO audit_logs (
                actor_user_id, auth_identity_type, source_ip, entry_point,
                cloud_account_id, action, after_state, request_id, outcome
             ) VALUES ($1, $2, $3, $4, $5, 'cloud_account.deleted', $6, $7, 'succeeded')",
        )
        .bind(principal.user_id.0)
        .bind(identity_type_str)
        .bind(source_ip_net)
        .bind(entry_point)
        .bind(account_id.0)
        .bind(json!({ "account_id": account_id.0 }))
        .bind(request_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("database error: {e}")))?;

        tx.commit().await.map_err(|e| {
            CoreError::new(ErrorCode::DatabaseError, format!("database error: {e}"))
        })?;

        Ok(cred_ids.into_iter().map(CredentialId).collect())
    }
}
