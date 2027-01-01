//! Task B01: Native Tokio/Axum runtime, bounded SDK/DB concurrency budgets,
//! shared rustls `reqwest::Client`, graceful shutdown, and liveness/readiness/metrics.

pub mod budgets;
pub mod config;
pub mod http_client;
pub mod metrics;
pub mod server;

pub use axum::body::Body;
pub use axum::extract::Request;
pub use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
pub use axum::routing::get as axum_get;
pub use axum::Router;
pub use budgets::{
    BudgetError, BudgetPermit, BudgetScope, BudgetSnapshot, ConcurrencyBudgets, LaneBudgetStats,
    PriorityPermit, PrioritySemaphore, WorkLane,
};
pub use config::{ConcurrencyBudgetConfig, ConfigError, RuntimeConfig};
pub use http_client::{build_shared_http_client, HttpClientConfig};
pub use ipnet::IpNet;
pub use metrics::{MethodClass, MetricsSnapshotContext, RuntimeMetrics, StatusClass};
pub use server::{
    build_runtime_router, build_runtime_router_with, install_signal_handlers, serve,
    serve_on_listener, serve_with_runtime, AppRuntime, DbHealthState, HealthStatus,
    InFlightTracker, RuntimeError, RuntimeExtendedProviders, RuntimeProviders, RuntimeServices,
    ShutdownReport, TaskGuard,
};
pub use tokio_util::sync::CancellationToken;
pub use tower::ServiceExt as TowerServiceExt;
