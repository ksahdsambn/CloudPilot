//! CloudPilot CLI subcommand handlers (`serve`, `admin bootstrap`, `backup`, `restore`, `secrets init`, `migrate`).

use crate::runtime::{self, AppRuntime, RuntimeConfig};
use clap::{Parser, Subcommand};
use cp_db::db::{connect_pool_with_hygiene, run_migrations, DbPoolConfig, DbRole};
use cp_db::repos::{c01::C01Repo, c09::C09Repo};
use cp_domain::identity::{BootstrapCliHelper, SystemClock};
use cp_jobs::operations::{
    create_encrypted_backup, execute_isolated_restore, load_backup_key_from_secrets_dir,
    load_backup_key_ring, BackupArtifactSummary, LocalFilesystemBackupSink, RestoreBackupOutcome,
    RestoreBackupRequest, TracingBackupFailureNotifier, CURRENT_EXPECTED_SCHEMA_VERSION,
};
use cp_providers::secrets::{
    init_secrets_dir_idempotent, KeyFilePolicy, MasterKey, MasterKeyRing, SecretsInitOutcome,
    DEFAULT_MASTER_KEY_FILE,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

#[derive(Parser, Debug, PartialEq, Eq)]
#[command(
    name = "cloudpilot",
    version,
    about = "CloudPilot native control plane"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum Commands {
    /// Start the HTTP API server and background workers
    Serve {
        /// Listen socket address (defaults to CP_LISTEN_ADDR or CP_BIND_ADDR:CP_PORT, 0.0.0.0:8080)
        #[arg(long, env = "CP_LISTEN_ADDR")]
        listen: Option<SocketAddr>,
        /// Maximum seconds to wait for PostgreSQL readiness during startup
        #[arg(long, env = "CP_DB_STARTUP_WAIT_SECS", default_value_t = 30)]
        db_wait_secs: u64,
    },
    /// Administrative subcommands
    Admin {
        #[command(subcommand)]
        action: AdminCommands,
    },
    /// Create an encrypted PostgreSQL backup
    Backup {
        #[arg(long, env = "CP_BACKUP_DIR")]
        target: Option<String>,
    },
    /// Restore an encrypted backup in isolated reconciliation mode
    Restore {
        #[arg(long)]
        archive: String,
    },
    /// Secrets key management subcommands
    Secrets {
        #[command(subcommand)]
        action: SecretsCommands,
    },
    /// Run embedded PostgreSQL 17 migrations (0001..0012)
    Migrate,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum AdminCommands {
    /// Issue or inspect single-use initial super_admin bootstrap token
    Bootstrap,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum SecretsCommands {
    /// Idempotently initialize missing secret files without overwriting existing keys
    Init {
        #[arg(long, env = "CP_SECRETS_DIR", default_value = "/run/secrets")]
        dir: String,
    },
}

pub async fn dispatch(cli: Cli) -> anyhow::Result<()> {
    let cfg = RuntimeConfig::from_env()?;
    dispatch_with_config(cli, cfg).await
}

pub async fn dispatch_with_config(cli: Cli, cfg: RuntimeConfig) -> anyhow::Result<()> {
    match cli.command {
        Commands::Serve {
            listen,
            db_wait_secs,
        } => handle_serve(cfg, listen, db_wait_secs).await,
        Commands::Admin { action } => match action {
            AdminCommands::Bootstrap => {
                let issued = execute_admin_bootstrap(&cfg).await?;
                // Deliver ONLY via local CLI stdout; never emit bootstrap_token to tracing/logs.
                println!(
                    "Bootstrap token (single-use, expires at {}):",
                    issued.expires_at
                );
                println!("{}", issued.bootstrap_token);
                Ok(())
            }
        },
        Commands::Backup { target } => {
            let summary = execute_backup(&cfg, target.as_deref()).await?;
            println!(
                "Backup created: id={} archive={}",
                summary.backup_id,
                summary.archive_path.display()
            );
            Ok(())
        }
        Commands::Restore { archive } => {
            let outcome = execute_restore(&cfg, &archive, false).await?;
            println!(
                "Restore completed: backup_id={} sessions_revoked={} api_tokens_revoked={} grants_frozen={} mutations_paused={}",
                outcome.backup_id,
                outcome.lockdown.sessions_revoked,
                outcome.lockdown.api_tokens_revoked,
                outcome.lockdown.grants_frozen,
                outcome.lockdown.mutations_paused
            );
            Ok(())
        }
        Commands::Secrets { action } => match action {
            SecretsCommands::Init { dir } => {
                let outcome = execute_secrets_init(&dir)?;
                tracing::info!(
                    %dir,
                    created_files = ?outcome.created_files,
                    preserved_files = ?outcome.preserved_files,
                    "secrets directory initialized"
                );
                Ok(())
            }
        },
        Commands::Migrate => execute_migrate(&cfg).await,
    }
}

#[derive(Debug, Clone)]
pub struct IssuedBootstrapOutput {
    pub bootstrap_token: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

async fn handle_serve(
    mut cfg: RuntimeConfig,
    listen: Option<SocketAddr>,
    db_wait_secs: u64,
) -> anyhow::Result<()> {
    if let Some(addr) = listen {
        cfg.listen_addr = addr;
    }
    cfg.validate()?;

    let token = CancellationToken::new();
    runtime::install_signal_handlers(token.clone());

    let rt = if cfg.database_url.is_some() && db_wait_secs > 0 {
        AppRuntime::connect_with_retry(cfg, token, Duration::from_secs(db_wait_secs)).await?
    } else {
        AppRuntime::connect(cfg, token).await?
    };

    let report = runtime::serve_with_runtime(rt).await?;
    if !report.drained_cleanly {
        tracing::warn!(
            remaining_tasks = report.remaining_tasks,
            elapsed_ms = report.elapsed.as_millis() as u64,
            "graceful shutdown finished with remaining tasks"
        );
    }
    Ok(())
}

pub fn load_cli_backup_and_master_keys(
    cfg: &RuntimeConfig,
) -> anyhow::Result<(MasterKeyRing, Option<MasterKey>)> {
    let backup_key_ring = if let Some(ref explicit) = cfg.backup_key_file {
        load_backup_key_ring(explicit, 1, KeyFilePolicy::strict())?
    } else {
        load_backup_key_from_secrets_dir(&cfg.secrets_dir, KeyFilePolicy::strict())?
    };

    let master_path = std::env::var("CP_MASTER_KEY_FILE")
        .ok()
        .map(PathBuf::from)
        .unwrap_or_else(|| cfg.secrets_dir.join(DEFAULT_MASTER_KEY_FILE));
    let master_key_opt = if master_path.exists() {
        let ring = MasterKeyRing::from_file(1, &master_path, KeyFilePolicy::strict())?;
        ring.get_key(1).cloned()
    } else {
        None
    };

    Ok((backup_key_ring, master_key_opt))
}

async fn connect_cli_ops_pools(
    cfg: &RuntimeConfig,
) -> anyhow::Result<(String, sqlx::PgPool, sqlx::PgPool)> {
    let db_url = cfg
        .database_url
        .clone()
        .ok_or_else(|| anyhow::anyhow!("CP_DATABASE_URL (or DATABASE_URL) is required"))?;
    let app_pool = connect_pool_with_hygiene(&DbPoolConfig::new(&db_url)).await?;
    let system_pool = match cfg.system_database_url.as_deref() {
        Some(sys_url) => {
            let sys_cfg = DbPoolConfig::new(sys_url).with_expected_role(DbRole::System);
            connect_pool_with_hygiene(&sys_cfg).await?
        }
        None => app_pool.clone(),
    };
    Ok((db_url, app_pool, system_pool))
}

pub async fn execute_admin_bootstrap(cfg: &RuntimeConfig) -> anyhow::Result<IssuedBootstrapOutput> {
    let (_db_url, app_pool, system_pool) = connect_cli_ops_pools(cfg).await?;
    let repo = C01Repo::new(app_pool.clone()).with_system_pool(system_pool.clone());
    let issued = BootstrapCliHelper::issue_bootstrap_token(&repo, &SystemClock, None).await?;
    let out = IssuedBootstrapOutput {
        bootstrap_token: issued.bootstrap_token.as_str().to_string(),
        expires_at: issued.expires_at,
    };
    app_pool.close().await;
    system_pool.close().await;
    Ok(out)
}

pub async fn execute_backup(
    cfg: &RuntimeConfig,
    target: Option<&str>,
) -> anyhow::Result<BackupArtifactSummary> {
    let backup_dir = target
        .map(PathBuf::from)
        .unwrap_or_else(|| cfg.backup_dir.clone());
    let (backup_key_ring, master_key_opt) = load_cli_backup_and_master_keys(cfg)?;
    let (db_url, app_pool, system_pool) = connect_cli_ops_pools(cfg).await?;
    let repo = C09Repo::with_system_pool(app_pool.clone(), system_pool.clone());

    let summary = create_encrypted_backup(
        &repo,
        &db_url,
        &backup_dir,
        &backup_key_ring,
        master_key_opt.as_ref(),
        "manual",
        None,
        None,
        &LocalFilesystemBackupSink,
        Some(&TracingBackupFailureNotifier),
    )
    .await?;

    app_pool.close().await;
    system_pool.close().await;
    Ok(summary)
}

pub async fn execute_restore(
    cfg: &RuntimeConfig,
    archive: &str,
    require_maintenance_mode: bool,
) -> anyhow::Result<RestoreBackupOutcome> {
    let (backup_key_ring, master_key_opt) = load_cli_backup_and_master_keys(cfg)?;
    let (db_url, app_pool, system_pool) = connect_cli_ops_pools(cfg).await?;
    let repo = C09Repo::with_system_pool(app_pool.clone(), system_pool.clone());

    let outcome = execute_isolated_restore(
        &repo,
        None,
        &RestoreBackupRequest {
            archive_path: PathBuf::from(archive),
            target_database_url: db_url,
            backup_key_ring,
            master_key_for_check: master_key_opt,
            expected_schema_version: CURRENT_EXPECTED_SCHEMA_VERSION.to_string(),
            require_maintenance_mode,
            freeze_uncertain_grants: true,
            confirmed_unrevoked_grants: None,
            known_revoked_grants: None,
        },
        Some(&TracingBackupFailureNotifier),
    )
    .await?;

    app_pool.close().await;
    system_pool.close().await;
    Ok(outcome)
}

pub fn execute_secrets_init(dir: &str) -> anyhow::Result<SecretsInitOutcome> {
    Ok(init_secrets_dir_idempotent(dir)?)
}

pub async fn execute_migrate(cfg: &RuntimeConfig) -> anyhow::Result<()> {
    let Some(db_cfg) = cfg.to_db_pool_config() else {
        anyhow::bail!(
            "CP_DATABASE_URL (or DATABASE_URL) must be configured for `cloudpilot migrate`"
        );
    };
    let pool = connect_pool_with_hygiene(&db_cfg).await?;
    run_migrations(&pool).await?;
    pool.close().await;
    tracing::info!("PostgreSQL migrations applied successfully");
    Ok(())
}
