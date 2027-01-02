//! B02 database connection pools, mandatory `SET LOCAL` RLS context,
//! migration advisory locking, least-privilege role verification, and `RESET ALL` pool hygiene.

use cp_core::{AuthPrincipal, CoreError, CoreResult, ErrorCode, Role, UserId};
use sqlx::migrate::{Migrate, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::str::FromStr;
use std::time::Duration;

/// Embedded PostgreSQL 17 migrations (`0001`..`0012`).
pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// Deterministic 64-bit PostgreSQL advisory lock key for CloudPilot migrations (`OPS-01`).
/// ASCII `"CPMIGNAT"` = `0x4350_4D49_4752_4154`.
pub const MIGRATION_ADVISORY_LOCK_KEY: i64 = 0x4350_4D49_4752_4154;

/// Allowed values for `app.system_scope` matching `migrations/0002_rls_helpers_and_audit_fn.sql`.
const ALLOWED_SYSTEM_SCOPES: &[&str] = &[
    "auth",
    "scanner",
    "worker",
    "scheduler",
    "backup",
    "archiver",
];

/// Read-only catalog tables intentionally exempted from forced RLS (`0012`).
const CATALOG_TABLES_WITHOUT_RLS: &[&str] = &[
    "_sqlx_migrations",
    "bundle_equivalence_groups",
    "lightsail_catalog_bundles",
    "lightsail_catalog_blueprints",
];

/// Least-privilege PostgreSQL runtime roles (`A04`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DbRole {
    Migrator,
    App,
    Scanner,
    System,
}

impl DbRole {
    #[must_use]
    pub const fn pg_role_name(self) -> &'static str {
        match self {
            Self::Migrator => "cp_migrator",
            Self::App => "cp_app",
            Self::Scanner => "cp_scanner",
            Self::System => "cp_system",
        }
    }
}

/// Per-transaction RLS GUC scope (`SET LOCAL` via `set_config(..., true)`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DbContext {
    pub user_id: Option<UserId>,
    pub role: Option<Role>,
    pub system_scope: Option<&'static str>,
}

impl DbContext {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            user_id: None,
            role: None,
            system_scope: None,
        }
    }

    #[must_use]
    pub fn for_principal(principal: &AuthPrincipal) -> Self {
        Self {
            user_id: Some(principal.user_id),
            role: Some(principal.role),
            system_scope: None,
        }
    }

    #[must_use]
    pub const fn for_user(user_id: UserId, role: Role) -> Self {
        Self {
            user_id: Some(user_id),
            role: Some(role),
            system_scope: None,
        }
    }

    #[must_use]
    pub const fn auth_scope() -> Self {
        Self::system_scope("auth")
    }

    #[must_use]
    pub const fn scanner_scope() -> Self {
        Self::system_scope("scanner")
    }

    #[must_use]
    pub const fn worker_scope() -> Self {
        Self::system_scope("worker")
    }

    #[must_use]
    pub const fn scheduler_scope() -> Self {
        Self::system_scope("scheduler")
    }

    #[must_use]
    pub const fn backup_scope() -> Self {
        Self::system_scope("backup")
    }

    #[must_use]
    pub const fn archiver_scope() -> Self {
        Self::system_scope("archiver")
    }

    #[must_use]
    pub const fn system_scope(scope: &'static str) -> Self {
        Self {
            user_id: None,
            role: None,
            system_scope: Some(scope),
        }
    }
}

impl From<&AuthPrincipal> for DbContext {
    fn from(principal: &AuthPrincipal) -> Self {
        Self::for_principal(principal)
    }
}

impl From<AuthPrincipal> for DbContext {
    fn from(principal: AuthPrincipal) -> Self {
        Self::for_principal(&principal)
    }
}

impl From<&DbContext> for DbContext {
    fn from(ctx: &DbContext) -> Self {
        ctx.clone()
    }
}

#[derive(Clone, Debug)]
pub struct DbPoolConfig {
    pub database_url: String,
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
    pub statement_timeout: Option<Duration>,
    pub expected_role: Option<DbRole>,
}

impl Default for DbPoolConfig {
    fn default() -> Self {
        Self {
            database_url: String::new(),
            max_connections: 32,
            min_connections: 2,
            acquire_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(300),
            max_lifetime: Duration::from_secs(1800),
            statement_timeout: None,
            expected_role: None,
        }
    }
}

impl DbPoolConfig {
    #[must_use]
    pub fn new(database_url: impl Into<String>) -> Self {
        Self {
            database_url: database_url.into(),
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn with_max_connections(mut self, max_connections: u32) -> Self {
        self.max_connections = max_connections;
        self
    }

    #[must_use]
    pub const fn with_min_connections(mut self, min_connections: u32) -> Self {
        self.min_connections = min_connections;
        self
    }

    #[must_use]
    pub const fn with_acquire_timeout(mut self, acquire_timeout: Duration) -> Self {
        self.acquire_timeout = acquire_timeout;
        self
    }

    #[must_use]
    pub const fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    #[must_use]
    pub const fn with_max_lifetime(mut self, max_lifetime: Duration) -> Self {
        self.max_lifetime = max_lifetime;
        self
    }

    #[must_use]
    pub const fn with_statement_timeout(mut self, statement_timeout: Duration) -> Self {
        self.statement_timeout = Some(statement_timeout);
        self
    }

    #[must_use]
    pub const fn with_expected_role(mut self, role: DbRole) -> Self {
        self.expected_role = Some(role);
        self
    }
}

/// Configuration for the four least-privilege CloudPilot PostgreSQL pools (`A04` / `ID-02`).
#[derive(Clone, Debug)]
pub struct DbPoolsConfig {
    pub migrator: DbPoolConfig,
    pub app: DbPoolConfig,
    pub scanner: DbPoolConfig,
    pub system: DbPoolConfig,
}

impl DbPoolsConfig {
    #[must_use]
    pub fn from_urls(
        migrator_url: impl Into<String>,
        app_url: impl Into<String>,
        scanner_url: impl Into<String>,
        system_url: impl Into<String>,
    ) -> Self {
        Self {
            migrator: DbPoolConfig::new(migrator_url)
                .with_min_connections(0)
                .with_max_connections(4)
                .with_expected_role(DbRole::Migrator),
            app: DbPoolConfig::new(app_url).with_expected_role(DbRole::App),
            scanner: DbPoolConfig::new(scanner_url)
                .with_max_connections(16)
                .with_expected_role(DbRole::Scanner),
            system: DbPoolConfig::new(system_url)
                .with_max_connections(16)
                .with_expected_role(DbRole::System),
        }
    }
}

/// Role-scoped PostgreSQL connection pools with `RESET ALL` release hygiene.
#[derive(Clone, Debug)]
pub struct DbPools {
    pub migrator: PgPool,
    pub app: PgPool,
    pub scanner: PgPool,
    pub system: PgPool,
}

impl DbPools {
    /// Connect all four role-scoped pools (`migrator`, `app`, `scanner`, `system`).
    pub async fn connect(cfg: &DbPoolsConfig) -> CoreResult<Self> {
        let migrator = connect_pool_with_hygiene(&cfg.migrator).await?;
        let app = connect_pool_with_hygiene(&cfg.app).await?;
        let scanner = connect_pool_with_hygiene(&cfg.scanner).await?;
        let system = connect_pool_with_hygiene(&cfg.system).await?;
        Ok(Self {
            migrator,
            app,
            scanner,
            system,
        })
    }

    /// Connect all four pools and verify least-privilege role attributes and forced RLS coverage.
    pub async fn connect_and_verify(cfg: &DbPoolsConfig) -> CoreResult<Self> {
        let pools = Self::connect(cfg).await?;
        verify_role_least_privilege(&pools.app, DbRole::App).await?;
        verify_role_least_privilege(&pools.scanner, DbRole::Scanner).await?;
        verify_role_least_privilege(&pools.system, DbRole::System).await?;
        verify_forced_rls_coverage(&pools.migrator).await?;
        Ok(pools)
    }

    #[must_use]
    pub const fn pool(&self, role: DbRole) -> &PgPool {
        match role {
            DbRole::Migrator => &self.migrator,
            DbRole::App => &self.app,
            DbRole::Scanner => &self.scanner,
            DbRole::System => &self.system,
        }
    }

    /// Run embedded migrations under the migrator pool with advisory lock exclusion.
    pub async fn run_migrations(&self) -> CoreResult<()> {
        run_migrations(&self.migrator).await
    }

    /// Begin a tenant/principal-scoped transaction on the `cp_app` pool.
    pub async fn begin_rls_tx(
        &self,
        ctx: impl Into<DbContext>,
    ) -> CoreResult<Transaction<'_, Postgres>> {
        begin_rls_tx(&self.app, ctx).await
    }

    /// Begin an unauthenticated auth-lookup transaction (`app.system_scope = 'auth'`) on `cp_app`.
    pub async fn begin_auth_context_tx(&self) -> CoreResult<Transaction<'_, Postgres>> {
        begin_auth_context_tx(&self.app).await
    }

    /// Begin a scanner-scoped transaction (`app.system_scope = 'scanner'`) on `cp_scanner`.
    pub async fn begin_scanner_tx(&self) -> CoreResult<Transaction<'_, Postgres>> {
        begin_scanner_tx(&self.scanner).await
    }

    /// Begin a background worker-scoped transaction (`app.system_scope = 'worker'`) on `cp_system`.
    pub async fn begin_worker_tx(&self) -> CoreResult<Transaction<'_, Postgres>> {
        begin_worker_tx(&self.system).await
    }

    /// Begin a scheduler-scoped transaction (`app.system_scope = 'scheduler'`) on `cp_system`.
    pub async fn begin_scheduler_tx(&self) -> CoreResult<Transaction<'_, Postgres>> {
        begin_scheduler_tx(&self.system).await
    }

    /// Begin a backup-scoped transaction (`app.system_scope = 'backup'`) on `cp_system`.
    pub async fn begin_backup_tx(&self) -> CoreResult<Transaction<'_, Postgres>> {
        begin_backup_tx(&self.system).await
    }

    /// Begin an audit-archiver transaction (`app.system_scope = 'archiver'`) on `cp_system`.
    pub async fn begin_archiver_tx(&self) -> CoreResult<Transaction<'_, Postgres>> {
        begin_archiver_tx(&self.system).await
    }

    /// Gracefully close all pools.
    pub async fn close(&self) {
        self.app.close().await;
        self.scanner.close().await;
        self.system.close().await;
        self.migrator.close().await;
    }
}

/// Derive `PgConnectOptions` for a specific CloudPilot role from a base PostgreSQL URL.
pub fn connect_options_for_role(
    base_url: &str,
    role: DbRole,
    password: &str,
) -> CoreResult<PgConnectOptions> {
    let opts = PgConnectOptions::from_str(base_url).map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid database connection string: {e}"),
        )
    })?;
    Ok(opts.username(role.pg_role_name()).password(password))
}

/// Build a `PgPool` from explicit `PgConnectOptions` enforcing `RESET ALL;` on every release.
pub async fn connect_pool_options_with_hygiene(
    mut connect_opts: PgConnectOptions,
    cfg: &DbPoolConfig,
) -> CoreResult<PgPool> {
    if let Some(timeout) = cfg.statement_timeout {
        let ms = timeout.as_millis().max(1);
        connect_opts = connect_opts.options([("statement_timeout", format!("{ms}ms"))]);
    }

    let pool = PgPoolOptions::new()
        .max_connections(cfg.max_connections)
        .min_connections(cfg.min_connections)
        .acquire_timeout(cfg.acquire_timeout)
        .idle_timeout(cfg.idle_timeout)
        .max_lifetime(cfg.max_lifetime)
        .test_before_acquire(true)
        .after_release(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("RESET ALL").execute(conn).await?;
                Ok(true)
            })
        })
        .connect_with(connect_opts)
        .await
        .map_err(|e| {
            CoreError::new(
                ErrorCode::DatabaseError,
                format!("failed to connect pool: {e}"),
            )
        })?;

    if let Some(expected_role) = cfg.expected_role {
        if let Err(err) = verify_role_least_privilege(&pool, expected_role).await {
            pool.close().await;
            return Err(err);
        }
    }

    Ok(pool)
}

/// Build a `PgPool` that enforces `RESET ALL;` on every connection release (`A04` §3).
pub async fn connect_pool_with_hygiene(cfg: &DbPoolConfig) -> CoreResult<PgPool> {
    let connect_opts = PgConnectOptions::from_str(&cfg.database_url).map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("invalid database connection string: {e}"),
        )
    })?;

    connect_pool_options_with_hygiene(connect_opts, cfg).await
}

/// Begin an explicit transaction and apply transaction-local RLS GUCs (`SET LOCAL` via `set_config`).
///
/// Accepts `&DbContext`, `DbContext`, `&AuthPrincipal`, or `AuthPrincipal`.
pub async fn begin_rls_tx<'a>(
    pool: &'a PgPool,
    ctx: impl Into<DbContext>,
) -> CoreResult<Transaction<'a, Postgres>> {
    let ctx = ctx.into();
    if let Some(scope) = ctx.system_scope {
        if !ALLOWED_SYSTEM_SCOPES.contains(&scope) {
            return Err(CoreError::new(
                ErrorCode::ValidationError,
                format!("invalid app.system_scope value: {scope}"),
            ));
        }
    }

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("begin tx failed: {e}")))?;

    let uid = ctx.user_id.map(|u| u.0.to_string()).unwrap_or_default();
    let role = ctx.role.map(|r| r.as_db_str()).unwrap_or_default();
    let scope = ctx.system_scope.unwrap_or_default();
    let target_role = match ctx.system_scope {
        Some("scanner") => DbRole::Scanner.pg_role_name(),
        Some("worker" | "scheduler" | "backup" | "archiver") => DbRole::System.pg_role_name(),
        _ => DbRole::App.pg_role_name(),
    };

    sqlx::query(
        "SELECT set_config('app.current_user_id', $1, true), \
                set_config('app.current_role', $2, true), \
                set_config('app.system_scope', $3, true), \
                CASE \
                    WHEN EXISTS ( \
                        SELECT 1 FROM pg_roles \
                        WHERE rolname = current_user AND (rolsuper OR rolbypassrls) \
                    ) AND EXISTS ( \
                        SELECT 1 FROM pg_roles WHERE rolname = $4 \
                    ) \
                    THEN set_config('role', $4, true) \
                    ELSE current_user::text \
                END",
    )
    .bind(uid)
    .bind(role)
    .bind(scope)
    .bind(target_role)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("failed to set RLS context: {e}"),
        )
    })?;

    Ok(tx)
}

/// Begin an explicit transaction for unauthenticated auth/bootstrap/invite/session lookup (`app.system_scope = 'auth'`).
pub async fn begin_auth_context_tx<'a>(pool: &'a PgPool) -> CoreResult<Transaction<'a, Postgres>> {
    begin_rls_tx(pool, DbContext::auth_scope()).await
}

/// Begin an explicit transaction for AWS discovery & 5-minute traffic collection (`app.system_scope = 'scanner'`).
pub async fn begin_scanner_tx<'a>(pool: &'a PgPool) -> CoreResult<Transaction<'a, Postgres>> {
    begin_rls_tx(pool, DbContext::scanner_scope()).await
}

/// Begin an explicit transaction for background worker/job execution (`app.system_scope = 'worker'`).
pub async fn begin_worker_tx<'a>(pool: &'a PgPool) -> CoreResult<Transaction<'a, Postgres>> {
    begin_rls_tx(pool, DbContext::worker_scope()).await
}

/// Begin an explicit transaction for scheduled task dispatch (`app.system_scope = 'scheduler'`).
pub async fn begin_scheduler_tx<'a>(pool: &'a PgPool) -> CoreResult<Transaction<'a, Postgres>> {
    begin_rls_tx(pool, DbContext::scheduler_scope()).await
}

/// Begin an explicit transaction for backup/reconciliation (`app.system_scope = 'backup'`).
pub async fn begin_backup_tx<'a>(pool: &'a PgPool) -> CoreResult<Transaction<'a, Postgres>> {
    begin_rls_tx(pool, DbContext::backup_scope()).await
}

/// Begin an explicit transaction for audit/retention archival (`app.system_scope = 'archiver'`).
pub async fn begin_archiver_tx<'a>(pool: &'a PgPool) -> CoreResult<Transaction<'a, Postgres>> {
    begin_rls_tx(pool, DbContext::archiver_scope()).await
}

/// Begin an explicit transaction with empty GUCs (strict default-deny verification).
pub async fn begin_default_deny_tx<'a>(pool: &'a PgPool) -> CoreResult<Transaction<'a, Postgres>> {
    begin_rls_tx(pool, DbContext::empty()).await
}

/// Run embedded migrations under the migrator pool (`0001`..`0012`) with explicit PostgreSQL
/// advisory lock mutual exclusion (`OPS-01`) so concurrent startups serialize cleanly.
pub async fn run_migrations(migrator_pool: &PgPool) -> CoreResult<()> {
    let mut conn = migrator_pool.acquire().await.map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("failed to acquire migration connection: {e}"),
        )
    })?;

    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(MIGRATION_ADVISORY_LOCK_KEY)
        .execute(&mut *conn)
        .await
        .map_err(|e| {
            CoreError::new(
                ErrorCode::DatabaseError,
                format!("failed to acquire migration advisory lock: {e}"),
            )
        })?;

    // Migration 0001 issues session-level `SET ROLE cp_migrator;` before SQLx inserts
    // the 0001 record into `_sqlx_migrations`. When invoked by a superuser bootstrap role
    // (e.g. `postgres` on a fresh DB), ensure `cp_migrator` exists and owns `_sqlx_migrations`
    // beforehand so SQLx's post-0001 bookkeeping insert succeeds as `cp_migrator`.
    let is_super: bool = sqlx::query_scalar(
        "SELECT COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false)",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap_or(false);

    if is_super {
        let _ = sqlx::query(
            "DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator') THEN
                    CREATE ROLE cp_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
                END IF;
            END
            $$;",
        )
        .execute(&mut *conn)
        .await;

        let _ = conn.ensure_migrations_table(&MIGRATOR.table_name).await;
        let _ = sqlx::query("ALTER TABLE IF EXISTS public._sqlx_migrations OWNER TO cp_migrator")
            .execute(&mut *conn)
            .await;
    }

    let migrate_res = MIGRATOR.run_direct(None, &mut *conn, false).await;

    if migrate_res.is_ok() {
        // Migration 0001 executes `SET ROLE cp_migrator`. Reset back to the login role so
        // an administrative bootstrap caller can hand over `_sqlx_migrations` ownership to `cp_migrator`.
        let _ = sqlx::query("RESET ROLE").execute(&mut *conn).await;
        let _ = sqlx::query(
            "DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator')
                   AND EXISTS (
                       SELECT 1 FROM pg_class c
                       JOIN pg_namespace n ON n.oid = c.relnamespace
                       WHERE n.nspname = 'public'
                         AND c.relname = '_sqlx_migrations'
                         AND c.relowner <> (SELECT oid FROM pg_roles WHERE rolname = 'cp_migrator')
                   )
                THEN
                    EXECUTE 'ALTER TABLE public._sqlx_migrations OWNER TO cp_migrator';
                END IF;
            EXCEPTION
                WHEN insufficient_privilege THEN
                    NULL;
            END
            $$;",
        )
        .execute(&mut *conn)
        .await;
    }

    let unlock_res = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_ADVISORY_LOCK_KEY)
        .execute(&mut *conn)
        .await;

    migrate_res
        .map_err(|e| CoreError::new(ErrorCode::DatabaseError, format!("migration failed: {e}")))?;

    unlock_res.map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("failed to release migration advisory lock: {e}"),
        )
    })?;

    Ok(())
}

/// Verify all embedded migrations are recorded as successfully applied in `_sqlx_migrations`.
pub async fn verify_migrations_applied(pool: &PgPool) -> CoreResult<usize> {
    let applied_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success = true")
            .fetch_one(pool)
            .await
            .map_err(|e| {
                CoreError::new(
                    ErrorCode::DatabaseError,
                    format!("failed to query _sqlx_migrations: {e}"),
                )
            })?;

    let expected = MIGRATOR.migrations.len();
    if (applied_count as usize) < expected {
        return Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!(
                "incomplete database migrations: applied={applied_count}, expected>={expected}"
            ),
        ));
    }

    Ok(applied_count as usize)
}

/// Introspected PostgreSQL role privilege report for least-privilege verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolePrivilegeReport {
    pub role_name: String,
    pub is_superuser: bool,
    pub bypass_rls: bool,
    pub can_create_db: bool,
    pub can_create_role: bool,
    pub owned_tables_in_public: i64,
    pub is_migrator_member: bool,
}

/// Inspect the current connected PostgreSQL role's privileges and ownership.
pub async fn inspect_role_privileges(pool: &PgPool) -> CoreResult<RolePrivilegeReport> {
    let row = sqlx::query(
        "SELECT
            current_user::text AS role_name,
            r.rolsuper AS is_superuser,
            r.rolbypassrls AS bypass_rls,
            r.rolcreatedb AS can_create_db,
            r.rolcreaterole AS can_create_role,
            (
                SELECT count(*)
                FROM pg_tables t
                WHERE t.schemaname = 'public'
                  AND t.tableowner = current_user
            ) AS owned_tables_in_public,
            CASE
                WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator')
                     AND current_user <> 'cp_migrator'
                THEN pg_has_role(current_user, 'cp_migrator', 'MEMBER')
                ELSE false
            END AS is_migrator_member
         FROM pg_roles r
         WHERE r.rolname = current_user",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("failed to inspect PostgreSQL role privileges: {e}"),
        )
    })?;

    Ok(RolePrivilegeReport {
        role_name: row.get("role_name"),
        is_superuser: row.get("is_superuser"),
        bypass_rls: row.get("bypass_rls"),
        can_create_db: row.get("can_create_db"),
        can_create_role: row.get("can_create_role"),
        owned_tables_in_public: row.get("owned_tables_in_public"),
        is_migrator_member: row.get("is_migrator_member"),
    })
}

/// Verify that the pool is connected as `expected_role` and satisfies least-privilege invariants:
/// `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`, and (for non-migrator roles)
/// non-owner of schema tables and not a member of `cp_migrator`.
pub async fn verify_role_least_privilege(
    pool: &PgPool,
    expected_role: DbRole,
) -> CoreResult<RolePrivilegeReport> {
    let report = inspect_role_privileges(pool).await?;
    let expected_name = expected_role.pg_role_name();

    if report.role_name != expected_name {
        return Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!(
                "unexpected PostgreSQL role: expected {expected_name}, got {}",
                report.role_name
            ),
        ));
    }

    if report.is_superuser || report.bypass_rls || report.can_create_db || report.can_create_role {
        return Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!(
                "PostgreSQL role {expected_name} violates least-privilege attributes: {report:?}"
            ),
        ));
    }

    if expected_role != DbRole::Migrator
        && (report.owned_tables_in_public > 0 || report.is_migrator_member)
    {
        return Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!(
                "PostgreSQL runtime role {expected_name} must not own tables or inherit cp_migrator: {report:?}"
            ),
        ));
    }

    Ok(report)
}

/// Verify that every non-catalog table in schema `public` has both `ENABLE` and `FORCE ROW LEVEL SECURITY`.
pub async fn verify_forced_rls_coverage(pool: &PgPool) -> CoreResult<Vec<String>> {
    let rows = sqlx::query(
        "SELECT c.relname::text AS table_name,
                c.relrowsecurity AS rls_enabled,
                c.relforcerowsecurity AS rls_forced
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public'
           AND c.relkind IN ('r', 'p')
         ORDER BY c.relname",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| {
        CoreError::new(
            ErrorCode::DatabaseError,
            format!("failed to inspect forced RLS coverage: {e}"),
        )
    })?;

    let mut covered = Vec::new();
    let mut missing = Vec::new();

    for row in rows {
        let name: String = row.get("table_name");
        if CATALOG_TABLES_WITHOUT_RLS.contains(&name.as_str()) {
            continue;
        }
        let enabled: bool = row.get("rls_enabled");
        let forced: bool = row.get("rls_forced");
        if enabled && forced {
            covered.push(name);
        } else {
            missing.push(format!("{name}(enabled={enabled},forced={forced})"));
        }
    }

    if !missing.is_empty() {
        return Err(CoreError::new(
            ErrorCode::DatabaseError,
            format!(
                "tables missing ENABLE/FORCE ROW LEVEL SECURITY: {}",
                missing.join(", ")
            ),
        ));
    }

    Ok(covered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cp_core::{AuthIdentityType, UserStatus};
    use uuid::Uuid;

    #[test]
    fn db_role_names_match_migrations() {
        assert_eq!(DbRole::Migrator.pg_role_name(), "cp_migrator");
        assert_eq!(DbRole::App.pg_role_name(), "cp_app");
        assert_eq!(DbRole::Scanner.pg_role_name(), "cp_scanner");
        assert_eq!(DbRole::System.pg_role_name(), "cp_system");
    }

    #[test]
    fn db_context_conversions_and_scopes() {
        let uid = UserId::new_v4();
        let principal = AuthPrincipal {
            user_id: uid,
            external_id: Uuid::new_v4(),
            username: "alice".to_string(),
            role: Role::Member,
            status: UserStatus::Active,
            token_version: 1,
            identity_type: AuthIdentityType::Session,
            session_id: None,
            api_token_id: None,
            scopes: vec!["*".to_string()],
            iana_timezone: "UTC".to_string(),
            mfa_verified: true,
            last_reauth_at: None,
        };

        let from_ref: DbContext = (&principal).into();
        assert_eq!(from_ref.user_id, Some(uid));
        assert_eq!(from_ref.role, Some(Role::Member));
        assert_eq!(from_ref.system_scope, None);

        assert_eq!(DbContext::auth_scope().system_scope, Some("auth"));
        assert_eq!(DbContext::scanner_scope().system_scope, Some("scanner"));
        assert_eq!(DbContext::worker_scope().system_scope, Some("worker"));
        assert_eq!(DbContext::scheduler_scope().system_scope, Some("scheduler"));
        assert_eq!(DbContext::backup_scope().system_scope, Some("backup"));
        assert_eq!(DbContext::archiver_scope().system_scope, Some("archiver"));
        assert_eq!(DbContext::empty(), DbContext::default());
    }

    #[test]
    fn pools_config_assigns_expected_roles() {
        let cfg = DbPoolsConfig::from_urls(
            "postgres://cp_migrator:p@127.0.0.1:5432/cp",
            "postgres://cp_app:p@127.0.0.1:5432/cp",
            "postgres://cp_scanner:p@127.0.0.1:5432/cp",
            "postgres://cp_system:p@127.0.0.1:5432/cp",
        );
        assert_eq!(cfg.migrator.expected_role, Some(DbRole::Migrator));
        assert_eq!(cfg.app.expected_role, Some(DbRole::App));
        assert_eq!(cfg.scanner.expected_role, Some(DbRole::Scanner));
        assert_eq!(cfg.system.expected_role, Some(DbRole::System));
    }

    #[tokio::test]
    async fn invalid_system_scope_is_rejected_before_tx() {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://cp_app:pw@127.0.0.1:5432/cp")
            .expect("lazy pool");
        let err = begin_rls_tx(&pool, DbContext::system_scope("root"))
            .await
            .expect_err("unknown system_scope must fail");
        assert_eq!(err.code, ErrorCode::ValidationError);
    }
}
