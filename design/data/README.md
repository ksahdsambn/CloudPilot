# CloudPilot Data Contract (`design/data/`)

**Task**: A04 (`RT-01`, `ID-02`)  
**Target Engine**: PostgreSQL 17+  
**Primary Consumers**: `B02` (DB / SQLx / Migrations / RLS), `B11` (Benchmark Seed & `PERF-01`), `C02`–`C12`, `D01`–`D36`

---

## 1. Core Data & Type Invariants

| Domain Concept | Contract Representation | Invariant |
| --- | --- | --- |
| **Timestamps** | `timestamptz` | Always stored in UTC; scheduling & UI display carry explicit IANA timezone (`text`). |
| **Traffic Bytes** | `bigint` | Integer bytes (`>= 0`). `NULL` means missing/unavailable — **never** coerced to `0`. |
| **Currency / Money** | `numeric(20,6)` + `currency char(3)` | Fixed-point exact decimal with explicit ISO-4217 currency; never aggregate across currencies. |
| **External IDs** | `external_id uuid UNIQUE DEFAULT gen_random_uuid()` | Unpredictable public identifiers; internal PKs (`uuid` or `bigint IDENTITY`) never leak sequential counts. |
| **Resource Identity** | `(cloud_account_id, region, arn, resource_generation)` | Same-name rebuild creates a new `resource_generation` (or new row + tombstone on prior generation); historical tasks bound to old generation become invalid. |
| **Soft Delete / Tombstone** | `deleted_at timestamptz`, `tombstone_reason text` | Deleted resources retain tombstones, ownership history, traffic ledgers, and audit references. |
| **Optimistic CAS** | `version bigint`, `policy_version bigint`, `schedule_version bigint`, `execution_version bigint` | All concurrent state transitions (circuit breakers, destruction countdowns, jobs, schedules, DNS bindings) use `WHERE version = $expected` CAS updates. |

---

## 2. Least-Privilege Database Roles & Forced RLS (`ID-02`)

All tables, indexes, sequences, functions, and triggers are owned by `cp_migrator`. Application runtime roles are **never** `SUPERUSER`, **never** table owners, and **never** have `BYPASSRLS`.

| Role | Privileges | Permitted `app.system_scope` | Purpose |
| --- | --- | --- | --- |
| `cp_migrator` | Schema owner, DDL | N/A (migrations only) | Runs `sqlx` migrations during startup/upgrade with migration mutex. |
| `cp_app` | DML on operational tables; `SELECT, INSERT` ONLY on `audit_logs`, `cloud_api_logs`, `login_audit_logs`; `SELECT` ONLY on catalog tables | `auth` (pre-login / bootstrap / invite / token lookup only) | Serves HTTP API & UI requests. Cannot spoof `scanner`, `worker`, or `archiver` scopes because RLS helpers bind those scopes to `current_user`. |
| `cp_scanner` | Scoped `SELECT, INSERT, UPDATE` on discovery, catalog, metrics, rollups, shared pool ledger, and append-only `audit_logs`/`cloud_api_logs` | `scanner` | Executes AWS regional inventory sync and 5-minute `GetInstanceMetricData` collection. |
| `cp_system` | DML on operational tables; `SELECT, INSERT, DELETE` (no `UPDATE`) on audit tables | `worker`, `scheduler`, `backup`, `archiver` | Executes persistent job workers, cron/expiry scheduler, outbox dispatcher, backup manifests, and retention archiver. |

### Default-Deny & Role-Scoped RLS Enforcement

Every tenant-scoped, identity, credential, billing, job, notification, and audit table enables **both** `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`:

1. **Unset Context = Default Deny**: Helper functions (`app_current_user_id()`, `app_current_role()`, `app_system_scope()`) use `NULLIF(current_setting(..., true), '')`. If any GUC is unset or empty (`''` after `RESET ALL`), all tenant and admin predicates evaluate to `FALSE`.
2. **Read-Only Role Enforcement**: `app_is_tenant_reader(row_user_id)` permits `('member', 'readonly', 'super_admin')` for `SELECT`, while `app_is_tenant_writer(row_user_id)` permits only `('member', 'super_admin')` for `INSERT`/`UPDATE`/`DELETE`.
3. **Credential, RDP & Raw Billing Isolation**: `cloud_credential_bindings`, `cost_snapshots`, and `credit_balances` deny `member` and `readonly` roles completely at the RLS layer. In `windows_rdp_credentials`, `encrypted_password_data` stores **only** AWS RSA ciphertext (`passwordData`) for `user_custom_key`; `default_managed` plaintext passwords are **never** cached or persisted in the database (fetched on demand after `<5m` re-authentication, displayed once, never logged).
4. **Composite Ownership Foreign Keys**: Child tables (`firewall_rules`, `static_ips`, `snapshots`, `snapshot_policies`, `attached_disks`, `dns_bindings`, `traffic_rules`, `traffic_pool_auto_destroy_grants`, `circuit_breaker_locks`, `maintenance_locks`, `destruction_countdowns`, `automation_schedules`, `ip_rotation_policies`, `ip_rotation_batch_items`, `ip_rotation_runs`, `windows_rdp_credentials`) carry `(tenant_user_id, cloud_account_id)` / `(instance_id, tenant_user_id, resource_generation)` composite FKs referencing `instances` and `user_account_grants`. Unassigned instances (`tenant_user_id IS NULL`) cannot attach tenant child records, and cross-tenant references fail at the constraint level.

---

## 3. Connection Pool Cleanup & Session Hygiene (`RT-01`, `ID-02`)

Because PostgreSQL custom GUCs persist for the lifetime of a connection (unless scoped with `SET LOCAL` inside an explicit transaction):

1. **Every request/worker database operation MUST run inside an explicit transaction** (`BEGIN ... COMMIT` / `ROLLBACK`) and execute at the start of the transaction:
   ```sql
   SELECT
       set_config('app.current_user_id', $1, true),
       set_config('app.current_role',    $2, true),
       set_config('app.system_scope',    $3, true);
   ```
   (`is_local = true` is equivalent to `SET LOCAL`, automatically clearing on `COMMIT` or `ROLLBACK`. **Important PostgreSQL note**: `current_role` is a SQL reserved keyword, so callers MUST use `set_config('app.current_role', $2, true)` or quote the identifier as `SET LOCAL app."current_role" = ...`.)
2. **Mandatory Pool Hygiene (`sqlx::PgPoolOptions::after_release`)**: On **every** connection release back to the pool—especially after query timeout, cancellation, or error—the pool MUST execute:
   ```sql
   RESET ALL;
   ```
   (or `DISCARD ALL;` if prepared statements are not cached across sessions; when using SQLx statement cache, `RESET ALL;` clears all GUCs without dropping prepared statements).
3. **No Ambient Super-Context**: `cp_app` connections never set `app.system_scope` except inside dedicated pre-auth/bootstrap transactions (`app.system_scope = 'auth'`), which are immediately committed/rolled back before returning the connection.

---

## 4. Transaction Boundaries & Reconciliation (`RT-01`, `ID-03`, `JOB-01`)

**Hard Rule**: External AWS SDK, DNS provider HTTP, and Notification HTTP/SMTP calls MUST NEVER run inside an open PostgreSQL transaction.

### 4.1 Mutating Command Pattern (API / UI / Scheduler)

1. **Transaction A (Atomic Intent & Reservation)**:
   - Set `SET LOCAL` RLS context for the authenticated actor.
   - Re-verify authorization (`user_account_grants.status = 'active'`, `user_quotas`, `instances` ownership & protection flags).
   - Check/insert `idempotency_keys` (`actor_user_id, action_type, idempotency_key`); return cached response on exact-digest replay or `409 Conflict` on digest mismatch.
   - Lock `user_quota_counters` (`SELECT ... FOR UPDATE`), reset daily/monthly UTC counters if date/month boundary rolled over, and insert `quota_reservations` (`status = 'reserved'`).
   - Enqueue `jobs` row (`status = 'queued'`, target `resource_generation`, `policy_version`).
   - Append `audit_logs` row (`outcome = 'intent'`).
   - `COMMIT`.
2. **Out-of-Transaction Execution (Worker)**:
   - Worker (`cp_system` with `app.system_scope = 'worker'`) claims job via `FOR UPDATE SKIP LOCKED`, increments `execution_version`, acquires `resource_mutex_locks (resource_type, resource_id)`, and commits lease claim.
   - Re-checks current DB authorization, `instances.resource_generation`, `destroy_protected`, `manual_lock`, and `circuit_breaker_locked` before invoking external API.
   - Executes single AWS / DNS call outside any DB transaction (SDK implicit retries disabled for non-idempotent mutations).
3. **Transaction B (Convergence & Outbox)**:
   - Verify `execution_version = $expected` and valid lease before writing state.
   - On success: update `instances` / companion resource, convert `quota_reservations` to `committed`, update `jobs` to `succeeded`, insert `notification_outbox` event, append `audit_logs` (`outcome = 'succeeded'`).
   - On definite failure before cloud mutation: release `quota_reservations` (`released`), decrement reserved counters, mark `jobs` `failed`, append `audit_logs`.
   - On network timeout / `unknown_outcome`: mark `jobs.status = 'unknown_outcome'` and `quota_reservations.status = 'reconciling_unknown'`; **retain** quota reservation until reconciliation verifies via `cloud_operation_id`, `instance_creation_plans.cloud_name`, `managed_tags`, or `Describe/GetInstances`.
   - If cloud mutation succeeded (`CreateInstances` / `DeleteInstance` / `StopInstance`) and local DB commit fails: startup/periodic reconciler scans `unknown_outcome` jobs & `instance_creation_plans` in read-only discovery first before resuming mutations.

### 4.2 Post-Backup-Restore Safe Mode (`OPS-02`)

After restoring from backup:
- `system_reconciliation_state.mutations_paused` is set `true`, all existing `user_sessions` and `reauth_confirmations` are invalidated, and `user_account_grants` with uncertain revocation history are frozen (`status = 'frozen'`).
- Background workers refuse to claim mutating jobs until an admin completes read-only AWS/DNS reconciliation and clears `mutations_paused`.

---

## 5. Retention, Archival & `PERF-01` Strategy

### 5.1 Retention & Archival Rules (`LOG-01`, `NET-01`, `OPS-02`)

- **Default Retention (`data_retention_policies`)**:
  - `traffic_metric_buckets_300s`: 45 days (`require_billing_archive = true`)
  - `traffic_rollups_hourly`: 365 days (`require_billing_archive = true`)
  - `traffic_rollups_daily`: 1095 days (3 years)
  - `audit_logs`: 365 days
  - `cloud_api_logs`: 90 days
  - `login_audit_logs`: 180 days
  - `jobs` / `notification_outbox`: 90 days (only terminal rows; `idempotency_keys` never pruned before `expires_at >= terminal_at + interval '24 hours'`)
  - `backup_records`: 30 days (minimum 7 valid backups retained)
- **Billing Archive Gate**: `traffic_metric_buckets_300s` and `traffic_rollups_hourly` for a closed `billing_period_month` CANNOT be pruned unless `billing_period_archives` has `archive_status = 'archived_verified'` for that month.
- **Audit Immutability**: `cp_app` and `cp_scanner` have `REVOKE UPDATE, DELETE, TRUNCATE` on `audit_logs`, `cloud_api_logs`, and `login_audit_logs`. Trigger `fn_enforce_append_only_audit()` additionally blocks `UPDATE`/`DELETE` unless executed by `cp_system` with `SET LOCAL app.system_scope = 'archiver'`.

### 5.2 `PERF-01` Indexing & Pre-Aggregates

Target baseline: 100 users, 20 accounts, 1,000 instances, 30d hourly rollups (~720k rows), 7d 300s paired buckets (~2.0M rows), 1,000,000 `audit_logs` rows, 200 RPS reads + 10 RPS writes.

- **50-Row Paginated List (50% traffic)**: `idx_instances_tenant_list` `(tenant_user_id, created_at DESC, id DESC) WHERE deleted_at IS NULL` and `idx_instances_admin_list` enable deterministic keyset/limit index scans without scanning tombstones.
- **Instance Detail (25% traffic)**: Primary key lookup on `instances` plus covering indexes on `firewall_rules`, `dns_bindings`, `traffic_rules`, `traffic_rule_tiers`, and `idx_jobs_instance_recent`.
- **Overview (15% traffic)**: `overview_user_aggregates` (keyed by `tenant_user_id`, RLS-isolated) and `overview_global_aggregates` store pre-aggregated instance counts, alerts, active jobs, and current-month bytes/cost, giving single-row PK reads (`p95 << 250ms`) instead of aggregating 2M buckets per request.
- **30-Day Instance Chart (10% traffic)**: `uq_rollup_hourly_key` `(instance_id, resource_generation, billing_period_month, bucket_start)` and `idx_rollup_hourly_inst_range` `(instance_id, resource_generation, bucket_start DESC)` deliver 720-row range scans directly from index order.
- **1M Audit Rows**: `idx_audit_logs_beneficiary` `(beneficiary_user_id, occurred_at DESC, id DESC)` and `idx_audit_logs_timeline` `(occurred_at DESC, id DESC)` keep both tenant-scoped RLS queries and admin global queries strictly index-driven.

---

## 6. Frozen Migration Ordering (`0001` .. `0012`)

Task `B02` must split `schema.sql` into `migrations/` using the exact numbered order below so dependencies, ownership, triggers, and RLS policies apply atomically and deterministically:

| Order | Migration File | Contents |
| --- | --- | --- |
| `0001` | `0001_roles_and_schema.sql` | Create/harden `cp_migrator`, `cp_app`, `cp_scanner`, `cp_system`; lock down `public` schema ownership. |
| `0002` | `0002_rls_helpers_and_audit_fn.sql` | `app_current_*`, `app_is_*`, `fn_enforce_append_only_audit()`, `fn_touch_updated_at()`. |
| `0003` | `0003_identity_and_auth.sql` | `users` (+ last super_admin trigger), `system_bootstrap_state`, `setup_tokens`, `user_invites`, `user_password_resets`, MFA (`totp`, `passkeys`, `recovery_codes`), `user_sessions`, `api_tokens`, `reauth_confirmations`, `login_rate_limits`. |
| `0004` | `0004_accounts_grants_quotas_catalog.sql` | `cloud_accounts`, `cloud_credential_bindings`, `cloud_account_permission_checks`, `cloud_region_sync_states`, `cloud_service_quotas`, `bundle_equivalence_groups`, `lightsail_catalog_*`, `user_account_grants`, `user_quotas`, `user_quota_counters`, `quota_reservations`. |
| `0005` | `0005_compute_and_companions.sql` | `instances` (composite ownership constraints), `instance_ownership_history`, `instance_ip_history`, `instance_templates`, `ssh_keys`, `static_ips`, `firewall_*`, `snapshots`, `snapshot_policies`, `attached_disks`, `windows_rdp_credentials`, `instance_creation_*`. |
| `0006` | `0006_traffic_metering_and_breakers.sql` | `traffic_metric_buckets_300s`, `traffic_pending_verification_ledger`, `traffic_rollups_{hourly,daily,monthly}`, `traffic_shared_pool_ledger`, `traffic_rules`, `traffic_rule_tiers`, `traffic_pool_auto_destroy_grants`, `traffic_threshold_events`, `circuit_breaker_locks`, `maintenance_locks`, `destruction_countdowns`. |
| `0007` | `0007_jobs_schedules_ip_rotation.sql` | `job_batches`, `jobs`, `resource_mutex_locks`, `idempotency_keys`, `automation_schedules`, `ip_rotation_policies`, `ip_rotation_batches`, `ip_rotation_batch_items`, `ip_rotation_runs`. |
| `0008` | `0008_dns_ddns.sql` | `dns_providers`, `dns_zone_grants`, `dns_bindings`, `dns_managed_records`. |
| `0009` | `0009_cost_credits_budgets.sql` | `cost_snapshots`, `credit_balances`, `cost_budgets`, `user_cost_allocations`. |
| `0010` | `0010_notifications_outbox.sql` | `egress_allowlist_cidrs`, `notification_channels`, `notification_subscriptions`, `notification_outbox`. |
| `0011` | `0011_audit_backups_retention_overview.sql` | `audit_logs`, `cloud_api_logs`, `login_audit_logs`, `backup_records`, `system_reconciliation_state`, `data_retention_policies`, `billing_period_archives`, `overview_{user,global}_aggregates`. |
| `0012` | `0012_rls_policies_and_grants.sql` | `ENABLE/FORCE ROW LEVEL SECURITY` on all protected tables, default-deny & role-scoped policies, least-privilege `GRANT`/`REVOKE`. |
