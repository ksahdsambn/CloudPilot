# CloudPilot Persistent Job Lifecycle, Fencing, Concurrency, and Recovery Specification

- **Task**: `A06` (`JOB-01`, `RT-01`, `ID-02`, `ID-03`, `VM-01`..`VM-03`, `API-01`, `OPS-02`, `PERF-01`)
- **Consumers**: `C06` (jobs), `C12` (commands), `C03` (quotas), `C07` (audit), `C09` (backup/restore), `D01`..`D03`, `D09`, `D28`..`D30`
- **Core Invariant**: Database transactions and external AWS API calls are strictly separated (`RT-01`). All writes pass through the unified command entry (`C12`) which atomically commits authorization check, quota reservation, lock check, audit intent, idempotency record, job row, and outbox notifications in one PostgreSQL transaction; workers execute AWS calls outside transactions using `execution_version` fencing and per-resource mutexes.

---

## 1. Job States & Checkpoint Model

### 1.1 Primary States (`job_status`)

| State | Classification | Meaning | Holds Resource Mutex? | Holds Quota Reservation? |
| --- | --- | --- | --- | --- |
| `queued` | Non-terminal (claimable) | Enqueued in PostgreSQL inside command transaction; awaiting worker claim & resource mutex. | No | Yes (if quota-bearing) |
| `running` | Non-terminal (leased) | Claimed by an active worker with valid lease & `execution_version`; executing pre-flight checks or preparing step. | Yes | Yes |
| `waiting_cloud` | Non-terminal (leased / async) | External AWS mutation/operation submitted (or polling `GetOperations` / instance state); awaiting cloud completion. | Yes | Yes |
| `waiting_verification` | Non-terminal (paused / reconcile) | Unconfirmed or suspended state requiring reconciliation or admin decision (e.g., network timeout on non-idempotent call, missed destruction window >10m, insufficient sealed evidence, backup-restore reconcile). | Released on pause (re-acquired on resume) OR held as `reconcile_hold` until resolved | Yes (retained until verified) |
| `retrying` | Non-terminal (backoff) | Transient failure on an idempotent/safe-to-retry step; waiting until `next_run_at <= now()` within retry/deadline budget. | Released during backoff (or retained if mid-sequence step lock policy applies; see §4) | Yes |
| `succeeded` | Terminal | All steps & post-checks completed; cloud and local state converged. | No (released) | Converted to `committed` or `released` per resource |
| `failed` | Terminal (admin-retryable via new/cloned attempt) | Definite non-retryable failure (e.g., permanent IAM denial, pre-flight validation failure, retry/deadline budget exhausted before irreversible call). | No (released) | Released (`released`) |
| `cancelled` | Terminal | Cancelled before irreversible point via CAS (user cancel, user revocation, superseded generation, or countdown abort). | No (released) | Released (`released`) |
| `unknown_outcome` | Paused-Terminal / Escalated | Reconciliation could not confirm whether a non-idempotent cloud mutation took effect (e.g., `CreateInstances`/`DeleteInstance`/`StopInstance`/`StartInstance` timed out and AWS status/operations inconclusive or credentials revoked mid-flight). **Never blindly replayed**; requires admin resolution or backup-restore reconciliation. | No (released; resource marked `reconciliation_required` blocking new mutations) | **Retained (`unknown_held`)** until resolved (`ID-03`) |

### 1.2 Persisted Checkpoint & Execution Metadata

Every job persists:
- `job_id` (`jobs.id` UUID), `batch_id` (nullable), `action_type`, `priority_lane` (`0..3`: `0` protection_critical > `1` interactive > `2` scheduled > `3` background_collect), `actor_user_id`, `tenant_user_id`
- `instance_id`, `target_resource_generation`, `cloud_account_id`, `region`
- `execution_version` (`BIGINT`, monotonically incremented on every claim/reclaim)
- `lease_owner`, `lease_expires_at`, `heartbeat_at`
- `step_name` (e.g., `preflight`, `action_intent`, `aws_submit`, `aws_poll`, `post_verify`, `dns_sync`, `cleanup`)
- `attempt_count`, `max_attempts`, `deadline_at`
- `action_intent_written` (`BOOLEAN`), `action_intent_id` (text/UUID), `cloud_operation_id` (nullable), `aws_request_id` (nullable), `input_ref` (`JSONB`), `cloud_result` (`JSONB`)
- `dedupe_key` (nullable)

---

## 2. Job Lifecycle State Transition Table

> **Rule**: Every transition from a leased state (`running`, `waiting_cloud`) MUST use `WHERE id = $job_id AND status = $expected_status AND execution_version = $expected_version`. Zero updated rows triggers `StaleExecutorAbort` without side effects.

| Edge ID | From State | Event / Trigger | To State | Guard Conditions | Irreversible Point | Failure Recovery Path | Audit Event Emitted |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `J-01` | `(none)` | Command enqueue (`C12`) | `queued` | Actor authorized (`ID-02`); idempotency/dedup key does not conflict (`409` if conflict); quota reservation succeeds (`ID-03`); resource not `tombstoned`; target generation matches; confirmation token valid if high-risk. | DB transaction commit of job + quota reservation + audit intent. | If DB tx fails/rolls back, no job/reservation exists; client receives error and may safely retry with same `Idempotency-Key`. | `job.enqueued` (with `audit_intent_id`, `request_id`) |
| `J-02` | `queued` | Worker claim (`SKIP LOCKED`) | `running` | `system_mode == 'normal'`; `next_run_at <= now()`; job not cancelled; resource mutex acquired (`resource_locks` free or held by this job); worker increments `execution_version = execution_version + 1` and sets `lease_expires_at`. | None (lease claim is recoverable on expiry). | If mutex contended, skip row or defer `next_run_at` without burning `step_attempt`. If claim tx fails, job remains `queued`. | `job.claimed` |
| `J-03` | `queued` | Cancel request / user revocation (`ID-01`) / resource superseded (`VM-03`) | `cancelled` | CAS `WHERE status = 'queued' AND version = $v` succeeds; caller authorized (or system revocation/generation change). | `cancelled` terminal commit (cannot be claimed). | If concurrent claim (`J-02`) won CAS, cancel returns `409` or re-targets `running` pre-intent check (`J-08`). | `job.cancelled` |
| `J-04` | `running` | Pre-flight check fails (authz revoked, lock active, ARN/generation mismatch, policy version stale) | `failed` | `execution_version` matches; failure is deterministic/permanent before any AWS mutation call; release resource mutex and quota reservation. | None (no AWS mutation invoked). | Admin/user inspects failure reason in audit/UI; may issue a fresh request after fixing precondition. | `job.failed_preflight` |
| `J-05` | `running` | Action intent committed & non-idempotent/async AWS call submitted | `waiting_cloud` | `execution_version` matches; re-verified authz, ARN, generation, locks, credentials; `action_intent_written = true` persisted BEFORE AWS HTTP call; AWS returned `OperationId` or accepted async submission. | **Irreversible Point**: `action_intent_written = true` + external AWS mutation request dispatched. | If DB update to `waiting_cloud` fails after AWS call succeeded, reaper/crash recovery uses `action_intent_id` + AWS `GetOperations`/resource state to reconcile (`J-17`). | `job.aws_submitted` (with `aws_request_id`, `cloud_operation_id`) |
| `J-06` | `running` | Synchronous/idempotent read or local-only step succeeds | `succeeded` | `execution_version` matches; all steps complete; quota reservation finalized; resource mutex released. | DB commit of final state & converged resource snapshot. | If post-commit outbox enqueue fails, transactional outbox ensures notification commits atomically with `succeeded`. | `job.succeeded` |
| `J-07` | `running` | Transient pre-submit error (rate limit 429, 5xx before request sent, STS refresh backoff, temporary DB error) | `retrying` | `execution_version` matches; `action_intent_written == false` (no non-idempotent AWS mutation dispatched); `step_attempt < max_attempts` AND `now() + backoff < deadline_at`. | None (no AWS side effect occurred). | Exponential backoff with jitter clamped to `deadline_at`; mutex released (or held only if mid-multi-step sequence requires isolation—see §4); reaper/worker re-claims at `next_run_at`. | `job.retry_scheduled` |
| `J-08` | `running` | Cancel request received BEFORE `action_intent_written` | `cancelled` | `execution_version` matches AND `action_intent_written == false`; CAS flips status to `cancelled` and releases mutex + quota reservation. | `cancelled` terminal commit. | If worker already flipped `action_intent_written = true` (`J-05`), cancel MUST be rejected with `409 Conflict` (`cancel_rejected_past_irreversible_point`). | `job.cancelled` |
| `J-09` | `running` | Network timeout / ambiguous response during non-idempotent AWS submit | `waiting_verification` | `execution_version` matches; `action_intent_written == true`; AWS response missing, 5xx ambiguous, or client HTTP 30s timeout hit; SDK implicit retry is OFF. | **Irreversible Point**: External AWS mutation may have executed. | Enters read-only verification (`J-17` / `J-18`); **never blindly re-submits** mutation. Holds quota reservation. | `job.entered_verification` (`reason=ambiguous_submit`) |
| `J-10` | `running` | Permanent AWS/IAM error (`AccessDenied`, `InvalidInputException`, `NotFoundException` before mutation) or retry budget exhausted before submit | `failed` | `execution_version` matches; error classified permanent OR (`step_attempt >= max_attempts` or `now() >= deadline_at`) with confirmed no cloud mutation. | None (no cloud mutation occurred; quota released). | Release mutex and quota reservation; emit admin/user alert with AWS Request ID and sanitized cause. | `job.failed` |
| `J-11` | `retrying` | Backoff elapsed (`next_run_at <= now()`) & worker claims | `running` | `system_mode == 'normal'`; `execution_version` incremented; `now() < deadline_at`; resource mutex re-acquired; actor still active/authorized. | None (checkpointed step resumed). | If actor was revoked or target superseded while in `retrying`, immediately transition to `cancelled` (`J-12`) instead of running. | `job.resumed_from_retry` |
| `J-12` | `retrying` | Cancel request / user revocation / deadline expired in backoff | `cancelled` (on cancel/revoke) OR `failed` (on deadline) | CAS `WHERE status = 'retrying' AND version = $v` succeeds; `action_intent_written == false`. | Terminal commit; quota reservation released. | If `retrying` was triggered after an earlier step already mutated cloud (e.g., DNS retry after IP rotation), only safe cleanup/DNS step cancels or fails; instance state stays intact (`JOB-03`). | `job.cancelled` / `job.failed_deadline` |
| `J-13` | `waiting_cloud` | AWS `Operation` / state poll returns `Succeeded` & post-verify passes | `succeeded` | `execution_version` matches; AWS resource state, ARN, generation, and post-conditions verified; quota finalized (`committed` or `released` on delete); mutex released. | Cloud mutation already irreversible; local convergence committed. | If post-verify (e.g., DNS sync or SSH/RDP check) partially fails on a multi-step job (like `VM-01` create or `JOB-03` IP rotation), transition to `succeeded_with_repairable_subtask` or retry ONLY the independent post-step (`J-14`), never re-creating/re-deleting. | `job.succeeded` |
| `J-14` | `waiting_cloud` | Poll read-only call (`GetOperations`/`GetInstance`) transient error/429 | `waiting_cloud` (self-loop, lease renewed) or `retrying` (if poll backoff > lease) | `execution_version` matches; poll error is read-only (`15s` timeout, max 4 attempts per poll cycle); total async poll `deadline_at` not exceeded. | Cloud mutation already dispatched; polling is read-only. | Retry ONLY the read-only status query with bounded backoff; never re-dispatch the mutation. | `job.cloud_poll_retried` |
| `J-15` | `waiting_cloud` | AWS `Operation` explicitly returns `Failed` (confirmed no side effect) | `failed` | `execution_version` matches; AWS operation status is terminal `Failed`; confirmed resource state unchanged; mutex and quota reservation released. | None (AWS confirmed failure). | If AWS returned `Failed` on a multi-step job after an earlier side effect (e.g., `StopInstance` ok, `StartInstance` failed), reconcile actual cloud state and park in `waiting_verification` or `failed` with accurate cloud state synced (`J-17`). | `job.failed_cloud_operation` |
| `J-16` | `waiting_cloud` | Async poll deadline exceeded OR credentials disabled/revoked mid-flight (`AWS-01`) | `waiting_verification` | `execution_version` matches (or reaper on expiry); async `deadline_at` reached or credential state changed to `disabled`/`revoked` while `action_intent_written == true`. | Cloud mutation dispatched; outcome unconfirmed locally. | Release mutex only if moving to `reconcile_hold`; notify admin; wait for read-only verification (`J-18`/`J-19`). | `job.poll_deadline_or_cred_paused` |
| `J-17` | `running` / `waiting_cloud` | Lease expired (worker crash) & reaper inspects `action_intent_written` | `queued` (if `action_intent_written == false`) OR `waiting_verification` (if `action_intent_written == true`) | `lease_expires_at < now()` AND reaper atomically increments `execution_version = execution_version + 1` via CAS. | If `action_intent_written == true`, irreversible boundary may have been crossed. | Stale worker fenced by `execution_version`; if intent was NOT written, safely re-queue (`queued`); if intent WAS written, MUST verify cloud state first (`waiting_verification`). | `job.lease_expired_recovered` |
| `J-18` | `waiting_verification` | Read-only reconciliation confirms AWS outcome succeeded | `succeeded` (or `cleaning_up` sub-step) | Read-only AWS check (`GetOperations` by `cloud_operation_id` + `GetInstance` by ARN/tags/`ResourceID`) proves intended mutation completed; `execution_version` incremented on claim; resource & quota ledger reconciled. | Cloud mutation confirmed; local state & ledger converged. | If local post-cleanup (e.g., DNS withdrawal after confirmed delete) is still pending, execute ONLY cleanup step before marking `succeeded`. | `job.reconciled_succeeded` |
| `J-19` | `waiting_verification` | Read-only reconciliation confirms AWS mutation did NOT happen | `failed` (or `cancelled` if pre-notice/window expired) | Read-only AWS check proves operation failed/never existed AND resource state/generation unchanged; quota reservation released (`released`); mutex/hold released. | None (confirmed no cloud mutation). | Release quota & lock; notify admin/actor that reconciliation confirmed no cloud change occurred. | `job.reconciled_no_effect` |
| `J-20` | `waiting_verification` | Reconciliation inconclusive / AWS access denied / verification timeout exhausted | `unknown_outcome` | Read-only reconciliation exhausted attempts OR AWS returns `AccessDenied`/missing creds OR identity ambiguity (`ARN`/generation conflict) cannot be resolved automatically. | **Irreversible Pause**: Automated mutation halted; resource quarantined (`reconciliation_required`). | **Hold quota reservation (`unknown_held`)**; emit high-severity alert to admin; block new mutations on resource until admin resolves (`J-21`/`J-22`). | `job.escalated_unknown_outcome` |
| `J-21` | `unknown_outcome` | Admin runs manual/backup-restore reconciliation & confirms cloud state | `succeeded` OR `failed` | Caller is `super_admin` (with 5-min re-auth if mutating local ownership/quota); verified against current AWS state or explicit admin resolution record with evidence. | Resolution committed to resource ledger & quota state. | If reconciled `succeeded`, finalize quota & sync instance; if reconciled `failed` (no cloud effect), release `unknown_held` quota reservation. | `job.unknown_resolved_by_admin` |
| `J-22` | `failed` | Admin/user triggers explicit manual retry (`JOB-01`) | `queued` | Only allowed when `status == 'failed'` AND failure is pre-irreversible or repairable post-step; re-checks full authz, quota, locks, and creates a new attempt or resets `step_attempt = 0` with fresh `execution_version` & `deadline_at`. | New enqueue transaction committed. | Note: `unknown_outcome` CANNOT be directly retried without first reconciling via `J-21` (prevents blind replay). | `job.manual_retry_queued` |
| `J-23` | `running` / `waiting_cloud` | Graceful shutdown (`SIGTERM`) | `queued` (if pre-intent) OR `waiting_verification` (if post-intent) | Worker stops claiming new jobs, flushes current step checkpoint, and voluntarily yields lease (`execution_version + 1`, `lease_owner = NULL`) before process exit. | Preserves `action_intent_written` checkpoint across restarts. | On next boot, new worker resumes `queued` or reconciles `waiting_verification` cleanly without duplicate AWS calls. | `job.yielded_on_shutdown` |

---

## 3. Lease Heartbeat & `execution_version` Fencing Protocol

### 3.1 Parameters & Defaults

| Parameter | Default | Configurability | Purpose |
| --- | --- | --- | --- |
| `lease_ttl` | `60s` | Configurable (`30s..300s`) | Maximum time a worker may hold a lease without heartbeat renewal. |
| `heartbeat_interval` | `15s` (`lease_ttl / 4`) | Derived / configurable | Periodic lease extension while worker is alive. |
| `reaper_scan_interval` | `10s` | Configurable | Reaper frequency scanning `lease_expires_at < now()`. |
| `read_only_timeout` | `15s`, max `4` attempts | Configurable (`JOB-01`) | Single read-only AWS API call timeout & retry cap. |
| `mutation_timeout` | `30s`, SDK retries = `0` | Configurable (`JOB-01`) | Single mutating AWS API call timeout; SDK implicit retry strictly disabled. |
| `idempotency_retention` | `24h` post-terminal | Configurable (`>= 24h`) | Minimum retention of `Idempotency-Key` records after `succeeded`/`failed`/`cancelled`. |

### 3.2 Atomic Claim & Fencing Rules

1. **Claim**:
   ```sql
   WITH candidate AS (
     SELECT j.id
     FROM jobs j
     WHERE j.status IN ('queued', 'retrying')
       AND j.next_run_at <= now()
       AND NOT (SELECT mutations_paused FROM system_reconciliation_state WHERE singleton_id = 1)
       AND NOT EXISTS (
         SELECT 1 FROM resource_mutex_locks rml
         WHERE rml.resource_type = 'instance'
           AND rml.resource_id = j.instance_id
           AND rml.job_id <> j.id
       )
     ORDER BY j.priority_lane ASC, j.priority DESC, j.next_run_at ASC, j.created_at ASC
     FOR UPDATE OF j SKIP LOCKED
     LIMIT 1
   )
   UPDATE jobs j
   SET status = 'running',
       execution_version = j.execution_version + 1,
       lease_owner = $worker_id,
       lease_expires_at = now() + $lease_ttl,
       heartbeat_at = now(),
       started_at = COALESCE(j.started_at, now())
   FROM candidate
   WHERE j.id = candidate.id
   RETURNING j.*;
   ```
   *(In the same transaction, `INSERT INTO resource_mutex_locks (resource_type, resource_id, job_id, execution_version, lease_expires_at) ... ON CONFLICT DO NOTHING` verifies exclusive mutex ownership; if conflict occurs, rollback claim transaction and skip.)*

2. **Heartbeat Renewal**:
   - Executed every `15s` in a separate lightweight DB call:
     `UPDATE jobs SET lease_expires_at = now() + $lease_ttl, heartbeat_at = now() WHERE id = $1 AND execution_version = $2 AND status IN ('running', 'waiting_cloud')`.
   - If `rows_affected == 0` (lease was stolen/reaped or job was cancelled/paused): the worker MUST immediately cancel its local tokio `CancellationToken` for this job and MUST NOT issue any further AWS calls or DB writes.

3. **Fenced Checkpoint & Terminal Write**:
   - Every checkpoint (`action_intent_written = true`, `cloud_operation_id`, `cloud_result_json`) and terminal status transition MUST predicate on `WHERE id = $1 AND execution_version = $2`.
   - This guarantees a GC-paused or partitioned old worker can never overwrite a newer executor's reconciliation or terminal state.

---

## 4. Per-Resource Mutex Lock & Priority Scheduling

### 4.1 Per-Resource Mutex Table (`resource_mutex_locks`)

- Keyed by `resource_id` (plus secondary lock key on `(aws_account_id, region, cloud_name)` during creation/adoption before `resource_id` is fully bound).
- **Invariant**: At most **one** mutating job may hold the mutex for a `resource_id` at any instant (`JOB-01`, `VM-02`).
- **Exception for Read-Only Monitoring**: Periodic metric collection (`NET-01`) and read-only inventory sync (`AWS-02`) do NOT acquire mutating `resource_locks`, allowing telemetry to continue while a long `waiting_cloud` or `countdown` job exists.
- **Lock Lifecycle**:

| Edge ID | From Lock State | Trigger | To Lock State | Guard Conditions | Irreversible Point | Failure Recovery Path | Audit Event Emitted |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `RL-01` | `unlocked` | Worker claims mutating job (`J-02`) | `held(job_id, exec_ver)` | Resource not in `reconciliation_required` (unless job is `reconcile_job`); no existing row in `resource_locks`. | DB commit of claim + lock row. | On unique violation (`23505`), worker rolls back claim; job stays `queued`. | `resource_lock.acquired` |
| `RL-02` | `held(job_id, exec_ver)` | Job enters `retrying` (pre-intent) or `waiting_verification` | `unlocked` (or `reconcile_hold` if `unknown_outcome`) | `execution_version` matches; no active AWS poll in progress. | Lock delete/release commit. | If entering `unknown_outcome`, sets `instances.reconciliation_required = true` atomically so new mutations are blocked without holding a live worker lease. | `resource_lock.released_on_pause` |
| `RL-03` | `held(job_id, exec_ver)` | Job reaches terminal state (`succeeded`, `failed`, `cancelled`) | `unlocked` | `execution_version` matches; terminal status committed in same DB tx. | Lock row deleted in same tx as terminal job status. | If lock orphan remains after crash (job already terminal), reaper cleans orphan row where `jobs.status IN ('succeeded','failed','cancelled')`. | `resource_lock.released` |
| `RL-04` | `held(job_id, old_ver)` | Reaper reclaims expired lease (`J-17`) | `unlocked` (if moved to `queued`/`waiting_verification`) OR `held(reconcile_job, new_ver)` | `jobs.lease_expires_at < now()` AND reaper CAS increments `execution_version`. | Reaper CAS commit. | Old worker fenced by `execution_version`; cannot release or re-acquire under `old_ver`. | `resource_lock.reclaimed` |

### 4.2 Priority & Concurrency Budget (`PERF-01`, `JOB-02`)

- **Priority Lanes** (`priority_rank`):
  1. `0` — Protection & Safety Actions (`traffic_breaker_stop`, `controlled_start_15m_restop`, `revocation_cancel`)
  2. `1` — Interactive User/Admin Actions (`start`, `stop`, `reboot`, `create`, `manual_destroy`, `manual_rotate_ip`)
  3. `2` — Scheduled Rules & Auto-Destruction (`scheduled_action`, `auto_destroy_commit`, `auto_rotate_ip`)
  4. `3` — Background Sync & Batch Fill (`inventory_sync`, `metric_collect`, `dns_reconcile`)
- Bounded concurrency pools per `(aws_account_id, region, job_type)` prevent interactive and protection tasks from starving behind bulk collection.

---

## 5. Idempotency & Deduplication State Machine

### 5.1 Client Write `Idempotency-Key` (`API-01`, `JOB-01`)

Scoped uniquely by `(actor_id, action_name, idempotency_key)`.

| Edge ID | From State | Trigger | To State | Guard Conditions | Irreversible Point | Failure Recovery Path | Audit Event Emitted |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `IDEMP-01` | `(none)` | First `POST` with `Idempotency-Key` | `in_flight` (committed atomically with `queued` job or sync response) | Key non-empty, valid length; actor authenticated & authorized; `request_digest` computed over canonicalized path + body. | Atomic DB commit alongside job enqueue & quota reservation. | If DB tx rolls back, key is not stored; client retries safely. | `idempotency.recorded` |
| `IDEMP-02` | `in_flight` / `completed` | Replay with SAME `(actor_id, action_name, idempotency_key)` and SAME `request_digest` | `in_flight` / `completed` (no state change) | **Re-verify current actor authorization** (`API-01` rule: if actor was disabled/revoked since first call, return `401`/`403` instead of replaying!). | Original enqueue commit (never duplicates job). | Returns original `job_id` / `batch_id` (`202` or cached sync result) with zero new side effects. | `idempotency.replayed` |
| `IDEMP-03` | `in_flight` / `completed` | Replay with SAME `(actor_id, action_name, idempotency_key)` and DIFFERENT `request_digest` | `conflict_rejected` (record unchanged) | `existing.request_digest != incoming.request_digest`. | None (read-only rejection). | Returns `409 Conflict` (`idempotency_key_payload_mismatch`). | `idempotency.conflict_409` |
| `IDEMP-04` | `completed` | Retention sweeper runs after `terminal_at + 24h` | `purged` | Associated job/batch is in terminal state (`succeeded`, `failed`, `cancelled`) for `>= 24 hours` (default). | Deletion of expired idempotency row. | Never purge while job is non-terminal or `unknown_outcome`. | `idempotency.purged` |

### 5.2 Schedule & Threshold Deduplication Keys

- **Schedule Trigger Dedup**: `UNIQUE (rule_id, rule_version, target_resource_id, scheduled_at_utc)`. Prevents double-enqueue across scheduler ticks, DST fall-back repeated local hours, or leader failover (`JOB-02`).
- **Threshold Alert/Action Dedup**: `UNIQUE (scope_type, scope_id, billing_cycle_utc, rule_level, event_generation)`. Crossing multiple tiers in one sample coalesces alerts while firing each distinct action at most once per `event_generation` (`NET-03`).
- **High-Risk Confirmation Token (`confirm_token`)**: Bound to `(actor_id, resource_generation_set, action_name, params_digest)`, TTL `5 minutes`, single-use atomic `UPDATE confirmation_tokens SET consumed_at = now() WHERE token_hash = $1 AND actor_id = $2 AND expires_at > now() AND consumed_at IS NULL`. Second use or parameter/target mismatch returns `409`/`403` (`API-01`).

---

## 6. Crash Recovery & Backup-Restore Read-Only Reconciliation

### 6.1 Worker Crash / Restart Recovery Matrix

| Crash Point (`step_name`) | `action_intent_written` | Recovery Action on Reboot / Lease Expiry | Irreversible Boundary | Audit Event Emitted |
| --- | --- | --- | --- | --- |
| `preflight` (before AWS call) | `false` | Re-queue (`J-17` -> `queued`). Re-run full preflight (authz, locks, ARN, generation) on next claim. | None | `job.recovered_preflight` |
| `aws_submit` (`CreateInstances`) | `true` | Move to `waiting_verification` (`J-09`/`J-17`). Query `GetInstances` by deterministic `cloud_name` + `ManagedBy`/`ResourceID` tags + `GetOperations` (`VM-01`, `VM-04`). | External AWS `CreateInstances` may have succeeded | `job.reconcile_create_plan` |
| `aws_submit` (`DeleteInstance`) | `true` | Move to `waiting_verification`. Query `GetInstance` + `GetOperations` by ARN/tags/`cloud_operation_id`. If absent -> run cleanup only; if present -> `unknown_outcome` / admin verify (`VM-03`). | External AWS `DeleteInstance` may have succeeded | `job.reconcile_delete` |
| `aws_submit` (`StopInstance` / `StartInstance` for `JOB-03` IP Rotation) | `true` | Move to `waiting_verification`. Inspect actual AWS instance state + `GetOperations`. Distinguish job-initiated stop from external/manual stop; verify start locks before resuming (`JOB-03`). | External state transition may have occurred | `job.reconcile_ip_rotation` |
| `aws_poll` (`cloud_operation_id` persisted) | `true` | Resume polling `GetOperations` / `GetInstance` up to original `deadline_at` (read-only); never re-submit mutation. | Mutation already accepted by AWS | `job.resumed_poll` |
| `post_verify` / `dns_sync` / `cleanup` | `true` | Resume ONLY the incomplete post-step (e.g., DNS update, static IP detach, RDP password check); never re-run instance creation/deletion/stop-start. | Cloud instance lifecycle already settled | `job.resumed_post_step` |

### 6.2 Backup-Restore Read-Only Reconciliation Mode (`JOB-01`, `OPS-02`)

When PostgreSQL is restored from a backup (detected via restore marker / `cloudpilot admin restore` / cluster timeline change):

| Edge ID | From System Mode | Event / Trigger | To System Mode | Guard Conditions | Irreversible Point | Failure Recovery Path | Audit Event Emitted |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `BR-01` | `normal` / `booting` | Backup restore executed or backup timeline mismatch detected | `reconcile_only` | Executed during isolated restore workflow (`OPS-02`); **all pre-restore user sessions and API tokens immediately invalidated**; scheduled & mutating workers paused from claiming (`J-02` blocked). | Session/token invalidation + `reconcile_only` mode persisted. | If restore verification fails decryption/version check, abort restore before switching production DB. | `system.backup_restore_reconcile_started` |
| `BR-02` | `reconcile_only` | Read-only reconciliation sweep runs across accounts & regions | `reconcile_only` | Uses read-only AWS APIs (`GetCallerIdentity`, `GetInstances`, `GetOperations`, `GetStaticIps`, `GetDisks`, `GetInstanceSnapshots`) with `15s` timeout / max `4` attempts. Resolves `running`/`waiting_cloud`/`waiting_verification` jobs and syncs actual instance states, generations, IPs, and quota reservations. | Read-only observations recorded; ambiguous resources flagged `unknown_outcome` / `reconciliation_required`. | If a region/account fails read-only API call (rate limit/unavailable/revoked creds), mark affected jobs/resources `unknown_outcome` instead of guessing or deleting. | `system.reconcile_account_checked` |
| `BR-03` | `reconcile_only` | Admin completes reconciliation & exits read-only mode | `normal` | Caller is `super_admin` (5-min re-auth); zero uninspected `running`/`waiting_cloud` jobs remain (all unresolved anomalies explicitly parked in `unknown_outcome` with quotas `unknown_held`); scheduled rules re-evaluated for missed windows (`>10m` rule applies). | Mode switch to `normal` committed. | Mutating workers resume claiming `queued` jobs; any `unknown_outcome` resource remains locked until `J-21`. | `system.reconcile_completed_normal` |
