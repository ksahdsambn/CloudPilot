# Amazon Lightsail Domain, Metering, Security & SDK Rules (`AWS-01`, `AWS-02`, `VM-01`–`VM-04`, `NET-01`–`NET-03`, `JOB-01`, `JOB-03`)

This specification codifies the authoritative AWS Lightsail rules, pricing/quota semantics, traffic ledger fixtures, security boundaries, Windows credential handling, and SDK retry behavior for CloudPilot.

---

## 1. Blueprint & Bundle Pricing Sources (`AWS-02`, `VM-01`, `NET-01`)

### 1.1 Blueprints (`lightsail:GetBlueprints`)
- **Source**: Regional `GetBlueprints(includeInactive=false)` paginated via `pageToken`/`nextPageToken`.
- **Key Fields**: `blueprintId`, `name`, `platform` (`LINUX_UNIX` | `WINDOWS`), `type` (`os` | `app`), `group`, `version`, `versionCode`, `minPower`, `isActive`.
- **Compatibility Rules**:
  1. `blueprint.platform` MUST be contained in `bundle.supportedPlatforms` (`LINUX_UNIX` or `WINDOWS`).
  2. `bundle.power >= blueprint.minPower` (e.g. `minPower=500` requires a bundle with `power >= 500`).
  3. CloudPilot displays platform-specific creation fields and connection workflows (`SSH` for `LINUX_UNIX`, `RDP` for `WINDOWS`).

### 1.2 Bundles & Pricing Hierarchy (`lightsail:GetBundles`)
- **Primary Source**: Regional `GetBundles(includeInactive=false)` paginated via `pageToken`/`nextPageToken`.
- **Key Fields**:
  - `bundleId` (e.g., `nano_3_0`, `nano_ipv6_3_0`, `micro_win_3_0`)
  - `name`, `instanceType`, `cpuCount`, `ramSizeInGb`, `diskSizeInGb`, `power`
  - `price`: Monthly rate in **USD** (e.g., `5.0`, `3.5`)
  - `publicIpv4AddressCount`: `1` (dual-stack) or `0` (IPv6-only)
  - `supportedPlatforms`: `["LINUX_UNIX"]` or `["WINDOWS"]`
  - `transferPerMonthInGb`: Monthly included data transfer allowance in **GB** (decimal GB per AWS Lightsail plan, see Section 3.4)
- **Fallback & Metadata**:
  - CloudPilot records `price_source` (`aws_get_bundles` | `static_fallback`), `currency` (`USD`), and `fetched_at` (UTC) for every bundle entry.
  - When `GetBundles` is unreachable and no fresh cached price exists, price is shown as unavailable; creation requests constrained by a user's hard maximum price (`ID-03`) MUST pause rather than submit with an unverified price (`VM-01`).
  - `lightsail:GetCostEstimate` is optional/supplemental for existing instances/disks only (AWS does not generate estimates for deleted resources).
- **Stopped Instance Billing**: Stopping a Lightsail instance (`StopInstance`) does **not** stop monthly bundle billing. Only `DeleteInstance` reaching terminal deletion stops future instance charges (`VM-01`, `NET-03`, AWS Lightsail FAQ). Unattached static IPs also incur hourly idle charges (`VM-04`).

### 1.3 Regional Half-Allowance Rule & Anti-Double-Halving (`CF-01`, `NET-01`)
Per AWS Lightsail Data Transfer Documentation, six AWS Regions provide **50% (half)** of the standard monthly instance data transfer allowance:
- `ap-south-1` — Asia Pacific (Mumbai)
- `ap-southeast-2` — Asia Pacific (Sydney)
- `ap-southeast-3` — Asia Pacific (Jakarta)
- `ap-southeast-5` — Asia Pacific (Malaysia)
- `ap-east-1` — Asia Pacific (Hong Kong)
- `sa-east-1` — South America (São Paulo)

**Critical Anti-Double-Halving Rule (`CF-01` / `quota.rs`)**:
- `GetBundles` (queried per region) and `GetInstances` (`networking.monthlyTransfer.gbPerMonthAllocated`) **already return the region-adjusted allowance** (e.g., `500` GB instead of `1000` GB for `nano_3_0` in `ap-southeast-2`).
- Therefore, CloudPilot MUST **never** apply a `0.5x` regional multiplier to values obtained from `GetBundles.transferPerMonthInGb` or `GetInstances.networking.monthlyTransfer.gbPerMonthAllocated`.
- The `0.5x` regional adjustment function (ported from CloudFuse `src/provider/quota.rs`) applies **exclusively** when falling back to an unadjusted global baseline bundle table (e.g., versioned static fallback when AWS API data is absent), and MUST assert non-halving on `aws_get_bundles` / `aws_get_instances` inputs.

---

## 2. Bundle Equivalence Groups: Dual-Stack vs IPv6-Only (`NET-02`)

Per AWS Lightsail Data Transfer FAQ, monthly data transfer allowance is pooled across instances sharing:
`(aws_account_id, region, bundle_equivalence_group, utc_billing_month)`.

### 2.1 Dual-Stack vs IPv6-Only Structure
| Dimension | Dual-Stack Bundle (Example) | IPv6-Only Bundle (Example) |
| --- | --- | --- |
| `bundleId` | `nano_3_0` | `nano_ipv6_3_0` |
| `publicIpv4AddressCount` | `1` | `0` |
| `price` (USD/mo) | `$5.00` | `$3.50` |
| `cpuCount` / `ramSizeInGb` / `diskSizeInGb` | `2 vCPU / 0.5 GB / 20 GB` | `2 vCPU / 0.5 GB / 20 GB` |
| `transferPerMonthInGb` (standard region) | `1024` GB (1 TB) | `1024` GB (1 TB) |
| `equivalence_group` | `linux_3_0:nano` | `linux_3_0:nano` |

### 2.2 Normalization Algorithm
1. **Primary rule**: Derive `equivalence_group` from `(platform_family, generation_suffix, instance_size_tier)` by removing the `_ipv6` infix from `bundleId`:
   - `nano_3_0` and `nano_ipv6_3_0` -> `nano_3_0`
   - `micro_3_0` and `micro_ipv6_3_0` -> `micro_3_0`
   - `small_2_0` and `small_ipv6_2_0` -> `small_2_0`
   - Windows bundles (`nano_win_3_0`, etc.) remain separate from Linux bundles (`nano_3_0`) because platform & pricing tiers differ.
2. **Safety cross-check**: Within a `(region, equivalence_group)`, verify `transferPerMonthInGb` matches across member bundles; if AWS introduces a bundle variant whose `transferPerMonthInGb` differs, do not merge mismatched quotas.
3. **Isolation**: Different AWS Account IDs, different Regions, and different bundle tiers (`nano` vs `micro`) MUST NEVER be pooled together.

---

## 3. `GetInstanceMetricData` Traffic Collection Rules (`NET-01`, `NET-03`)

### 3.1 API Request Contract
Each collection cycle issues two read-only calls per monitored running/recently-active instance in its region:
- `metricName`: `"NetworkIn"` and `"NetworkOut"` (separately)
- `statistics`: `["Sum"]`
- `unit`: `"Bytes"`
- `period`: `300` (5 minutes — minimum valid reporting granularity for `NetworkIn`/`NetworkOut`)
- `startTime`, `endTime`: UTC timestamps aligned to 300-second boundaries (`epoch_sec % 300 == 0`), representing half-open interval `[startTime, endTime)`.

### 3.2 Retention Windows & Coarse-Grained Backfill
Per AWS Lightsail Metric Retention docs:
- `period = 60` (1 min): **15 days** (only valid for `StatusCheckFailed*`, NOT `NetworkIn`/`NetworkOut`).
- `period = 300` (5 min): **63 days**.
- `period = 3600` (1 hour): **455 days (15 months)**.

**Backfill & Non-Overlap Rule**:
- Active billing-month metering uses `300s` buckets.
- For historical windows older than 63 days (up to 455 days), CloudPilot may backfill using `period = 3600` strictly for **non-overlapping intervals** where `300s` buckets do not exist. Hourly, daily, and monthly rollups aggregate mutually exclusive fact buckets and MUST NEVER double-count `300s` and `3600s` data over the same timestamp range.

### 3.3 Pairing, Freshness, Lag & Policy Math
1. **Strict Bidirectional Pairing**: A `300s` bucket at `bucket_start` is **complete/valid** only when BOTH `NetworkIn.Sum` and `NetworkOut.Sum` are present, finite, and `>= 0` (explicit `0.0` from AWS is valid; missing one side or negative values are invalid/incomplete).
2. **No Zero Coercion**: Missing, partial, or expired datapoints MUST be marked as gaps/missing — **never** converted to `0` and **never** allowed to clear a circuit-breaker lock (`NET-01`).
3. **Control Usage Definition**:
   - `control_used_bytes = network_in_bytes + network_out_bytes` (all NICs, including private-IP traffic).
   - UI must explicitly disclose that CloudPilot's control metric sums `NetworkIn + NetworkOut` across all NICs, whereas AWS overage billing charges only excess public-IP `NetworkOut` (`NET-01`, AWS Data Transfer FAQ).
4. **Lookback & Idempotent Upsert**: Every collection cycle re-queries a recent lookback window (e.g., last 2–6 hours) and overwrites by `(instance_generation_id, bucket_start, period)` so delayed AWS datapoints self-heal without double-counting.
5. **Staleness Threshold**: If the latest closed complete bucket ends more than **15 minutes** before `now_utc`, mark instance metrics `stale`.
6. **Consecutive Confirmation (`NET-03`)**: Traffic-triggered auto-destroy requires at least **3 distinct, complete, new** `300s` sampling periods (`bucket_start` strictly advancing); re-polling the same bucket counts as one sample only.
7. **Integer Arithmetic (`NET-03`)**:
   - Convert all thresholds (`GB`, `TB`, `GiB`, `TiB`) to integer bytes (`u128`/`i128`) before comparison.
   - Percentage rules use basis points (`1..=10000`) via checked integer cross-multiplication:
     `used_bytes * 10_000 >= (quota_bytes - reserve_bytes) * basis_points` (with `0 <= reserve_bytes < quota_bytes`).

### 3.4 Decimal GB vs Binary GiB Unit Note
- AWS `GetBundles.transferPerMonthInGb` and Lightsail pricing plans express TB/GB in standard marketing/plan units (`1 TB` = `1000 GB` in some docs, `1024 GB` in API `transferPerMonthInGb` such as `2000` for 2 TB or `1024` depending on bundle). CloudPilot records the exact source unit and converts explicitly using decimal (`10^9` / `10^12`) vs binary (`2^30` / `2^40`) rules per `NET-01` & `NET-03.1`.

---

## 4. Regression Fixture Specs: AWS Traffic Examples 4, 5, 6 & Section 7 Verification (`NET-02`)

All fixtures use a fixed UTC billing month `2026-01-01T00:00:00Z`–`2026-02-01T00:00:00Z`, single AWS Account `111122223333`, region `us-west-2` (standard 100% allowance), and integer decimal GB (`1 GB = 1,000,000,000 bytes`, `1 TB = 1,000 GB = 1,000,000,000,000 bytes`) matching AWS FAQ wording.

### Fixture `EX-4`: IPv6-Only to Dual-Stack Upgrade Preserves Pool Usage
- **Pool Key**: `(111122223333, us-west-2, nano_3_0, 2026-01)`
- **Timeline**:
  1. `2026-01-01T00:00Z`–`2026-01-20T23:55Z`: Instance `i-a` (`nano_ipv6_3_0`, `$3.50/mo`, `1,000 GB` allowance) transfers `300 GB` IN + `300 GB` OUT (`600 GB` total).
  2. `2026-01-21T00:00Z`: `SetIpAddressType(dualstack)` switches `i-a` to `nano_3_0` (`$5.00/mo`, `1,000 GB` allowance). Same instance generation, same equivalence group `nano_3_0`.
  3. `2026-01-21T00:05Z`–`2026-01-31T23:55Z`: `i-a` transfers `500 GB` OUT (`0 GB` IN).
- **Expected Assertions**:
  - Equivalence group remains `nano_3_0` across the switch (`nano_ipv6_3_0` and `nano_3_0` share one pool).
  - At `2026-01-21T00:00Z`: `pool_used = 600 GB`, `pool_allowance = 1,000 GB`, `pool_remaining = 400 GB` (MUST NOT reset to `0` or grant `1,400 GB`).
  - At `2026-01-31T23:55Z`: `pool_used = 1,100 GB`, `overage_out_billable = 100 GB`.

### Fixture `EX-5`: Deleting All Instances & Recreating Same Bundle Does Not Reset Allowance
- **Pool Key**: `(111122223333, us-west-2, nano_3_0, 2026-01)`
- **Timeline**:
  1. `2026-01-01T00:00Z`: 3 concurrent `nano_3_0` instances (`i-1`, `i-2`, `i-3`, each `1,000 GB`, max concurrency = `3`, pool allowance = `3,000 GB`).
  2. `2026-01-01`–`2026-01-15`: `i-1` uses `500 GB`, `i-2` uses `300 GB`, `i-3` uses `200 GB` (`pool_used = 1,000 GB`, `remaining = 2,000 GB`).
  3. `2026-01-16T00:00Z`: All 3 instances are deleted (`DeleteInstance` terminal).
  4. `2026-01-16T01:00Z`: 3 new `nano_3_0` instances (`i-4`, `i-5`, `i-6`) are created in `us-west-2`.
- **Expected Assertions**:
  - Deleted instances' `1,000 GB` usage remains permanently in the `2026-01` pool ledger.
  - Pool allowance stays `3,000 GB` (3 concurrent slots, NOT `6,000 GB` from 6 cumulative instances!).
  - `pool_remaining = 2,000 GB`; transferring `2,000 GB` more stays within allowance, any additional OUT bytes accrue overage.

### Fixture `EX-6`: Accrued Overage Cannot Be Offset by Creating New Same-Bundle Instance
- **Pool Key**: `(111122223333, us-west-2, nano_3_0, 2026-01)`
- **Timeline**:
  1. `2026-01-01T00:00Z`: 1 `nano_3_0` instance (`i-1`, `1,000 GB` allowance).
  2. `2026-01-01`–`2026-01-20`: `i-1` consumes `1,000 GB` (allowance exhausted), then transfers an extra `100 GB` OUT (`total = 1,100 GB`, `accrued_overage_out = 100 GB`).
  3. `2026-01-21T00:00Z`: User creates a 2nd `nano_3_0` instance (`i-2`, `+1,000 GB` plan tier).
- **Expected Assertions**:
  - Prior accrued overage of `100 GB` (`$0.09/GB * 100 = $9.00` in `us-west-2`) is **irreversible** and MUST remain flagged in the pool ledger (`accrued_overage_out = 100 GB`, `overage_incurred = true`).
  - CloudPilot MUST NOT subtract `i-2`'s new allowance from the already-accrued `100 GB` overage fee or display `0` overage.
  - Further OUT traffic through `i-1`/`i-2` is tracked against AWS pool state with explicit warning that prior overage charges cannot be refunded/offset by scaling out.

### Fixture `REQ-NET02-VERIFY`: Requirements Section 7 Multi-Instance & In-Place Replacement
- **Pool Key**: `(111122223333, us-east-1, micro_3_0, 2026-01)` (each `micro_3_0` = `2 TB` / `2,000 GB`)
- **Timeline**:
  1. `2026-01-01`–`2026-01-15`: 3 concurrent `micro_3_0` instances (`a`, `b`, `c`) consume `2.5 TB`, `1.0 TB`, `0.5 TB` respectively.
  2. `2026-01-16`: Delete `a`, then recreate `a_new` (`micro_3_0`) in the same region & month.
- **Expected Assertions**:
  - Step 1: Shared pool = `4.0 / 6.0 TB` (`66.67%`). Instance `a` single-instance `100%` threshold (`2.5 / 2.0 TB`) triggers independently; shared-pool `90%` rule (`66.67% < 90%`) stays **untriggered**.
  - Step 2: `a`'s `2.5 TB` remains in the pool ledger (`pool_used = 4.0 TB`). Replacing `a` with `a_new` keeps peak concurrency = `3` -> `pool_allowance = 6.0 TB` (does **NOT** become `8.0 TB`), `pool_remaining = 2.0 TB`.

---

## 5. Lightsail Private-Network Firewall Boundary (`ID-02`, `VM-04`)

1. **Public-IP Scope Only**: Per AWS Lightsail Firewall docs, an instance's two firewalls (IPv4 and IPv6) are **permissive-only** (no explicit `Deny` rules; up to `60` IPv4 + `60` IPv6 rules via API; most permissive rule wins) and filter **only** traffic arriving through the instance's **public IP address**.
2. **Private-Network Bypass**: Lightsail public firewalls do **NOT** filter traffic arriving at the instance's **private IP address** from:
   - Other Lightsail instances/databases in the **same AWS account and same AWS Region**, OR
   - Resources in a **peered VPC** in the same AWS Region.
3. **CloudPilot Shared-Account Isolation Rules (`ID-02`)**:
   - Because Mode B shares a single AWS account across multiple CloudPilot users, instances belonging to User A and User B in the same region can reach each other over private IPs unless blocked at the OS host firewall.
   - CloudPilot MUST prominently display this private-network boundary on the instance creation page and security documentation.
   - Managed blueprints/bootstrap templates provide an optional host firewall template (e.g., `nftables`/`ufw`/Windows Defender Firewall) denying non-essential private-subnet inbound traffic (such as RFC1918/Lightsail private ranges except explicit allowlists), while explicitly disclosing that when a user holds OS admin/root access, CloudPilot cannot guarantee host-level rules remain unmodified.
   - CloudPilot control-plane services, PostgreSQL, and AWS credentials MUST NEVER be exposed on instance-reachable private endpoints or metadata paths.
4. **Firewall Mutation Safety (`VM-04`)**:
   - `PutInstancePublicPorts` replaces the full port rule list, whereas `OpenInstancePublicPorts` / `CloseInstancePublicPorts` add/remove rules. CloudPilot MUST compute a preview diff, preserve unselected rules, reject conflicting rules, and read back `GetInstancePortStates` to confirm cloud convergence.

---

## 6. Windows `GetInstanceAccessDetails` & Custom Key `passwordData` Rules (`VM-01`, `AWS-01`)

Calling `lightsail:GetInstanceAccessDetails(instanceName, protocol="rdp")` returns `accessDetails` with distinct behavior depending on key pair type and boot timing:

| Scenario | `accessDetails.password` | `accessDetails.passwordData` | CloudPilot Behavior |
| --- | --- | --- | --- |
| **Instance < 15 min old (password not ready)** | `""` (empty string) | `ciphertext: ""`, `keyPairName` | Display `pending_password` (`口令准备中`) state and execute bounded polling retries. |
| **Default Key Pair (`LightsailDefaultKeyPair`)** | Plaintext Windows Administrator password | `keyPairName: "LightsailDefaultKeyPair"`, `ciphertext` | Require `< 5 min` re-authentication (`ID-01`), display plaintext **once** over TLS, **forbid** DB/HTTP caching, **forbid** writing to logs/audit payloads. |
| **Custom / User Key Pair (`keyPairName != "LightsailDefaultKeyPair"`)** | **Always `""`** (AWS never decrypts) | `ciphertext` (RSA-encrypted with user's public key) + `keyPairName` | Deliver `passwordData.ciphertext` + `keyPairName` and local OpenSSL/RSA decryption instructions to the owning user; private key stays strictly on the user's side (`VM-01`). |
| **Administrator password changed inside Windows OS** | Continues returning **original** initial password | Continues returning **original** `ciphertext` | Display explicit warning that AWS `GetInstanceAccessDetails` does not reflect in-OS password changes. |

- **Linux (`protocol="ssh"`)**: Returns ephemeral `privateKey`, `certKey`, `expiresAt`, `username`, `ipAddress`, and `hostKeys`. Gated by strict resource ownership (`ID-02`) + audit logging; shared account default SSH keys (`DownloadDefaultKeyPair`) MUST NEVER be distributed to panel users (`VM-04`).
- **IAM Separation**: `lightsail:GetInstanceAccessDetails` is excluded from `readonly-discovery.json` (`AWS-01.4`) and isolated in its own statement (`LightsailManagedInstanceSensitiveAccess`) in `compute-lifecycle.json`.

---

## 7. AWS SDK Implicit Retry Suppression Rules (`JOB-01`, `VM-01`, `VM-03`, `JOB-03`)

Because Amazon Lightsail mutating APIs do not accept client idempotency tokens (`ClientToken`), automatic SDK retries on timeouts or HTTP 5xx responses risk **duplicate resource creation** (`CreateInstances` creating double instances), **unintended double state transitions**, or **race conditions** during IP rotation (`JOB-03`).

### 7.1 Dual SDK Client Profile (`aws-sdk-rust` / `aws_smithy_types::retry::RetryConfig`)

| Operation Class | Operations | SDK `RetryConfig` | Per-Request Timeout | Queue / Caller Behavior |
| --- | --- | --- | --- | --- |
| **Read-Only & Idempotent** | `GetRegions`, `GetBundles`, `GetBlueprints`, `GetInstances`, `GetInstance`, `GetInstanceState`, `GetInstancePortStates`, `GetInstanceMetricData`, `GetStaticIps`, `GetKeyPairs`, `GetDisks`, `Get*Snapshots`, `GetOperation*`, `sts:GetCallerIdentity`, `sts:AssumeRole`, `servicequotas:*`, `route53:List*`/`Get*`, `ce:Get*`, `billing:GetCredits`, `budgets:DescribeBudgets` | `RetryConfig::standard().with_max_attempts(4)` | `15s` | Bounded per-account/region concurrency budget; jittered backoff on throttling. |
| **Non-Idempotent Mutations** | `CreateInstances`, `CreateInstancesFromSnapshot`, `DeleteInstance`, `StartInstance`, `StopInstance`, `RebootInstance`, `AllocateStaticIp`, `AttachStaticIp`, `DetachStaticIp`, `ReleaseStaticIp`, `CreateKeyPair`, `ImportKeyPair`, `DeleteKeyPair`, `CreateDisk*`, `AttachDisk`, `DetachDisk`, `DeleteDisk*`, `CreateInstanceSnapshot`, `DeleteInstanceSnapshot`, `SetIpAddressType`, `Open/Close/PutInstancePublicPorts`, `TagResource`, `UntagResource`, `route53:ChangeResourceRecordSets` | `RetryConfig::disabled()` (equivalent to `with_max_attempts(1)`) | `30s` | **Zero SDK implicit retries**. Persistent `JOB-01` executor owns total retry & reconciliation budget. |

### 7.2 Mandatory Unknown-Outcome Reconciliation Protocol
When a non-idempotent mutation returns a socket timeout, connection reset, or ambiguous HTTP `5xx`:
1. **Do NOT classify as failed** and **do NOT blindly replay** the mutation.
2. Persist job state as `UnknownOutcome` (`待核验`) and **hold** any quota/budget reservations (`ID-03`).
3. Execute **read-only reconciliation** using:
   - `GetOperationsForResource(resourceName)` / `GetOperations()` matching `operationType`, `resourceName`, and `createdAt >= action_intent_timestamp`,
   - `GetInstance` / `GetInstances` verifying deterministic `cp-*` name, `arn`, `createdAt`, `tags[ManagedBy, OwnerID, ResourceID]`, and `state`,
   - For Route 53: `ListResourceRecordSets` (and `GetChange` if a `ChangeInfo.Id` was received).
4. **Resolution**:
   - If reconciliation proves the cloud mutation succeeded -> advance job using the observed cloud resource/operation ID.
   - If reconciliation proves the mutation never reached AWS (e.g., pre-execution auth/validation error or zero matching operation/resource after grace window) -> retry only within job retry budget after re-checking ownership, locks, and authorization.
   - If cloud state remains ambiguous -> pause job, alert administrator, and require manual verification (`JOB-01`).
