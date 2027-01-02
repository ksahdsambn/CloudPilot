<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.png" />
  <img alt="CloudPilot — Self-Hosted Native Rust + Vue 3 Multi-Tenant AWS Lightsail Control Plane" src="docs/assets/banner-light.png" width="100%" />
</picture>

<h1>CloudPilot</h1>

<p>
  <strong>Self-Hosted Native Rust + Vue 3 Multi-Tenant AWS Lightsail Control Plane</strong><br />
  <sub>PostgreSQL 17 Forced RLS · 3-Tier Traffic Metering &amp; Circuit-Breaker · Multi-Provider DNS/DDNS · Cost &amp; Credits · Encrypted Backups</sub>
</p>

<p>
  <sub><strong>原生 Rust + Vue 3 自托管多租户 AWS Lightsail 云控制平面</strong> · 强制行级安全隔离 · 三级流量计量与熔断保护 · 多服务商 DDNS · 费用赠金监控 · 加密备份恢复</sub>
</p>

<p>
  <a href="https://github.com/ksahdsambn/CloudPilot/releases/latest"><img src="https://img.shields.io/github/v/release/ksahdsambn/CloudPilot?color=005747&label=release&style=flat-square" alt="Latest Release" /></a>
  <a href="https://github.com/ksahdsambn/CloudPilot/stargazers"><img src="https://img.shields.io/github/stars/ksahdsambn/CloudPilot?color=00AE42&style=flat-square" alt="GitHub Stars" /></a>
  <a href="https://github.com/ksahdsambn/CloudPilot/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ksahdsambn/CloudPilot/ci.yml?branch=main&label=CI&style=flat-square" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-005747?style=flat-square" alt="Apache-2.0 License" /></a>
  <img src="https://img.shields.io/badge/Rust-1.100.1-CE412B?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.100.1" />
  <img src="https://img.shields.io/badge/Vue-3.5%20%2B%20TS-42B883?style=flat-square&logo=vuedotjs&logoColor=white" alt="Vue 3.5 + TypeScript" />
  <img src="https://img.shields.io/badge/PostgreSQL-17%20Forced%20RLS-336791?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL 17 Forced RLS" />
  <a href="https://github.com/ksahdsambn/CloudPilot/pkgs/container/cloudpilot"><img src="https://img.shields.io/badge/Docker-amd64%20%7C%20arm64-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Multi-Arch Docker Image" /></a>
</p>

<p>
  <strong><a href="#english">🇬🇧 English</a></strong> ·
  <strong><a href="#简体中文">🇨🇳 简体中文</a></strong> ·
  <a href="https://ksahdsambn.github.io/CloudPilot/">Project Page</a> ·
  <a href="#interface-showcase">Screenshots</a> ·
  <a href="#why-cloudpilot">Advantages</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#documentation-hub">Docs</a>
</p>

</div>

---

<a id="english"></a>

## What is CloudPilot?

**CloudPilot** is a **self-hosted, production-grade multi-tenant cloud control plane** built in **native Rust** (`axum` + `tokio` + `sqlx`) and **Vue 3 / TypeScript** for **AWS Lightsail** fleets.

Designed for teams, studios, MSPs, labs, and security-conscious self-hosters, CloudPilot lets platform administrators centrally connect AWS accounts via **IAM Access Keys** or **STS `AssumeRole` (`ExternalId`)**, delegate scoped access to multiple users under **Shared Mode B** with **PostgreSQL 17 Forced Row-Level Security (RLS)**, and safeguard shared accounts with **14-dimensional atomic quotas**, **3-tier traffic metering & circuit-breaker locks**, **multi-provider DNS/DDNS**, **5-channel notifications**, **cost/credits/budgets visibility**, and **encrypted `.cpbak` backups** — packaged as just **two containers** (`cloudpilot` + `postgres:17-alpine`) with zero serverless or cloud-vendor lock-in.

---

<a id="interface-showcase"></a>

## Interface Showcase

CloudPilot ships with **55 responsive views** across 6 business domains (`console`, `compute`, `access`, `traffic`, `automation`, `integrations`), WCAG 2.1 AA typography and contrast, zero remote fonts, a **`61.59 KiB` gzipped initial JS bundle**, and a **`344 ms` cold-cache median LCP**.

<p align="center">
  <img src="docs/assets/screenshots/showcase-collage.png" alt="CloudPilot v0.2.0 Console Showcase — Overview Dashboard and Multi-Region Compute Fleet" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/overview.png">
        <img src="docs/assets/screenshots/overview.png" alt="CloudPilot Overview Dashboard — Fleet KPIs, Inbound and Outbound Traffic Trends, Regional Resource Donut Chart" width="100%" />
      </a>
      <strong>Overview Dashboard (<code>/overview</code>)</strong><br />
      Global/personal scope switcher for super admins, live SSE status, inbound/outbound traffic trends (lazy-loaded ECharts 5), regional distribution donut, and actionable alerts.
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/instances.png">
        <img src="docs/assets/screenshots/instances.png" alt="CloudPilot Compute Fleet — Instances Card Grid, Quota Pill, Status Filters, Multi-Select Batch Toolbar" width="100%" />
      </a>
      <strong>Compute Fleet &amp; Batch Control (<code>/instances</code>)</strong><br />
      Card and table views, live quota pill, multi-dimensional filters, monthly traffic progress bars, protection-lock indicators, and atomic multi-select batch preview/execution.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/instance-detail.png">
        <img src="docs/assets/screenshots/instance-detail.png" alt="CloudPilot Instance Detail — 6-Tab Workspace, Hardware Specs, Protection Lock, SSH Drawer, Related Resources" width="100%" />
      </a>
      <strong>Instance Detail Workspace (<code>/instances/:id</code>)</strong><br />
      6-tab operational console (Overview, Monitoring, Network &amp; Firewall, Snapshots, Automation, Operations), SSH/RDP access drawer, protection lock status, and strict separation of <code>unmonitor</code> vs. <code>destroy</code>.
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/login-passkey.png">
        <img src="docs/assets/screenshots/login-passkey.png" alt="CloudPilot Authentication Gate — Argon2id Login, One-Click WebAuthn Passkey, Mandatory Admin MFA" width="100%" />
      </a>
      <strong>Passwordless &amp; MFA Auth Gate (<code>/login</code>)</strong><br />
      Argon2id credentials, one-click WebAuthn Passkey login, mandatory TOTP/Passkey MFA for super admins, single-use recovery codes, and 24-hour invite-only onboarding.
    </td>
  </tr>
</table>

---

## Core Features & Capabilities

### 1. Multi-Tenant Identity, Shared Mode B & Forced RLS
- **Three-Role RBAC (`super_admin` / `member` / `readonly`)** backed by **PostgreSQL 17 Forced Row-Level Security (RLS)** on a non-`BYPASSRLS` application role. Every transaction binds `app.user_id` and `app.user_role`; cross-tenant queries, searches, charts, SSE streams, and exports uniformly return **`404`**.
- **Shared Mode B Account Delegation**: Admins hold encrypted AWS credentials (`master_key`, AES-GCM) and grant users scoped account aliases, allowed regions, bundles, OS blueprints, and action allowlists. Members never see AWS keys or other tenants' resources.
- **14-Dimensional Atomic Quotas**: Limits on instances, daily creations, monthly traffic, monthly budget, max unit price, daily IP rotations, DDNS count, destroy permissions, and expiry — enforced with transactional SQL reservations (20-way concurrent race for 1 slot -> at most 1 succeeds).
- **High-Risk Security Gates**: Sensitive operations require **5-minute re-authentication** (Password / TOTP / Passkey) + a single-use **`X-Confirmation-Token`** bound to the canonical `sha256` parameter digest, resource ARN, and generation.

### 2. Dual AWS Authentication & Full Lightsail Lifecycle
- **Two Credential Modes**: Standard IAM Access Keys or **STS `AssumeRole`** (`ExternalId` + `<2048`-char inline session policy) with isolated session caching, pre-expiry refresh, and a **9-dimension IAM capability probe**.
- **Multi-Region Inventory & Claiming**: Paginated region discovery (30-min incremental sync / 6-hour full audit), unassigned resource claiming (default destruction protection enabled), and safe ownership transfer workflows.
- **Complete Compute & Supporting Resources**: Single & batch creation with cost preview, versioned launch templates, per-user/region SSH keys (one-time private key download), guarded Windows RDP reveal (`Cache-Control: no-store`), firewall templates, snapshots & retention policies, static IPv4 migration, and block disks.
- **Strict `unmonitor` vs. `destroy` Separation**: Removing an instance from panel monitoring never deletes the AWS VM and explicitly warns that AWS billing continues.

### 3. 3-Tier Traffic Metering, Circuit-Breaker & Safe Auto-Destroy
- **300s Paired Buckets & Anti-Double-Halving**: Pairs inbound/outbound buckets, deduplicates overlapping rollups, preserves missing samples as incomplete (never coerced to `0`), and prevents double-halving across AWS Lightsail's 6 half-allowance regions (`ap-south-1`, `ap-southeast-2`, `ap-southeast-3`, `ap-southeast-5`, `ap-east-1`, `sa-east-1`).
- **3-Tier Traffic Ledgers**: Tracks **Instance**, **User**, and **Account-Region-Equivalent-Bundle Shared Pool** usage (normalizing dual-stack `_ipv6_` bundles) while preserving deleted/recreated instance usage within the UTC billing month.
- **Hard Circuit-Breaker Lock**: Enforced across manual start, batch start, scheduled start, API calls, and IP rotation, with controlled cross-month single-start verification (15-min telemetry check).
- **Zero-False-Positive Auto-Destroy Pipeline**: Requires **3 consecutive complete samples**, **verified pre-notice delivery receipt** (if all notification channels fail, destroy is aborted), a **cancellable/extendable 30-minute countdown**, optional pre-destroy snapshot, and respect for protection & maintenance locks.

### 4. Crash-Recoverable Automation, Cron/DST & IP Rotation
- **PostgreSQL Persistent Job Queue**: `FOR UPDATE SKIP LOCKED` workers with lease heartbeats, instance/generation mutex isolation, exponential backoff + jitter, and safe `unknown_outcome` reconciliation (never replays uncertain cloud side effects).
- **IANA Timezone & DST-Safe Scheduler**: 5-field Cron, one-shot, daily/weekly, and expiry schedules handling DST spring-forward skips, fall-back single execution, and missed-window coalescing.
- **Safe Dynamic IPv4 Rotation**: Automated or manual Stop+Start IP rotation with strict guards blocking static-IP, IPv6-only, circuit-broken, or locked instances, plus automatic DDNS convergence.

### 5. Multi-Provider DNS / DDNS & 5-Channel Notifications
- **5 Built-In DNS Adapters**: **Cloudflare DNS**, **AWS Route 53**, **Alibaba Cloud DNS**, **Tencent Cloud DNSPod**, and **Signed Custom DNS Webhook** — supporting A, AAAA, dual-stack independent convergence, conflict diff detection, and managed-record withdrawal.
- **5 Notification Channels**: **Telegram**, **Bark**, **Email (SMTP)**, **Discord**, and **Signed Custom Webhook** via transactional outbox, Do-Not-Disturb windows (with emergency bypass for destruction countdowns), and **SSRF egress IP/redirect validation** blocking private and cloud metadata ranges (`169.254.169.254`).

### 6. Cost, AWS Credits & Budgets Transparency
- **Honest Billing Visibility**: Integrates AWS Cost Explorer (with daily cache, rate-limited manual refresh, pagination caps, and explicit `$0.01`/page query cost notice), `billing:GetCredits` (explicitly distinguishing `available`, `empty`, and `permission_denied` — **never zero-filling**), AWS Budgets, and per-currency panel budgets.
- **Delayed Bills Never Destroy**: Because Cost Explorer lags 24–48 hours, budget limits may only block **new instance creation** and are permanently forbidden from stopping or destroying existing servers.

### 7. Open API 3.1, SSE Real-Time Push & Enterprise Operations
- **Frozen OpenAPI 3.1.0 Contract** (`design/http/openapi.yaml`) with generated TypeScript client, scoped Bearer API tokens, 24-hour `Idempotency-Key` deduplication, and `/api/v1/events/stream` SSE updates.
- **Append-Only Masked Audit Trail**: Operational audit, Cloud API logs (with AWS Request IDs), login history, and system logs with strict secret redaction and RLS-scoped export.
- **Encrypted Backup & Recovery (`OPS-01` / `OPS-02`)**: Daily AES-GCM `.cpbak` encrypted backups (`RPO <= 24h`, `RTO <= 60m`), clean-host restore revoking stale sessions and reconciling unknown jobs, Prometheus `/metrics`, `/healthz`, `/readyz`, and non-root multi-arch Alpine 3.21 containers.

---

<a id="why-cloudpilot"></a>

## Why CloudPilot? Key Advantages

| Dimension | CloudPilot (Native Rust + Vue 3 + PG17) | Raw AWS Lightsail Console | Legacy Serverless / Script Panels |
| --- | --- | --- | --- |
| **Multi-Tenant Sharing** | Built-in **Shared Mode B** + **PG17 Forced RLS** + 14-dim atomic quotas | Requires complex IAM per user; no built-in team quota/pool UI | Usually single-admin or app-layer filtering only |
| **Vendor Lock-In** | **Zero** — runs anywhere with Docker Compose; works with Cloudflare fully disabled | AWS-only console; no unified multi-DNS/alert hub | Often tied to Cloudflare Workers / D1 / Queues / Wasm |
| **Traffic Protection** | 3-tier ledgers, anti-double-halving, hard circuit-breaker, 3-sample + receipt-gated auto-destroy | Basic alarms only; no cross-instance pool or multi-gate countdown | Often single-sample thresholds prone to false positives |
| **Performance & Footprint** | Single native Rust binary, **`61.59 KiB`** gzipped entry JS, **`344 ms`** median LCP, `amd64` + `arm64` | Heavy multi-page SPA | Cold starts, Wasm limits, or heavy Node/Python runtimes |
| **Safety & Auditability** | 5m re-auth + `X-Confirmation-Token`, `unmonitor` != `destroy`, append-only redacted logs, `.cpbak` backups | Easy to misclick destructive actions without countdown/pre-notice | Limited confirmation tokens, crash-replay risks |
| **Verification Rigor** | **27 requirement groups / 173 acceptance cases**, 146 Vitest tests, Rust static contracts & `CF-01` audit | Proprietary | Ad-hoc testing |

---

## Applicable Scope, Use Cases & Honest Boundaries

### Ideal Use Cases
- **Engineering Teams & Dev Studios**: Share centralized AWS accounts safely across developers with per-member instance caps, allowed regions/bundles, and automatic cleanup of expired test servers.
- **Indie Cloud Operators & Small MSPs**: Manage multi-region Lightsail fleets from one fast UI with automated DDNS across 5 providers, multi-channel alerts, and unified cost/credits tracking.
- **Labs, Training & Ephemeral Sandboxes**: Issue invite-only accounts with strict expiration dates, daily creation limits, read-only auditor roles, and automated schedule teardown.
- **Traffic-Sensitive Workloads**: Enforce monthly transfer budgets across individual nodes or shared Lightsail account-region pools without risking runaway overage fees or accidental deletion.
- **Self-Hosted Security-First Environments**: Deploy completely on your own Linux VPS, homelab, or ARM64/Graviton host with encrypted backups and zero third-party SaaS telemetry.

### Current Scope & Transparent Disclosures
- **Supported Compute Platform (Current Release)**: **AWS Lightsail** (plus companion AWS STS, Service Quotas, Billing Credits, Cost Explorer, Budgets, and Route 53), alongside **5 independent DNS adapters** and **5 notification channels**.
- **Important AWS Billing Realities** (full details in [docs/release/cost-and-risk-disclosures.md](docs/release/cost-and-risk-disclosures.md)):
  - Stopping (`StopInstance`) or unmonitoring (`unmonitor`) a Lightsail instance **does not stop AWS monthly/hourly billing** — only verified `destroy` (`DeleteInstance`) stops instance charges.
  - Detached static IPs, snapshots, and unattached disks continue accruing AWS charges until released/deleted.
  - Cost Explorer API queries incur AWS per-page fees (`~$0.01/request`) and have a 24–48h reporting lag; CloudPilot caches daily, rate-limits manual refreshes, and never triggers auto-destroy from delayed bills.
- **Multi-Cloud Roadmap (Deferred Backlog — Section 16)**:
  - Future milestones plan to expand compute adapters to AWS EC2, Alibaba Cloud ECS, Tencent Cloud Lighthouse, Google Cloud, Microsoft Azure, Oracle Cloud, DigitalOcean, and Vultr. By strict `CF-01` policy, zero idle SDKs or placeholder UI buttons are shipped before full implementation.

---

<a id="architecture"></a>

## Architecture & Security Deep Dive

### System Architecture & 7-Crate Acyclic Rust Workspace

<p align="center">
  <img src="docs/assets/diagrams/architecture.png" alt="CloudPilot System Architecture — 7-Crate Acyclic Rust Workspace, Vue 3 SPA, PostgreSQL 17 Forced RLS, AWS SDKs, 5 DNS Adapters and 5 Notification Channels" width="100%" />
</p>

### Shared Mode B Multi-Tenant Isolation & Defense-in-Depth

<p align="center">
  <img src="docs/assets/diagrams/security-rls-isolation.png" alt="CloudPilot Shared Mode B Multi-Tenant Isolation — PostgreSQL 17 Forced RLS Barrier, Uniform 404, 14-Dim Quotas, Re-Auth and Confirmation Tokens" width="100%" />
</p>

### 3-Tier Traffic Ledger & Safe Auto-Destroy Pipeline

<p align="center">
  <img src="docs/assets/diagrams/traffic-safety-pipeline.png" alt="CloudPilot 3-Tier Traffic Metering, Circuit-Breaker Lock and Multi-Gate Safe Auto-Destroy Pipeline" width="100%" />
</p>

### Technology Stack

| Layer | Technology | Highlights |
| --- | --- | --- |
| **Backend** | Rust `1.100.1` · Axum `0.8` · Tokio · SQLx `0.9` · Reqwest (`rustls`) | Acyclic 7-crate workspace (`cp-core` → `cloudpilot`), official AWS SDKs only |
| **Database** | PostgreSQL `17` (`postgres:17-alpine`) | Forced RLS, 12 embedded migrations, `FOR UPDATE SKIP LOCKED` queue, transactional outbox |
| **Frontend** | Vue `3.5` · Vue Router `4.5` · TypeScript `5.7` · Vite `6` · ECharts `5` | OpenAPI-generated types, `61.59 KiB` gzipped entry JS, lazy ECharts chunk, zero remote fonts |
| **Security** | Argon2id · AES-GCM · TOTP · WebAuthn Passkeys · HMAC-SHA256 | Non-root container (`10001:10001`), read-only `0400` secrets, SSRF egress guard |
| **Containers** | Multi-stage Alpine `3.21` (`linux/amd64` + `linux/arm64`) | QEMU-free `tonistiigi/xx` cross-compilation, `postgresql17-client`, SPDX SBOM ready |

---

<a id="quick-start"></a>

## Quick Start & Production Deployment

### Option 1: Standard Clean-Host Deployment (8 Commands)

Prerequisites: Linux kernel `>= 6.1`, Docker Engine `>= 26.0`, Docker Compose plugin `>= v2.24`.

```sh
git clone https://github.com/ksahdsambn/CloudPilot.git
cd CloudPilot
cp .env.example .env
./scripts/init-secrets
docker compose config --quiet
docker compose up -d
docker compose ps
docker compose exec cloudpilot cloudpilot admin bootstrap
```

> **Note**: `./scripts/init-secrets` idempotently generates `0400`-permission `master_key`, `db_password`, and `backup_key` under `./secrets/`. Back up `master_key` and `backup_key` securely offline — losing them makes stored credentials and `.cpbak` archives permanently unrecoverable.

### Option 2: Pull Prebuilt Multi-Arch Image from GHCR (`amd64` / `arm64`)

```sh
# Pull immutable release v0.2.0 (recommended for production)
docker pull ghcr.io/ksahdsambn/cloudpilot:v0.2.0@sha256:7bc336798514364e52ff970b503aab9f9e03240421e28445217ecb1439d88a49

# Or set in .env before `docker compose up -d`:
# CLOUDPILOT_IMAGE=ghcr.io/ksahdsambn/cloudpilot:v0.2.0
```

- **Local Access**: `http://localhost:8080` (binds `127.0.0.1` by default; `postgres` exposes zero host ports).
- **HTTPS Reverse Proxy (Caddy / Nginx)**: Required for production domains, strict cookies, and WebAuthn Passkeys — see [deploy/README.md](deploy/README.md), [deploy/Caddyfile.example](deploy/Caddyfile.example), and [deploy/nginx.conf.example](deploy/nginx.conf.example).
- **Verification & Compliance**:

```sh
python3 compliance/audit_deps.py --require-docker --json
./scripts/verify local
./scripts/verify operations
./scripts/verify performance --mode smoke
```

---

## Frequently Asked Questions (FAQ)

<details>
<summary><strong>1. How does CloudPilot isolate multiple users sharing a single AWS account?</strong></summary>

CloudPilot implements **Shared Mode B** backed by **PostgreSQL 17 Forced Row-Level Security (RLS)** on a non-`BYPASSRLS` database role. Every transaction sets `app.user_id` and `app.user_role`. Admins store encrypted AWS credentials and delegate scoped aliases/regions/quotas; members only see their own resources, and cross-tenant lookups uniformly return `404`.
</details>

<details>
<summary><strong>2. Does CloudPilot depend on Cloudflare Workers, D1, or any third-party cloud runtime?</strong></summary>

**No.** CloudPilot is a 100% native Rust binary paired with PostgreSQL 17. Cloudflare is strictly an optional DNS adapter (`CP_DNS_ENABLED=false` by default) and can be disabled completely with zero outbound calls to Cloudflare, verified automatically by `compliance/audit_deps.py`.
</details>

<details>
<summary><strong>3. Does stopping or unmonitoring a Lightsail instance stop AWS billing?</strong></summary>

**No.** Under AWS Lightsail billing rules, stopped (`StopInstance`) and unmonitored (`unmonitor`) instances still reserve compute/storage and continue incurring monthly/hourly charges. Only confirmed deletion (`destroy` / `DeleteInstance`) stops instance charges. CloudPilot prominently warns users across the UI and documentation.
</details>

<details>
<summary><strong>4. How does CloudPilot prevent false-positive automatic instance destruction?</strong></summary>

Auto-destroy requires **all** of the following gates: (1) 3 consecutive complete telemetry samples (never using 24–48h delayed Cost Explorer estimates), (2) at least one verified pre-notice delivery receipt from a notification channel (total notification failure aborts destruction), (3) a cancellable/extendable 30-minute countdown, (4) `protection_locked == false` and no active maintenance lock, and (5) ARN + generation verification.
</details>

<details>
<summary><strong>5. Does CloudPilot run natively on ARM64 (AWS Graviton, Oracle Ampere, Raspberry Pi)?</strong></summary>

**Yes.** Every release publishes native multi-architecture Alpine 3.21 images (`linux/amd64` and `linux/arm64`) to `ghcr.io/ksahdsambn/cloudpilot`, cross-compiled cleanly without QEMU emulation.
</details>

<details>
<summary><strong>6. How do encrypted backups, upgrades, and rollbacks work?</strong></summary>

CloudPilot generates daily AES-GCM encrypted `.cpbak` backups (retaining `>= 7` copies, `RPO <= 24h`, `RTO <= 60m`). Before upgrading, run `cloudpilot backup`, then pull and recreate (`docker compose pull cloudpilot && docker compose up -d --remove-orphans`). Restoring on a clean host automatically revokes old sessions/tokens and pauses mutations until reconciliation completes.
</details>

---

<a id="documentation-hub"></a>

## Documentation Hub & Brand Assets

### Official Documentation

| Document | Audience | Contents |
| --- | --- | --- |
| [deploy/README.md](deploy/README.md) | Operators / SRE | 8-command Docker Compose setup, Caddy/Nginx HTTPS, external PG17, upgrade & rollback |
| [docs/release/README.md](docs/release/README.md) | Everyone | Full release overview, 27-group / 173-case requirement matrix, 6 end-to-end loops |
| [docs/release/admin-guide.md](docs/release/admin-guide.md) | Super Admins | CLI bootstrap, mandatory MFA, Shared Mode B, AWS Access Key & STS AssumeRole, 14-dim quotas |
| [docs/release/user-guide.md](docs/release/user-guide.md) | Members / Readonly | Instances, batch actions, 3-tier traffic & circuit-breaker, cron/DST, 5 DNS & 5 alert channels |
| [docs/release/api-and-iam-guide.md](docs/release/api-and-iam-guide.md) | Developers / IAM Admins | `/api/v1/*` REST + SSE, Bearer tokens, idempotency, confirmation tokens, least-privilege IAM JSON |
| [docs/release/operations-upgrade-recovery.md](docs/release/operations-upgrade-recovery.md) | SRE / DevOps | Dual-arch builds, SPDX SBOM, `OPS-01`/`OPS-02` backup & disaster recovery drills |
| [docs/release/cost-and-risk-disclosures.md](docs/release/cost-and-risk-disclosures.md) | All Users | AWS billing warnings, Cost Explorer fees/delay, Credits degradation, multi-cloud boundaries |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [SUPPORT.md](SUPPORT.md) · [CHANGELOG.md](CHANGELOG.md) | Community | Contributing workflow, security advisories, troubleshooting & release changelog |

### Brand Assets & Open Graph Media Kit

All official vector logos, raster app icons, banners, and social preview images are available in [`docs/assets/`](docs/assets/):

<table>
  <tr>
    <td align="center" width="25%">
      <img src="docs/assets/brand/logo-mark-rounded.svg" alt="CloudPilot App Icon SVG" width="72" /><br />
      <sub><a href="docs/assets/brand/logo-mark-rounded.svg">App Icon SVG</a> · <a href="docs/assets/brand/logo-icon-512.png">512px PNG</a> · <a href="docs/assets/brand/logo-icon-1024.png">1024px PNG</a></sub>
    </td>
    <td align="center" width="25%">
      <img src="docs/assets/brand/logo-light.svg" alt="CloudPilot Light Wordmark Logo" width="160" /><br />
      <sub><a href="docs/assets/brand/logo-light.svg">Light Lockup SVG</a> · <a href="docs/assets/brand/logo-mark.svg">Mark Only SVG</a></sub>
    </td>
    <td align="center" width="25%" bgcolor="#0B1519">
      <img src="docs/assets/brand/logo-dark.svg" alt="CloudPilot Dark Wordmark Logo" width="160" /><br />
      <sub><a href="docs/assets/brand/logo-dark.svg">Dark Lockup SVG</a></sub>
    </td>
    <td align="center" width="25%">
      <a href="docs/assets/og-social-preview.png"><img src="docs/assets/og-social-preview.png" alt="CloudPilot 1280x640 Open Graph Social Preview" width="180" /></a><br />
      <sub><a href="docs/assets/og-social-preview.png">GitHub OG (1280×640)</a> · <a href="docs/assets/og-card-1200x630.png">Web OG (1200×630)</a></sub>
    </td>
  </tr>
</table>

---

## License & Upstream Attribution

- Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
- Includes original and derivative domain logic concepts and reference algorithms ported and adapted from **[imengying/CloudFuse](https://github.com/imengying/CloudFuse)** (`3f2c97d1385a3899900b094575c923213d20c66e`, MIT License). Full source mapping and verbatim upstream license text are preserved under [`docs/upstream/`](docs/upstream/).

---
---

<a id="简体中文"></a>

<div align="right">
  <a href="#english">↑ 返回英文文档 / Back to English</a>
</div>

## 简体中文 — CloudPilot 项目详细介绍

### 什么是 CloudPilot？

**CloudPilot** 是一款基于 **原生 Rust**（`axum` + `tokio` + `sqlx`）与 **Vue 3 / TypeScript** 构建的**开源自托管多租户 AWS Lightsail 云控制平面**。

面向研发团队、工作室、小型云服务运维、教学实验环境以及注重数据主权的自托管用户，CloudPilot 支持管理员集中接入多个 AWS 账号（**IAM Access Key** 或 **STS `AssumeRole` + `ExternalId`**），通过 **共享模式 B** 与 **PostgreSQL 17 强制行级安全（Forced RLS）** 安全分配给多名成员自助管理，并提供 **14 维原子并发配额**、**三级流量计量与熔断保护**、**多层门禁自动销毁**、**5 种 DNS/DDNS 适配器**、**5 种通知渠道**、**费用/Credits/预算全景视图** 及 **AES-GCM 加密 `.cpbak` 备份恢复**。整个平台仅需 **两个容器**（`cloudpilot` + `postgres:17-alpine`）即可独立部署运行，彻底告别云厂商运行时锁定。

---

### 界面预览与交互展示

CloudPilot v0.2.0 全面重构了 **6 大业务域共 55 个响应式业务视图**（覆盖 `320px` 移动端至 `1851px+` 超宽屏及 `200%` 缩放全零横向溢出），严格遵循 WCAG 2.1 AA 对比度规范，零远端字体依赖，首屏核心 JS 压缩体积仅 **`61.59 KiB`**，冷缓存登录后 `/overview` 中位 LCP 仅 **`344 ms`**。

<p align="center">
  <img src="docs/assets/screenshots/showcase-collage.png" alt="CloudPilot v0.2.0 控制台界面总览与服务器列表" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/overview.png">
        <img src="docs/assets/screenshots/overview.png" alt="CloudPilot 总览仪表盘 — 实例指标、入出站流量趋势与区域分布环图" width="100%" />
      </a>
      <strong>总览仪表盘（<code>/overview</code>）</strong><br />
      管理员支持全局/个人视角无缝切换，实时 SSE 状态、入出站双向流量趋势（按需加载 ECharts 5）、区域分布环图与待处理告警一键下钻。
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/instances.png">
        <img src="docs/assets/screenshots/instances.png" alt="CloudPilot 服务器列表 — 卡片表格视图、配额胶囊与多选批量操作" width="100%" />
      </a>
      <strong>服务器集群与批量控制（<code>/instances</code>）</strong><br />
      支持卡片/表格双视图切换、实时配额胶囊、多维组合筛选、月流量进度条、保护锁徽标与原子批量操作预览/执行。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/instance-detail.png">
        <img src="docs/assets/screenshots/instance-detail.png" alt="CloudPilot 实例详情 — 六页签工作台、规格卡、销毁保护与 SSH 连接" width="100%" />
      </a>
      <strong>实例详情六页签工作台（<code>/instances/:id</code>）</strong><br />
      概览、监控、网络与防火墙、快照、自动化、操作记录六大页签，内置 SSH/RDP 连接抽屉、销毁保护锁，并严格隔离「移除监控」与「销毁实例」。
    </td>
    <td width="50%" valign="top">
      <a href="docs/assets/screenshots/login-passkey.png">
        <img src="docs/assets/screenshots/login-passkey.png" alt="CloudPilot 认证门禁 — Argon2id 密码登录、Passkey 一键无密码登录与强制 MFA" width="100%" />
      </a>
      <strong>安全认证与 Passkey 门禁（<code>/login</code>）</strong><br />
      Argon2id 口令哈希、WebAuthn Passkey 一键登录、超级管理员强制 MFA（TOTP / Passkey / 一次性恢复码）及 24 小时受邀注册机制。
    </td>
  </tr>
</table>

---

### 核心功能与特性

#### 1. 多租户身份体系、共享模式 B 与 PostgreSQL 17 强制 RLS
- **三角色权限模型（`super_admin` / `member` / `readonly`）**：应用数据库角色无 `BYPASSRLS` 权限，每笔事务注入 `app.user_id` 与 `app.user_role`，列表、详情、搜索、图表、SSE 推送与日志导出在跨租户访问时一律返回一致的 **`404`**。
- **共享模式 B 安全分发**：管理员集中托管经 AES-GCM `master_key` 加密的 AWS 凭据，并按用户分配账号别名、可用区域、套餐、镜像与动作白名单；普通成员永不接触云凭据，也无法窥探他人任何资源。
- **14 维原子并发配额**：覆盖实例台数、每日创建数、月流量、月预算、单机价格上限、每日换 IP 次数、DDNS 条数、销毁/自动销毁权限与账号有效期；事务级 SQL 预留防并发超配（20 路并发争抢 1 名额至多成功 1 次）。
- **高危操作双重门禁**：修改云凭据、权限变更、解除保护锁、开启自动销毁、手动销毁、资源转移、备份恢复及查看 Windows 明文 RDP 密码均强制要求 **5 分钟内二次认证** + 绑定规范化 `sha256` 参数摘要的 **`X-Confirmation-Token`** 单次确认凭证。

#### 2. 双模式 AWS 认证与 Lightsail 全生命周期管理
- **双凭据接入**：支持 IAM Access Key 与 **STS `AssumeRole`**（`ExternalId` + `<2048` 字符内联会话策略），带凭据隔离缓存、预过期刷新与 **9 维 IAM 能力矩阵探测**。
- **多区域发现与资源认领**：30 分钟增量同步 / 6 小时全量对账，支持认领未分配实例（默认开启销毁保护）及可审计的跨用户资源交接。
- **完整配套计算与网络资源**：单台/批量创建与费用预览、版本化启动模板、按用户与区域隔离的 SSH 密钥（一次性私钥下载）、受控 Windows RDP 解密（`Cache-Control: no-store`）、防火墙规则模板、手动/定时快照策略、静态 IPv4 绑定与迁移、块存储磁盘管理。
- **「移除监控」与「销毁实例」严格隔离**：移除监控仅移出面板纳管，绝不调用 AWS `DeleteInstance`，并醒目提示云端持续计费风险。

#### 3. 三级流量计量、强制熔断锁与零误删自动销毁
- **300 秒进出配对采样与防重复折半**：配对入出站指标桶、重叠窗口去重、缺失采样显式标记为不完整（绝不强行归零），针对 Lightsail 6 个半额度区域（`ap-south-1`、`ap-southeast-2/3/5`、`ap-east-1`、`sa-east-1`）严格防重复折半。
- **三级流量账本**：同步核算 **单实例账本**、**用户账本** 与 **账号-区域-等效规格共享池账本**（归一化 `_ipv6_` 双栈套餐），删除重建实例仍完整保留当月历史用量。
- **全路径熔断锁**：触发熔断强制关机后，手动开机、批量开机、定时任务、API 与换 IP 路径全部受熔断锁拦截；支持管理员跨月受控单次开机并监测 15 分钟回流数据。
- **多层门禁安全自动销毁**：必须同时满足 **连续 3 次完整采样**、**至少一条通知渠道返回预告受理回执**（全渠道失败则绝对阻断销毁）、**可原子取消/延长的 30 分钟倒计时**、**非保护锁/维护锁状态** 及 **ARN + 代次校验**，支持销毁前自动快照。

#### 4. 可恢复自动化队列、IANA/DST 排程与动态换 IP
- **持久化任务队列**：基于 PostgreSQL `FOR UPDATE SKIP LOCKED`、租约心跳与按实例/代次隔离的互斥锁；遇到崩溃导致云端结果不明时转入 `unknown_outcome` 人工核验，绝不盲目重放破坏性云调用。
- **精准定时排程与到期管理**：支持 5 段 Cron、一次性、每日/每周与到期销毁，完整处理 IANA 时区夏令时（DST）跳变跳过与回拨仅执行一次。
- **安全动态 IPv4 轮换**：自动拦截静态 IP、IPv6-only、熔断或锁定实例，至多执行 1 轮 Stop+Start，完成后自动联动双栈 DDNS 收敛。

#### 5. 5 种 DNS/DDNS 适配器与 5 渠道通知中心
- **5 种 DNS 服务商**：**Cloudflare DNS**、**AWS Route 53**、**阿里云 DNS**、**腾讯云 DNSPod** 与 **自定义签名 DNS Webhook**，支持 A / AAAA 双栈独立收敛、远端冲突差异检测与受管记录撤回。
- **5 种通知渠道**：**Telegram**、**Bark**、**Email（SMTP）**、**Discord** 与 **自定义签名 Webhook**，内置事务发件箱、免打扰时段（紧急销毁预告自动穿透）及 **出站 SSRF 防护**（拦截内网与云元数据地址 `169.254.169.254`）。

#### 6. 费用中心、AWS Credits 与预算诚实展示
- **费用透明与防误导**：对接 Cost Explorer（每日缓存、手刷限频、翻页硬上限与 `$0.01`/页查询费提示）、`billing:GetCredits`（明确区分有余额、已核实为空、无权限与暂不可用，**绝不以 `$0` 伪造无权限状态**）以及 AWS / 面板多币种分列预算。
- **延迟账单严禁触发销毁**：Cost Explorer 存在 24–48 小时延迟，超预算最多仅拦截新建实例，永久禁止触发关机或自动销毁。

#### 7. 开放 OpenAPI 3.1、实时 SSE 与企业级运维
- 冻结契约 `design/http/openapi.yaml` 静态生成前端类型，支持细粒度 Bearer API 令牌、24 小时 `Idempotency-Key` 幂等与 `/api/v1/events/stream` 实时事件流。
- 只追加脱敏操作审计、云 API 日志（含 AWS Request ID）、登录日志与系统日志；每日 AES-GCM 加密 `.cpbak` 备份（`RPO <= 24h`，`RTO <= 60m`），空主机恢复自动吊销旧会话并对账挂起任务；内置 `/healthz`、`/readyz`、`/metrics`。

---

### 为什么选择 CloudPilot？（核心优势对比）

| 对比维度 | CloudPilot（原生 Rust + Vue 3 + PG17） | AWS 原生 Lightsail 控制台 | 传统 Serverless / 脚本面板 |
| --- | --- | --- | --- |
| **多租户共享隔离** | 内置 **共享模式 B** + **PG17 强制 RLS** + 14 维原子配额 | 需手工编排复杂 IAM，无团队配额与共享池视图 | 多为单管理员或仅靠应用层过滤，存在越权风险 |
| **平台独立性** | **零厂商绑定** — Docker Compose 任意 Linux 可跑，关闭 Cloudflare 仍完整运行 | 仅限 AWS 控制台，缺少多 DNS/多通道联动 | 常强绑定 Cloudflare Workers / D1 / Queues / Wasm |
| **防超额与防误删** | 三级流量账本、防重复折半、全路径熔断锁、3 采样 + 预告回执门禁 | 仅基础告警，无跨实例共享池与多门禁倒计时 | 单点阈值易误触发，缺少预告受理校验 |
| **性能与资源占用** | 单一原生 Rust 二进制，首屏 JS 仅 **`61.59 KiB`**，LCP **`344 ms`**，双架构 `amd64/arm64` | 重型多页控制台 | 冷启动延迟、Wasm 限制或高内存解释型运行时 |
| **安全与可审计性** | 5 分钟重认证 + `X-Confirmation-Token`、移除监控与销毁隔离、脱敏只追加日志、加密 `.cpbak` | 高危删除缺少统一倒计时与预告屏障 | 缺少规范化确认摘要与崩溃防重放机制 |
| **工程验证完备度** | **27 组需求 / 173 项验收条款**、146 项前端单测、Rust 静态契约与 `CF-01` 合规审计 | 闭源黑盒 | 缺乏系统化故障注入与恢复验证 |

---

### 适用范围、典型场景与产品边界

#### 适用场景
- **研发团队与工作室**：集中管理公司或团队的 AWS 账号，安全授权多名成员自助开停机，用硬配额、可用区域白名单与到期排程防止测试机失控。
- **独立运维与轻量 MSP**：在一个高性能面板中统一管理跨区域 Lightsail 机群、5 家 DNS 动态解析、多渠道告警与月度费用/赠金余额。
- **高校实验、培训与临时沙箱**：受邀注册 + 账号有效期 + 只读审计角色 + 自动清理，低成本构建隔离可控的云实验环境。
- **流量敏感型业务节点**：通过单机/用户/共享池三级流量熔断与安全自动销毁门禁，避免超额流量账单，同时彻底杜绝偶发采样缺口导致的误删。
- **注重数据主权的自托管部署**：完整运行在自有 Linux VPS、内网服务器或 ARM64 / Graviton 主机上，数据与密钥完全掌握在自己手中。

#### 当前范围与诚实披露
- **当前正式交付计算平台**：完整支持 **AWS Lightsail**（配套 STS、Service Quotas、Billing Credits、Cost Explorer、Budgets、Route 53），以及 **5 种独立 DNS 适配器**与 **5 种通知渠道**。
- **AWS 计费机制重要提醒**（详见 [docs/release/cost-and-risk-disclosures.md](docs/release/cost-and-risk-disclosures.md)）：
  - Lightsail 实例执行**关机（`StopInstance`）或移除监控（`unmonitor`）均不停止 AWS 计费**，唯有确认执行销毁（`DeleteInstance`）后才会停止实例套餐计费。
  - 未绑定的闲置静态 IP、快照与卸载的附加磁盘均会产生持续存储/占用费。
  - Cost Explorer 按分页请求收费（约 `$0.01`/次）且有 24–48 小时延迟；CloudPilot 已内置每日缓存、限频与翻页上限，且严禁据此触发自动销毁。
- **多云演进路线图（后续版本规划）**：
  - 后续计划逐步扩展至 AWS EC2、阿里云 ECS、腾讯云 Lighthouse、Google Cloud、Microsoft Azure、Oracle Cloud、DigitalOcean、Vultr 等具备官方 API 的云平台。依据 `CF-01` 合规约束，当前版本不预埋闲置 SDK 或空壳入口。

---

### 系统架构与安全机制

<p align="center">
  <img src="docs/assets/diagrams/architecture.png" alt="CloudPilot 系统架构图 — 七模块无环 Rust 工作区与双容器架构" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/diagrams/security-rls-isolation.png" alt="CloudPilot 共享模式 B 多租户强隔离与纵深防御机制" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/diagrams/traffic-safety-pipeline.png" alt="CloudPilot 三级流量账本、强制熔断锁与多层安全自动销毁流水线" width="100%" />
</p>

---

### 快速开始与生产部署

#### 方式一：标准干净主机 8 条命令冷启动

运行环境要求：Linux 内核 `>= 6.1`、Docker Engine `>= 26.0`、Docker Compose 插件 `>= v2.24`。

```sh
git clone https://github.com/ksahdsambn/CloudPilot.git
cd CloudPilot
cp .env.example .env
./scripts/init-secrets
docker compose config --quiet
docker compose up -d
docker compose ps
docker compose exec cloudpilot cloudpilot admin bootstrap
```

> **密钥安全提示**：`./scripts/init-secrets` 幂等生成 `./secrets/` 下的 `master_key`、`db_password` 与 `backup_key`（`0400` 权限）。请务必离线加密保管 `master_key` 与 `backup_key`，一旦丢失将导致已存储云凭据和 `.cpbak` 备份永久无法解密。

#### 方式二：直接拉取 GHCR 双架构预构建镜像（`amd64` / `arm64`）

```sh
# 推荐生产环境使用不可变版本摘要
docker pull ghcr.io/ksahdsambn/cloudpilot:v0.2.0@sha256:7bc336798514364e52ff970b503aab9f9e03240421e28445217ecb1439d88a49

# 或在 .env 中设置后启动：
# CLOUDPILOT_IMAGE=ghcr.io/ksahdsambn/cloudpilot:v0.2.0
```

- **本机访问**：`http://localhost:8080`（默认仅监听 `127.0.0.1`，PostgreSQL 不暴露任何宿主机端口）。
- **正式域名 HTTPS 反代（Caddy / Nginx）**：详见 [deploy/README.md](deploy/README.md)、[deploy/Caddyfile.example](deploy/Caddyfile.example) 与 [deploy/nginx.conf.example](deploy/nginx.conf.example)。
- **合规与验收核验**：

```sh
python3 compliance/audit_deps.py --require-docker --json
./scripts/verify local
./scripts/verify operations
./scripts/verify performance --mode smoke
```

---

### 常见问题（FAQ）

<details>
<summary><strong>1. 多名用户共享同一个 AWS 账号时，如何确保数据完全隔离？</strong></summary>

CloudPilot 在 PostgreSQL 17 层面启用并强制执行 **行级安全策略（Forced RLS）**，业务应用使用无 `BYPASSRLS` 权限的最小角色，每笔事务注入 `app.user_id` 与 `app.user_role`。普通成员仅可见本人名下资源，跨租户访问列表、详情、搜索、图表、SSE 事件流或导出均统一返回 `404`。
</details>

<details>
<summary><strong>2. 部署 CloudPilot 是否需要 Cloudflare Workers 或 D1？</strong></summary>

**完全不需要。** CloudPilot 是独立的原生 Rust 服务 + PostgreSQL 17 架构。Cloudflare 仅作为可选 DNS 适配器保留（默认 `CP_DNS_ENABLED=false`），关闭后零 Cloudflare 出站请求，并由 `compliance/audit_deps.py` 自动化校验。
</details>

<details>
<summary><strong>3. 实例关机或“移除监控”后，AWS 还会继续扣费吗？</strong></summary>

**会继续计费。** AWS Lightsail 关机仍保留底层计算与存储容量，移除监控仅移出面板纳管池，两者都不会删除 AWS 实例本体。只有确认执行**销毁实例（`DeleteInstance`）**后才会停止计费。
</details>

<details>
<summary><strong>4. 自动销毁如何杜绝因网络抖动或采样缺失引发的误删？</strong></summary>

自动销毁必须同时通过多重硬门禁：连续 3 次完整采样确认超限（严禁依据延迟 24–48 小时的 Cost Explorer 账单）、至少一条通知渠道返回预告受理回执（全部渠道失败则绝对中止销毁）、30 分钟可原子取消/延长的倒计时窗口、未开启销毁保护锁与维护锁，以及云端 ARN 与资源代次核验。
</details>

<details>
<summary><strong>5. 是否支持 ARM64 服务器（如 AWS Graviton、树莓派、ARM VPS）？</strong></summary>

**原生支持。** 每个版本均在 GHCR 发布 `linux/amd64` 与 `linux/arm64` 双架构 Alpine 3.21 镜像（`ghcr.io/ksahdsambn/cloudpilot`），采用原生交叉编译，无 QEMU 性能损耗。
</details>

---

### 完整文档导航与品牌资产

- **部署与运维手册**：[deploy/README.md](deploy/README.md) · [docs/release/operations-upgrade-recovery.md](docs/release/operations-upgrade-recovery.md)
- **发布总览与需求矩阵**：[docs/release/README.md](docs/release/README.md)
- **管理员与用户手册**：[docs/release/admin-guide.md](docs/release/admin-guide.md) · [docs/release/user-guide.md](docs/release/user-guide.md)
- **开放 API 与最小 IAM 策略**：[docs/release/api-and-iam-guide.md](docs/release/api-and-iam-guide.md) · [`design/http/openapi.yaml`](design/http/openapi.yaml) · [`design/aws/iam_policies/`](design/aws/iam_policies/)
- **费用与风险披露**：[docs/release/cost-and-risk-disclosures.md](docs/release/cost-and-risk-disclosures.md)
- **社区治理与支持**：[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [SUPPORT.md](SUPPORT.md) · [CHANGELOG.md](CHANGELOG.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **品牌 Logo 与 OG 视觉套件**：[`docs/assets/brand/`](docs/assets/brand/)（SVG/PNG 图标与亮暗横版 Logo）、[`docs/assets/og-social-preview.png`](docs/assets/og-social-preview.png)（1280×640 GitHub Social Preview）、[`docs/assets/og-card-1200x630.png`](docs/assets/og-card-1200x630.png)

---

### 开源许可与上游致谢

- 本项目基于 **Apache License 2.0** 协议开源，详见 [LICENSE](LICENSE)、[NOTICE](NOTICE) 与 [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES)。
- 部分领域算法与核心概念移植并重构自 **[imengying/CloudFuse](https://github.com/imengying/CloudFuse)**（提交 `3f2c97d1385a3899900b094575c923213d20c66e`，MIT License），完整源码映射与上游许可原文已留存于 [`docs/upstream/`](docs/upstream/)。
