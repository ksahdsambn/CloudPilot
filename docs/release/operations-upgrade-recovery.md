# CloudPilot 部署、升级、回退与灾难恢复手册（OPS-01 / OPS-02）

本手册面向生产环境 SRE 与运维工程师，整合 `deploy/README.md`、`compose.yaml`、`.env.example`、`Dockerfile`、`deploy/Caddyfile.example`、`deploy/nginx.conf.example`、`deploy/compose.external-db.yaml` 与 `deploy/systemd/cloudpilot-soak.service.example`，提供从冷启动部署、双架构构建、一条命令滚动升级、匹配版本回退到加密备份与干净主机恢复演练的完整操作规程。

---

## 1. 最低已测依赖版本与原生 CLI 子命令

### 1.1 运行环境最低要求（已对照 `deploy/README.md`）

| 组件 | 最低要求 | 已实测版本 | 说明 |
| --- | --- | --- | --- |
| 操作系统 | Linux 内核 `>= 6.1`（cgroup v2） | Debian 13 (`trixie`, 6.12) | 原生支持 `linux/amd64` 与 `linux/arm64` |
| Docker Engine | `>= 26.0` | `29.9.1` | 启用 BuildKit |
| Docker Compose 插件 | `>= v2.24` | `v5.6.0` | 使用 `docker compose`（非旧版 `docker-compose`） |
| Docker Buildx | `>= v0.14` | `v0.38.0` | 支持 `--platform=$BUILDPLATFORM` 与 `tonistiigi/xx` 原生交叉构建 |
| PostgreSQL 镜像 | `postgres:17-alpine` | `17.12` | 容器内同步固定 `postgresql17-client`（`pg_dump`/`pg_restore`） |
| 源码构建工具链 | Rust `1.100.1`、Node `24.23.0`、pnpm `10.28.1` | 已在 `Dockerfile` 内固定 | 支持 `--locked` 与 `--frozen-lockfile` 可复现构建 |

### 1.2 `cloudpilot` 二进制子命令清单（已核对 `crates/cloudpilot/src/cli.rs`）

| 命令 | 参数 | 用途 |
| --- | --- | --- |
| `cloudpilot serve` | `--listen <ADDR>`（`CP_LISTEN_ADDR`，默认 `0.0.0.0:8080`）、`--db-wait-secs <N>`（`CP_DB_STARTUP_WAIT_SECS`，默认 `30`） | 启动 HTTP API 服务、静态前端托管与后台调度/采集/执行器 |
| `cloudpilot admin bootstrap` | *(无额外参数)* | 签发单次、15 分钟有效的首位 `super_admin` 引导令牌并仅打印至本地 stdout |
| `cloudpilot backup` | `--target <DIR>`（`CP_BACKUP_DIR`，默认 `/var/lib/cloudpilot/backups`） | 在 `REPEATABLE READ READ ONLY` 一致性快照下导出并加密生成 `.cpbak` 归档 |
| `cloudpilot restore` | `--archive <PATH>`（必填） | 校验密钥分离/清单/AES-GCM/架构版本后还原至目标库，并立即执行恢复后安全锁定 |
| `cloudpilot secrets init` | `--dir <DIR>`（`CP_SECRETS_DIR`，默认 `/run/secrets`） | 幂等初始化缺失的 `master_key`、`db_password`、`backup_key`（绝不覆盖已有文件） |
| `cloudpilot migrate` | *(读取 `CP_DATABASE_URL`)* | 执行内置 PostgreSQL 17 迁移脚本（`0001..0012`） |

---

## 2. 生产部署、两条登录路径与环境变量

### 2.1 干净主机 8 条冷启动命令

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

安全边界说明：
- `./scripts/init-secrets` 创建 `./secrets`（`0700`）并以非 root 调用 `cloudpilot secrets init`，生成 `master_key`、`db_password`、`backup_key`（`0400`），并自动对齐非 root 宿主用户的 `CLOUDPILOT_UID`/`CLOUDPILOT_GID`。重复运行严格幂等，绝不覆盖已有密钥。
- `postgres` 仅挂载在内部网络 `cloudpilot_internal`（`internal: true`），不向宿主机暴露 `5432` 端口；`cloudpilot` 默认仅绑定 `127.0.0.1:8080`（可通过 `CLOUDPILOT_BIND_HOST` / `CLOUDPILOT_PORT` 调整）。
- 关闭可选模块（`CP_DNS_ENABLED=false`、`CP_NOTIFICATIONS_ENABLED=false`）时服务仍可独立健康启动。

### 2.2 本机 `localhost` vs 正式 HTTPS 域名登录路径（WebAuthn / Origin / Cookie）

WebAuthn Passkey、CSRF Origin 校验与会话 Cookie 强依赖 `CP_PUBLIC_ORIGIN` 与 `CP_COOKIE_SECURE` 的一致配置：

| 场景 | `.env` 关键设置 | 反向代理与 TLS 要求 |
| --- | --- | --- |
| **路径 A：本机 `localhost` 首次验证** | `CLOUDPILOT_BIND_HOST=127.0.0.1`<br>`CLOUDPILOT_PORT=8080`<br>`CP_PUBLIC_ORIGIN=http://localhost:8080`<br>`CP_COOKIE_SECURE=false`<br>`CP_TRUSTED_PROXIES=` | 直接浏览器访问 `http://localhost:8080`（注意：`localhost` 属于浏览器 WebAuthn 安全上下文，切勿用非 HTTPS 的明文公网 IP 或域名注册 Passkey） |
| **路径 B：正式 HTTPS 域名（生产推荐）** | `CLOUDPILOT_BIND_HOST=127.0.0.1`<br>`CLOUDPILOT_PORT=8080`<br>`CP_PUBLIC_ORIGIN=https://cloudpilot.example.com`<br>`CP_COOKIE_SECURE=true`<br>`CP_TRUSTED_PROXIES=127.0.0.1/32,::1/128,172.16.0.0/12` | 使用 `deploy/Caddyfile.example` 或 `deploy/nginx.conf.example` 终止 TLS 1.2/1.3，透传 `X-Forwarded-Proto` / `X-Forwarded-Host` / `X-Real-IP`，并对 `/api/v1/events/stream` 关闭缓冲（Caddy `flush_interval -1`；Nginx `proxy_buffering off`） |

> **可信代理防伪造提示**：仅当连接来源 IP 命中 `CP_TRUSTED_PROXIES` 时，CloudPilot 才会解析 `X-Forwarded-For` / `X-Real-IP`（`crates/cloudpilot/src/runtime/config.rs::resolve_client_ip`）；直连暴露时必须保持 `CP_TRUSTED_PROXIES` 为空。

### 2.3 外部 PostgreSQL 17 与 Systemd 托管

- **接入外部 PostgreSQL**：在 `.env` 中设置 `COMPOSE_FILE=compose.yaml:deploy/compose.external-db.yaml` 与 `CP_DATABASE_URL=postgres://cloudpilot:<password>@pg.example.com:5432/cloudpilot?sslmode=require`（或 `CP_DATABASE_URL_FILE`，也可使用 `?sslmode=verify-full`），随后执行 `docker compose up -d` 即可禁用内置 `postgres` 容器。
  - **重要说明**：`RuntimeConfig::from_lookup`（`crates/cloudpilot/src/runtime/config.rs`）在使用 `CP_DB_HOST` 拼接连接串时**不会解析 `CP_DB_SSL_MODE`**；凡需启用 PostgreSQL TLS，**必须**将 `?sslmode=require` / `verify-full` 直接写入 `CP_DATABASE_URL` 或 `CP_DATABASE_URL_FILE`。
- **内嵌迁移与目录说明**：SQL 迁移（`0001..0012`）通过 `sqlx::migrate!("../../migrations")`（`crates/cp-db/src/db.rs`）在编译期直接嵌入二进制，`RuntimeConfig::from_lookup` **不读取** `.env.example` / `compose.yaml` 中的 `CP_MIGRATIONS_DIR` 或 `CP_DATA_DIR`（`CP_DATA_DIR` 仅作容器卷路径占位）；运行时实际读取的路径变量为 `CP_BACKUP_DIR`（默认 `/var/lib/cloudpilot/backups`）、`CP_SECRETS_DIR`（默认 `/run/secrets`）与 `CP_STATIC_WEB_DIR`/`CP_STATIC_DIR`。
- **Systemd 服务托管**：生产长期运行或 `PERF-01`（4 vCPU / 8 GiB）长稳测试可部署 `deploy/systemd/cloudpilot-soak.service.example` 至 `/etc/systemd/system/cloudpilot-soak.service`，配置 `TimeoutStopSec=45` 对齐 `CLOUDPILOT_STOP_GRACE_PERIOD=35s`（覆盖应用内 `CP_SHUTDOWN_GRACE_SECS=30s` 优雅收尾）。

### 2.4 运行时实际解析环境变量 vs 数据库/管理接口配置项

对照 `crates/cloudpilot/src/runtime/config.rs`（`RuntimeConfig::from_lookup`）与 `crates/cloudpilot/src/cli.rs`：
- **运行时实际读取的环境配置**：`CP_LISTEN_ADDR`、`CP_BIND_ADDR`、`CP_PORT`、`CP_TRUSTED_PROXIES`、`CP_DATABASE_URL_FILE`、`CP_DATABASE_URL`/`DATABASE_URL`、`CP_DB_HOST`、`CP_DB_PORT`、`CP_DB_NAME`、`CP_DB_USER`、`CP_DB_PASSWORD_FILE`/`CP_DB_PASSWORD`、`CP_SYSTEM_DATABASE_URL`、`CP_SCANNER_DATABASE_URL`、`CP_REQUIRE_DB_FOR_READINESS`、`CP_DB_MAX_CONNECTIONS`、`CP_DB_MIN_CONNECTIONS`、`CP_DB_ACQUIRE_TIMEOUT_MS`/`_SECS`、`CP_DB_IDLE_TIMEOUT_SECS`、`CP_DB_STARTUP_WAIT_SECS`、`CP_SECRETS_DIR`、`CP_MASTER_KEY_FILE`、`CP_BACKUP_KEY_FILE`、`CP_BACKUP_DIR`、`CP_STATIC_WEB_DIR`/`CP_STATIC_DIR`、`CP_PUBLIC_BASE_URL`/`CP_PUBLIC_ORIGIN`、`CP_COOKIE_SECURE`、`CP_DNS_ENABLED`、`CP_NOTIFICATIONS_ENABLED`、`CP_BOOTSTRAPPED`、`CP_MAINTENANCE_MODE`、`CP_REQUEST_TIMEOUT_MS`/`_SECS`、`CP_HTTP_*`、`CP_MAX_CONCURRENT_REQUESTS`、`CP_BUDGET_*`、`CP_SHUTDOWN_GRACE_MS`/`_SECS`。
- **非环境变量控制（由数据库与 Admin API/UI 管理）**：出站 CIDR 白名单（`/api/v1/system/egress-allowlist`）、定时备份排程与副本保留数（`GET/PUT /api/v1/system/backups/schedule`）、以及数据保留周期（`data_retention_policies`）。`.env.example` / `compose.yaml` 中保留的 `CP_DB_SSL_MODE`、`CP_MIGRATIONS_DIR`、`CP_DATA_DIR`、`CP_BACKUP_SCHEDULE`、`CP_BACKUP_RETENTION_COUNT`、`CP_AUDIT_RETENTION_DAYS`、`CP_METRICS_RETENTION_DAYS`、`CP_LOG_RETENTION_DAYS`、`CP_EGRESS_ALLOWLIST` 当前均不被 `RuntimeConfig::from_lookup` 解析。

---

## 3. 双架构（`linux/amd64` + `linux/arm64`）镜像构建与 SBOM

`Dockerfile` 采用 `--platform=$BUILDPLATFORM` 与 `tonistiigi/xx` 原生交叉编译（基础运行时 `alpine:3.21` 已锁定摘要，内含 CA 证书、`tzdata` 与 `postgresql17-client`，非 root UID/GID `10001`）：

```sh
# 1. 多架构构建并推送不可变镜像
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -t ghcr.io/ksahdsambn/cloudpilot:v0.1.0 \
  --push .

# 2. 核验多架构索引摘要（生产部署固定 tag@sha256:...）
docker buildx imagetools inspect ghcr.io/ksahdsambn/cloudpilot:v0.1.0

# 3. 生成 SPDX JSON SBOM、校验和并执行漏洞扫描与合规审计
syft ghcr.io/ksahdsambn/cloudpilot:v0.1.0 -o spdx-json > cloudpilot-sbom.spdx.json
sha256sum cloudpilot-sbom.spdx.json > cloudpilot-sbom.spdx.json.sha256
trivy image --severity HIGH,CRITICAL ghcr.io/ksahdsambn/cloudpilot:v0.1.0
python3 compliance/audit_deps.py --require-docker
```

---

## 4. 一条命令升级与匹配版本回退（`OPS-01`）

### 4.1 升级前强制备份与解密核验

任何版本升级前**必须**先执行一致性加密备份并验证可解密：

```sh
# 记录当前运行镜像版本与摘要
docker compose images cloudpilot

# 创建升级前加密备份
docker compose exec cloudpilot cloudpilot backup --target /var/lib/cloudpilot/backups

# 若需通过 API 校验最新备份完整性（或使用管理端备份列表校验接口）
# 确认备份可由当前 backup_key 解密且 schema_version 匹配后再继续升级
```

### 4.2 一条命令滚动升级

在 `.env` 中将 `CLOUDPILOT_IMAGE` 更新为目标不可变 `tag@sha256:<digest>`，随后执行：

```sh
docker compose pull cloudpilot && docker compose up -d --remove-orphans
```

`cloudpilot` 启动时自动通过 PostgreSQL 迁移互斥锁应用增量迁移，完成后验证就绪状态：

```sh
docker compose ps && curl -fsS "http://127.0.0.1:${CLOUDPILOT_PORT:-8080}/readyz"
```

### 4.3 升级失败与不向后兼容迁移的“库 + 镜像”匹配回退

**严禁**在数据库已执行不向后兼容迁移后仅降级 `cloudpilot` 应用镜像！必须严格执行**数据库 + 应用镜像匹配回退**：

1. **立即停止应用服务与入口流量**：
   ```sh
   docker compose stop cloudpilot
   ```
2. **还原 `.env` 中的 `CLOUDPILOT_IMAGE` 至升级前旧版不可变摘要**。
3. **使用匹配的旧版镜像还原升级前 `.cpbak` 加密备份**：
   ```sh
   docker compose run --rm --no-deps cloudpilot \
     cloudpilot restore --archive /var/lib/cloudpilot/backups/<pre-upgrade-backup>.cpbak
   ```
4. **启动旧版服务并核验健康检查与恢复后对账状态**：
   ```sh
   docker compose up -d
   curl -fsS "http://127.0.0.1:${CLOUDPILOT_PORT:-8080}/readyz"
   ```
5. **完成恢复后核查**（见第 5.3 节）后再恢复反向代理公网流量。

---

## 5. 加密备份与干净主机灾难恢复演练（`OPS-02`，`RPO <= 24h` / `RTO <= 60m`）

### 5.1 备份策略与内容覆盖

- **默认策略（Admin API/UI 与数据库配置）**：默认每日 `02:00 UTC`（`0 2 * * *`）、`retain_count = 7`（强制最低保留 `7` 份），通过 `GET/PUT /api/v1/system/backups/schedule`（`BackupScheduleConfigDto`）查看与调整，而非通过 `CP_BACKUP_SCHEDULE` / `CP_BACKUP_RETENTION_COUNT` 环境变量生效；支持手动触发（`cloudpilot backup` 或 `POST /api/v1/system/backups`）与外置存储同步。
- **数据保留周期默认值（`migrations/0011_audit_backups_retention_overview.sql`）**：`traffic_metric_buckets_300s`=`45` 天（计量核心硬上限 `RETENTION_300S_DAYS=63`）、`traffic_rollups_hourly`=`365` 天（硬上限 `RETENTION_HOURLY_DAYS=455`）、`traffic_rollups_daily`=`1095` 天、`audit_logs`=`365` 天、`cloud_api_logs`=`90` 天、`login_audit_logs`=`180` 天、`jobs`=`90` 天、`notification_outbox`=`90` 天、`backup_records`=`30` 天；同样由数据库 `data_retention_policies` 管理，不由 `CP_AUDIT_RETENTION_DAYS` / `CP_METRICS_RETENTION_DAYS` / `CP_LOG_RETENTION_DAYS` 解析。
- **数据覆盖**：在 PostgreSQL `REPEATABLE READ READ ONLY` 一致性事务快照下通过 `pg_dump --format=custom` 导出完整库（含配置、云账号密文、任务队列、用户归属、流量历史账本、审计日志与安全锁），连同版本/摘要清单封装为 AES-256-GCM 加密的 `<backup_id>.cpbak` 文件。
- **强制隔离与失败通知**：校验 `backup_key != master_key`；任意备份或校验失败立即触发管理员通知。

### 5.2 干净主机恢复演练流程（验证 `RPO <= 24h`, `RTO <= 60m`）

1. **准备干净主机**：拉取代码或固定镜像，准备 `.env` 与离线保管的 `./secrets/{master_key,db_password,backup_key}`（权限 `0700` / `0400`），启动空库 `postgres`：
   ```sh
   docker compose up -d postgres
   ```
2. **拷贝 `.cpbak` 归档至备份卷/目录**（如 `/var/lib/cloudpilot/backups/`），并确保 `cloudpilot` 尚未开放外部业务流量（若在线上库通过 API 恢复，必须先以 `super_admin` + `X-Confirmation-Token` 开启 `POST /api/v1/system/maintenance` 维护模式）。
3. **执行隔离恢复**：
   ```sh
   docker compose run --rm --no-deps cloudpilot \
     cloudpilot restore --archive /var/lib/cloudpilot/backups/<backup_id>.cpbak
   ```
   - 若 `backup_key` 错误、归档被篡改或 `schema_version` 不匹配，恢复程序在触及目标数据库之前即失败退出。
   - 若目标库为空库，系统自动预置所需最小权限 PostgreSQL 角色后导入自定义归档。

### 5.3 恢复后强制安全锁定与未知任务对账（防旧权复活与旧动作重放）

`execute_isolated_restore` 在 `pg_restore` 完成后**立即在同一事务链路执行强制安全锁定**（`post_restore_security_lockdown`）：
1. **吊销全部旧访问凭证**：立即清除/失效全部 `user_sessions`、全部 `api_tokens`、递增全部用户的 `users.token_version`，并作废所有未消费的 `reauth_confirmations`。
2. **冻结存疑授权**：对于恢复点之后无法确认未被撤销的 `user_account_grants`，强制置为 `frozen`（`revocation_freeze`），防止恢复旧备份导致已撤权用户重新获得云账号权限。
3. **暂停变更与停放遗留任务**：将系统切换为 `mutations_paused = true`（`reconcile_only` 运行模式），停放在途未完成任务并清理陈旧互斥锁，**绝不自动重放旧备份中的启停、换 IP 或销毁任务**。

**恢复调度前必做核查**：
1. 管理员重新登录并完成 MFA 验证。
2. 检查云账号凭据有效性与被冻结的授权，确认安全后再解冻有效授权。
3. 调用 `GET /api/v1/system/reconciliation` 与 `POST /api/v1/system/reconciliation/run` 对账未知状态任务（`unconfirmed`）、租约、资源代次、DNS 与 AWS 实际状态。
4. 确认全部对账无误后，携带 5 分钟重认证与 `X-Confirmation-Token` 调用 `POST /api/v1/system/reconciliation/resume-mutations` 退出 `reconcile_only` 模式并恢复业务调度与反代流量。

---

## 6. 健康探针、指标监控与性能基线（`OPS-02` / `PERF-01`）

### 6.1 监控与探针端点

| 端点 | 认证 | 用途与返回值 |
| --- | --- | --- |
| `GET /healthz` | 公开 | 进程存活探针：始终返回 `200`（停机收尾期间 `status: "degraded"`, `checks.shutdown: "draining"`），包含 `bootstrapped`、`dns`、`notifications` 模块状态 |
| `GET /readyz` | 公开 | 业务就绪探针：检查 `is_accepting_work()` 与 PostgreSQL 连通性；就绪返回 `200`（`checks.mode: "normal" \| "maintenance" \| "uninitialized"`），停机排水或数据库不可用时返回 `503` |
| `GET /metrics` | 公开（建议内网/反代限制访问） | 默认返回 Prometheus 文本格式（`text/plain; version=0.0.4`）；携带 `?format=json` 或 `Accept: application/json` 返回 JSON |
| `GET /api/v1/system/health/live` / `/ready` | 公开 | `/api/v1` 命名空间健康探针 |
| `GET /api/v1/system/metrics` | `super_admin` | 受控系统运行指标快照（含 HTTP 延迟直方图、错误率、连接池等待、队列深度、最老任务年龄、采集覆盖率、AWS 限流计数、熔断次数、通知失败与最近备份时间） |
| `GET /api/v1/system/info` | 已认证用户 | 返回版本、Git Commit 与当前系统运行模式 |

### 6.2 `PERF-01` 发布参考门槛（4 vCPU / 8 GiB RAM / Linux amd64）

在 100 用户、20 账号、1,000 实例、30 天小时聚合、100 万审计记录、200 读 RPS + 10 动作 RPS 混合负载下：
- 本地列表/详情读取：`p95 <= 100 ms`, `p99 <= 250 ms`；总览与 30 天图表：`p95 <= 250 ms`, `p99 <= 500 ms`
- 动作入队：`p95 <= 200 ms`, `p99 <= 500 ms`；错误率 `< 0.1%`
- 应用容器空闲 RSS `<= 200 MiB`，混合负载峰值 `<= 768 MiB`，24 小时不重启连续压测末小时较第 2 小时 RSS 增长 `<= 10%`
- 1,000 台实例全轮次流量采集（模拟 100 ms/次、全局 40 RPS 上限）`<= 240 s`
- 首屏核心 JS（gzip）`<= 250 KiB`，冷缓存总览 LCP 中位数 `<= 2.5 s`
