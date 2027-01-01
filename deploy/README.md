# CloudPilot 部署与运维手册（OPS-01 / OPS-02）

本文档提供 CloudPilot 生产环境与本地环境的标准化部署、密钥初始化、双架构镜像构建、反向代理 HTTPS 配置、外部 PostgreSQL 接入、加密备份恢复、一键升级以及匹配回退流程。

---

## 1. 最低已测依赖版本与架构支持

| 组件 | 最低要求 | 已实测版本 | 说明 |
| --- | --- | --- | --- |
| **操作系统** | Linux 内核 `>= 6.1`（cgroup v2） | Debian GNU/Linux 13 (`trixie`, 内核 `6.12`) | 支持 `linux/amd64` 与 `linux/arm64` 原生节点 |
| **Docker Engine** | `>= 26.0` | `29.9.1` | 需启用 BuildKit（默认开启） |
| **Docker Compose 插件** | `>= v2.24` | `v5.6.0` | 使用 `docker compose` v2/v5 CLI（非旧版 `docker-compose`） |
| **Docker Buildx** | `>= v0.14` | `v0.38.0` | 支持 `--platform=$BUILDPLATFORM` 多架构交叉构建 |
| **数据库镜像** | `postgres:17-alpine` | `postgres:17-alpine`（17.12） | 容器内已同步固定 `postgresql17-client` |
| **工具链（源码构建时）** | Rust `1.100.1`、Node `24.23.0`、pnpm `10.28.1` | 已在 `Dockerfile` 内固定 | 支持 `--locked` 与 `--frozen-lockfile` 可复现构建 |

---

## 2. 标准干净主机冷启动部署（8 条可复现命令）

在干净 Linux 主机上按以下 8 条命令即可完成首次构建、密钥初始化、配置校验、启动与管理员初始化：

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

### 冷启动关键安全与行为说明

1. **`./scripts/init-secrets` 幂等性与权限**：
   - 自动创建 `./secrets` 目录（权限 `0700`）并调用一次性非 root `cloudpilot secrets init` 容器（`--profile init`）或本地管理命令生成 `master_key`、`db_password`、`backup_key`（权限 `0400`）。
   - **严格幂等**：若上述密钥文件已存在且非空，脚本绝不覆盖已有密钥。
   - **非 root 对齐**：若当前由宿主机非 root 操作者（如 UID `1000`）执行，`init-secrets` 会将 `.env` 中 `CLOUDPILOT_UID`/`CLOUDPILOT_GID` 对齐为当前非 root UID/GID，确保容器以非 root 身份运行且可读受限 `0400` 密钥文件。
2. **未初始化保护门禁**：
   - 数据库首次迁移完成后，若尚无超级管理员，`cloudpilot` 仍可进入 `ready` 就绪状态，但仅开放健康检查和引导初始化入口，所有业务 API 一律阻断。
   - 执行 `docker compose exec cloudpilot cloudpilot admin bootstrap` 后，单次初始化令牌仅直接输出给运行 CLI 的本地操作者终端（HTTP 接口与日志绝不输出）。完成首名超级管理员创建后，初始化入口立即永久关闭。
3. **独立离线启动能力**：
   - 默认 `.env.example` 中 `CP_DNS_ENABLED=false`、`CP_NOTIFICATIONS_ENABLED=false`，关闭可选 DNS 与通知模块后系统仍可独立健康启动。

> **主密钥与备份密钥保管警告（不可恢复影响）**  
> `./secrets/master_key` 用于加密存储云账号凭据与敏感配置；`./secrets/backup_key` 用于加密所有数据库备份归档。  
> **一旦丢失 `master_key` 或 `backup_key` 且无离线加密备份副本，对应密文与备份文件将永久无法解密恢复！** 请务必将密钥离线加密保管在独立密码库或硬件介质中。

---

## 3. 环境变量与默认值清单

完整样例见根目录 `.env.example`。所有默认值均不含真实凭据。

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `COMPOSE_PROJECT_NAME` | `cloudpilot` | Compose 项目名称 |
| `CLOUDPILOT_IMAGE` | `cloudpilot:local` | 本地构建镜像或不可变仓库镜像（推荐生产固定 `tag@sha256:...`） |
| `CLOUDPILOT_BIND_HOST` | `127.0.0.1` | 宿主机绑定地址，默认仅监听回环地址 |
| `CLOUDPILOT_PORT` | `8080` | 宿主机映射端口（共享调试主机若 `8080` 被占用可改为 `24080`） |
| `CLOUDPILOT_UID` / `CLOUDPILOT_GID` | `10001` | 应用容器非 root 运行 UID/GID |
| `CLOUDPILOT_STOP_GRACE_PERIOD` | `35s` | 优雅退出宽限时间（覆盖应用 30s 在途请求收尾） |
| `CP_LISTEN_ADDR` | `0.0.0.0:8080` | 容器内 HTTP 监听地址（若未设，也可由 `CP_BIND_ADDR` + `CP_PORT` 组合） |
| `CP_PUBLIC_ORIGIN` / `CP_PUBLIC_BASE_URL` | `http://localhost:8080` | 对外访问 Origin（用于 Cookie/Passkey/CSRF 校验） |
| `CP_COOKIE_SECURE` | `false` | HTTPS 正式域名必须设为 `true`，本机 HTTP `localhost` 调试设 `false` |
| `CP_TRUSTED_PROXIES` | *(空)* | 可信反代 CIDR/IP 列表（逗号分隔，如 `127.0.0.1/32,172.16.0.0/12`） |
| `POSTGRES_DB` / `POSTGRES_USER` | `cloudpilot` | 内置 PostgreSQL 17 库名与用户名 |
| `CP_DB_HOST` / `CP_DB_PORT` | `postgres` / `5432` | 默认内置网络数据库地址（`RuntimeConfig` 搭配 `CP_DB_NAME`、`CP_DB_USER`、`CP_DB_PASSWORD_FILE`/`CP_DB_PASSWORD` 拼装 DSN） |
| `CP_DB_MAX_CONNECTIONS` | `32` | 有界数据库连接池上限（另支持 `CP_DB_MIN_CONNECTIONS`、`CP_DB_ACQUIRE_TIMEOUT_MS`/`_SECS`、`CP_DB_IDLE_TIMEOUT_SECS`、`CP_DB_STARTUP_WAIT_SECS`） |
| `CP_DATABASE_URL` / `CP_DATABASE_URL_FILE` | *(空)* | 外部 PostgreSQL 完整 DSN 覆盖（配合 `deploy/compose.external-db.yaml`；外接库 TLS 须在此参数中携带 `?sslmode=require` 或 `verify-full`） |
| `CP_SYSTEM_DATABASE_URL` / `CP_SCANNER_DATABASE_URL` | *(空)* | 可选专用 PostgreSQL 角色连接串（`cp_system` / `cp_scanner`） |
| `CP_REQUIRE_DB_FOR_READINESS` | *(自动)* | 当配置数据库 URL 时默认 `true` |
| `CP_SECRETS_DIR` / `CP_MASTER_KEY_FILE` / `CP_BACKUP_KEY_FILE` | `/run/secrets` | 运行时密钥目录与显式主/备份密钥文件路径 |
| `CP_STATIC_DIR` / `CP_STATIC_WEB_DIR` | `/app/web/dist` | 静态前端资源目录 |
| `CP_BACKUP_DIR` | `/var/lib/cloudpilot/backups` | 加密 `.cpbak` 备份输出与恢复读取目录 |
| `CP_DNS_ENABLED` | `false`（镜像默认 `true`，`.env.example` 设 `false`） | 是否启用可选 DNS / DDNS 适配器 |
| `CP_NOTIFICATIONS_ENABLED` | `false`（镜像默认 `true`，`.env.example` 设 `false`） | 是否启用可选通知通道 |
| `CP_BOOTSTRAPPED` / `CP_MAINTENANCE_MODE` | `false` | 启动态标记与维护模式开关（另支持 `CP_REQUEST_TIMEOUT_*`、`CP_HTTP_*`、`CP_MAX_CONCURRENT_REQUESTS`、`CP_BUDGET_*`、`CP_SHUTDOWN_GRACE_*`） |
| `TZ` | `UTC` | 容器时区（镜像已内置完整 IANA `tzdata` 与 `ca-certificates`） |

> **运行时生效环境变量 vs 数据库/管理接口配置项（重要核对）**  
> 1. **PostgreSQL TLS**：`RuntimeConfig::from_lookup`（`crates/cloudpilot/src/runtime/config.rs`）在使用 `CP_DB_HOST` 拼装 DSN 时**不会解析 `CP_DB_SSL_MODE`**。外接 PostgreSQL 需要 TLS 时，**必须**在 `CP_DATABASE_URL` 或 `CP_DATABASE_URL_FILE` 中显式指定 `?sslmode=require` 或 `?sslmode=verify-full`。  
> 2. **内嵌迁移与数据目录**：SQL 迁移（`0001..0012`）在编译期通过 `sqlx::migrate!("../../migrations")`（`crates/cp-db/src/db.rs`）嵌入二进制，`CP_MIGRATIONS_DIR` 与 `CP_DATA_DIR` 仅为 `.env.example` / `compose.yaml` 中的容器路径占位，不被 `RuntimeConfig::from_lookup` 读取。  
> 3. **备份排程、数据保留与出站白名单**：`.env.example` / `compose.yaml` 中列出的 `CP_BACKUP_SCHEDULE`、`CP_BACKUP_RETENTION_COUNT`、`CP_AUDIT_RETENTION_DAYS`、`CP_METRICS_RETENTION_DAYS`、`CP_LOG_RETENTION_DAYS` 与 `CP_EGRESS_ALLOWLIST` 当前**不被 `RuntimeConfig::from_lookup` 解析**，实际由 Admin API/UI 与 PostgreSQL 持久化管理：  
>    - **备份排程与副本数**：通过 `GET/PUT /api/v1/system/backups/schedule` 管理，默认每日 `0 2 * * *`（UTC）、`retain_count = 7`（最低 7 份）。  
>    - **数据保留周期**（`migrations/0011_audit_backups_retention_overview.sql` 默认值）：`traffic_metric_buckets_300s=45` 天（计量核心硬上限 `RETENTION_300S_DAYS=63`）、`traffic_rollups_hourly=365` 天（硬上限 `RETENTION_HOURLY_DAYS=455`）、`traffic_rollups_daily=1095` 天、`audit_logs=365` 天、`cloud_api_logs=90` 天、`login_audit_logs=180` 天、`jobs=90` 天、`notification_outbox=90` 天、`backup_records=30` 天。  
>    - **出站 CIDR 白名单**：通过 `/api/v1/system/egress-allowlist`（Admin API/UI）管理并持久化至数据库。

---

## 4. 网络拓扑、端口与健康检查地址

- **网络最小暴露**：
  - `postgres` 仅挂载 `internal: true` 的 `cloudpilot_internal` 桥接网络，**不发布任何宿主机端口**。
  - `cloudpilot` 同时挂载 `cloudpilot_internal`（访问 DB）与 `cloudpilot_egress`（出站云/通知 API），并默认仅绑定 `127.0.0.1:${CLOUDPILOT_PORT:-8080}:8080`。
- **密钥分离挂载**：
  - `postgres` 仅挂载 `db_password`（`/run/secrets/db_password`）。
  - `cloudpilot` 只读挂载 `master_key`、`db_password`、`backup_key`（均位于 `/run/secrets/`，宿主机权限 `0400`/`0600`）。
- **探针与访问 URL**：
  - 存活探针（Liveness）：`GET http://127.0.0.1:8080/healthz`（容器 `HEALTHCHECK` 目标）及 `/api/v1/system/health/live`
  - 就绪探针（Readiness）：`GET http://127.0.0.1:8080/readyz` 及 `/api/v1/system/health/ready`
  - 本机实际访问 URL：`http://localhost:${CLOUDPILOT_PORT:-8080}`
  - 正式域名访问 URL：`https://cloudpilot.example.com`

---

## 5. 两条可测登录路径（Localhost 与正式域名 HTTPS）

### 路径 A：本机 `localhost` 直接登录（无反代）

适用于干净主机本机评估或 SSH 端口转发（`ssh -L 8080:127.0.0.1:8080 ...`）：

1. `.env` 保持默认：
   ```env
   CLOUDPILOT_BIND_HOST=127.0.0.1
   CLOUDPILOT_PORT=8080
   CP_PUBLIC_ORIGIN=http://localhost:8080
   CP_COOKIE_SECURE=false
   CP_TRUSTED_PROXIES=
   ```
2. 执行 `docker compose exec cloudpilot cloudpilot admin bootstrap` 获取单次初始化令牌。
3. 浏览器访问 `http://localhost:8080` 完成超级管理员创建、MFA 绑定并登录。

### 路径 B：正式域名 HTTPS 反向代理登录（Caddy / Nginx）

适用于生产公网访问（支持 Passkey/WebAuthn、Strict Cookie、`X-Forwarded-*` 与 SSE 流）：

1. 编辑 `.env`：
   ```env
   CLOUDPILOT_BIND_HOST=127.0.0.1
   CLOUDPILOT_PORT=8080
   CP_PUBLIC_ORIGIN=https://cloudpilot.example.com
   CP_COOKIE_SECURE=true
   CP_TRUSTED_PROXIES=127.0.0.1/32,::1/128,172.16.0.0/12
   ```
2. 参考 `deploy/Caddyfile.example` 或 `deploy/nginx.conf.example` 配置反代与 TLS 证书（注意对 `/api/v1/events/stream` 关闭缓冲以保证 SSE 实时推送）。
3. 重载服务：`docker compose up -d`
4. 浏览器访问 `https://cloudpilot.example.com` 完成登录与 MFA 验证。

---

## 6. 源码构建、不可变版本与多架构验证

### 6.1 源码构建与指定不可变镜像启动

- 本地源码构建启动：
  ```sh
  docker compose build
  docker compose up -d
  ```
- 指定不可变仓库版本与摘要启动（推荐生产环境）：
  ```sh
  # 在 .env 中固定：
  # CLOUDPILOT_IMAGE=ghcr.io/ksahdsambn/cloudpilot:v0.1.0@sha256:<manifest-list-digest>
  docker compose pull cloudpilot
  docker compose up -d
  ```

### 6.2 双架构（`linux/amd64` + `linux/arm64`）构建与 SBOM 核验

`Dockerfile` 基于 `--platform=$BUILDPLATFORM` 与 `tonistiigi/xx` 实现原生交叉编译，无需宿主机安装 `qemu-aarch64-static`：

```sh
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -t ghcr.io/ksahdsambn/cloudpilot:v0.1.0 \
  --push .

# 核验多架构清单与平台摘要
docker buildx imagetools inspect ghcr.io/ksahdsambn/cloudpilot:v0.1.0

# 生成 SPDX JSON SBOM 与安全扫描
syft ghcr.io/ksahdsambn/cloudpilot:v0.1.0 -o spdx-json > cloudpilot-sbom.spdx.json
sha256sum cloudpilot-sbom.spdx.json > cloudpilot-sbom.spdx.json.sha256
trivy image --severity HIGH,CRITICAL ghcr.io/ksahdsambn/cloudpilot:v0.1.0
```

---

## 7. 外部 PostgreSQL 与自定义持久化卷

### 7.1 接入外部 PostgreSQL 17

1. 在 `.env` 中配置（`RuntimeConfig::from_lookup` 不会解析 `CP_DB_SSL_MODE`，因此 TLS 参数必须直接包含在 `CP_DATABASE_URL` 或 `CP_DATABASE_URL_FILE` 中）：
   ```env
   COMPOSE_FILE=compose.yaml:deploy/compose.external-db.yaml
   CP_DATABASE_URL=postgres://cloudpilot:<password>@pg.example.com:5432/cloudpilot?sslmode=require
   ```
2. 启动仅包含 `cloudpilot` 的栈（内置 `postgres` 不会启动）：
   ```sh
   docker compose up -d
   ```

### 7.2 自定义持久化卷

可通过 `.env` 覆盖默认卷名（或绑定外部存储目录）：

```env
CLOUDPILOT_PGDATA_VOLUME=prod_cloudpilot_pgdata
CLOUDPILOT_DATA_VOLUME=prod_cloudpilot_data
CLOUDPILOT_BACKUP_VOLUME=prod_cloudpilot_backups
```

---

## 8. 一条命令更新、失败恢复与匹配版本回退（OPS-01 / OPS-02）

### 8.1 更新前强制备份与解密校验

任何版本升级前**必须**先生成加密备份并验证其可正常解密及数据架构版本匹配，校验失败必须立即中止升级：

```sh
# 1. 记录当前运行镜像版本与摘要
docker compose images cloudpilot

# 2. 执行一致性加密备份并校验可解密性与版本清单
docker compose exec cloudpilot cloudpilot backup --target /var/lib/cloudpilot/backups
# 验证最新备份可由当前 backup_key 解密并输出清单校验通过（无误差退出）
```

### 8.2 一条命令更新流程

确认更新前备份校验通过后，拉取目标不可变镜像并重建（`cloudpilot` 启动时通过 PostgreSQL 迁移互斥锁自动完成顺序迁移）：

```sh
# 1. 在 .env 中将 CLOUDPILOT_IMAGE 更新为目标不可变 tag@sha256:...
# 2. 一条命令拉取并滚动更新：
docker compose pull cloudpilot && docker compose up -d --remove-orphans
# 3. 核验健康探针：
docker compose ps && curl -fsS "http://127.0.0.1:${CLOUDPILOT_PORT:-8080}/api/v1/system/health/ready"
```

### 8.3 更新失败恢复与不向后兼容迁移回退

若新版镜像迁移失败、健康检查未通过或新版本包含**不向后兼容的数据库迁移**，严禁仅降级应用镜像！必须严格按以下顺序执行**数据库 + 镜像匹配回退**：

1. **停止应用流量与容器**（保留数据库数据与备份卷）：
   ```sh
   docker compose stop cloudpilot
   ```
2. **还原更新前匹配的加密数据库备份**（使用旧版匹配镜像或同大版本恢复命令，校验完整性与架构版本）：
   ```sh
   # 先切回旧版本不可变镜像（.env 中改回旧版 CLOUDPILOT_IMAGE）
   docker compose run --rm --no-deps cloudpilot cloudpilot restore --archive /var/lib/cloudpilot/backups/<pre-upgrade-backup>.cpbak
   ```
3. **启动旧版匹配镜像并复核**：
   ```sh
   docker compose up -d
   curl -fsS "http://127.0.0.1:${CLOUDPILOT_PORT:-8080}/api/v1/system/health/ready"
   ```
4. **重新开放流量前必检**：确认旧会话/待确认高危操作已按恢复策略失效，并复核实例/凭据/租约对账无误后再恢复反向代理入口流量。

---

## 9. Systemd 托管与长稳压测配置

生产或 24 小时长稳压测（`PERF-01` 4 vCPU / 8 GiB 约束）可参考 `deploy/systemd/cloudpilot-soak.service.example` 部署为 `systemd` 单元，实现开机自启与精确 cgroup v2 资源隔离。
