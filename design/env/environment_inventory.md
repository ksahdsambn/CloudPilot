# CloudPilot A08 环境盘点与隔离方案（OPS-01 / OPS-02 / PERF-01）

- **盘点时间（UTC）**：2026-12-31
- **目标开发主机**：`<dev-host>`（`<dev-host-ip>:22`，运行用户 `debian`）
- **需求基线校验**：`REQUIREMENTS.md` SHA-256 = `11e6d6b7408c42738c00155713e4b6215e6cd71e0bc9a067ba3ade050f5a25a8`（与 `IMPLEMENTATION_PLAN.md` 一致）

---

## 1. 远程 Linux 主机硬件与系统规格（实测）

| 项目 | 实测值 | 备注 |
| --- | --- | --- |
| 架构 | `x86_64`（`linux/amd64`） | 原生 AMD64，非 ARM64 |
| 操作系统 | Debian GNU/Linux 13 (`trixie`, 13.8) | 内核 `6.12.116+deb13-amd64` |
| CPU | AMD EPYC 7351P（16 核 / 32 线程，4 NUMA 节点） | Node0 `0-3,16-19`；Node1 `4-7,20-23`；Node2 `8-11,24-27`；Node3 `12-15,28-31`；最高 2.4 GHz |
| 内存 | 总计 `125 GiB`，可用约 `102 GiB`，Swap `1.0 GiB` | 足够支撑 8–16 代理并发与 8 GiB PERF-01 隔离容器 |
| 磁盘 | `/` (`3.5 TiB` `/dev/md3` RAID，可用 `2.1 TiB`) | 底层为 2× `1.7T` Samsung NVMe SSD（`nvme0n1`, `nvme1n1`, `ROTA=0`） |
| 临时盘 | `/tmp` 为 `63 GiB` `tmpfs`（可用 `55 GiB`） | 适合高速测试临时目录，但大镜像/构建产物不可放 `/tmp` |
| systemd / cgroup | `systemd 257 (257.13-1~deb13u1)`，`cgroup v2` | 控制器：`cpuset cpu io memory hugetlb pids rdma misc`；`loginctl` `Linger=yes`（支持 `systemd-run --user` 24h 脱机守护进程） |

---

## 2. 固定工具链与依赖版本清单

### 2.1 已安装且已锁定的工具（实测）

| 类别 | 工具 | 实测版本 / 路径 | 状态与备注 |
| --- | --- | --- | --- |
| Rust 工具链 | `rustc` / `cargo` / `rustup` | `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)` | `~/.cargo/bin`，默认目标 `x86_64-unknown-linux-gnu`；已装目标：`x86_64-unknown-linux-gnu`、`x86_64-unknown-linux-musl`、`wasm32-unknown-unknown`、`x86_64-pc-windows-gnu` |
| Rust 静态检查 | `clippy` / `rustfmt` | `clippy 0.1.100` / `rustfmt 1.11.0-stable` | 支持 `cargo fmt --check` 与全目标 Clippy `-D warnings` |
| 编译缓存 | `sccache` | `0.10.0`（`/usr/bin/sccache`） | 缓存目录 `/home/debian/.cache/sccache`，上限 `10 GiB`；当前未接入 `~/.cargo/config.toml` 或环境变量（0 hits） |
| 系统链接器与 C 工具 | `gcc` / `clang` / `lld` / `pkg-config` / `openssl` | `gcc 14.2.0` / `clang 19.1.7` / `lld` (`ld.lld`) / `OpenSSL 3.5.10` | 可用 `ld.lld` 降低 Rust 链接内存与耗时 |
| 前端工具链 | `node` / `npm` / `pnpm` | `node v24.23.0` / `npm 11.21.3` / `pnpm 10.28.1` | 满足 Vue 3 + TypeScript + Vite 构建与生成客户端 |
| 浏览器 | `chromium` | `Chromium 156.0.8078.159`（`/usr/bin/chromium`） | 可供 Playwright / CDP 端到端与 `PERF-01` 冷缓存 LCP 验收固定使用 |
| PostgreSQL 客户端 | `psql` / `pg_dump` / `pg_restore` | `PostgreSQL 17.12 (Debian 17.12-0+deb13u1)` | 宿主机 `postgresql.service` 为 `inactive`，无 5432 监听；数据库统一走容器 |
| 容器与编排 | `docker` / `docker compose` / `buildx` | `Docker 29.9.1` / `Compose v5.6.0` / `buildx v0.38.0`（BuildKit `v0.34.0`） | 使用 `overlayfs` + `io.containerd.snapshotter.v1` + `systemd` cgroup v2；`default` builder 支持 `linux/amd64 (+3), linux/arm64` |
| 基础运维工具 | `git` / `python3` / `jq` / `timeout` / `nohup` | `git 2.47.3` / `Python 3.13.5` / `jq 1.7` | 支撑脚本编排与 JSON 证据校验 |

### 2.2 宿主机缺失项与补齐策略

| 缺失工具 | 影响范围 | 处理策略 |
| --- | --- | --- |
| `qemu-aarch64-static` / `binfmt_misc` aarch64 | 本机 `/proc/sys/fs/binfmt_misc` 仅含 `llvm-19-runtime.binfmt` 与 `python3.13`，无 aarch64 模拟执行器 | 镜像多架构构建采用 BuildKit `--platform=$BUILDPLATFORM` 交叉编译（或配置 `aarch64-unknown-linux-gnu`/`musl` 目标）生成 `linux/arm64` 镜像；`F03` 原生 ARM64 执行验收必须调度至独立原生 ARM64 主机 |
| `cargo-deny` / `cargo-audit` | `GA`/`GE` 许可与漏洞检查 | 在阶段 B 前按固定版本安装至 `~/.cargo/bin` 或封装进固定版本工具容器运行 |
| `trivy` / `syft` | `OPS-01`/`GE` 镜像扫描与 SBOM 生成 | 通过固定版本的官方容器镜像（如 `aquasec/trivy`、`anchore/syft`）或二进制安装执行，保证不依赖宿主机全局漂移 |
| `sqlx` CLI | 非必需（运行时采用程序内嵌/Rust 迁移），如需离线校验可用容器或固定版本 | 以 Rust 原生迁移器与 `cloudpilot` 管理子命令为主契约 |
| `playwright` 全局 CLI | 前端 E2E 与 LCP 测量 | 由 `web/package.json` + `pnpm` 在项目局部安装 Playwright，并显式指向宿主机 `/usr/bin/chromium`（`156.0.8078.159`）以固定版本 |
| `k6` / `wrk` / `hey` / `oha` / `perf` / `flamegraph` | `E09` / `F04` 压测与火焰图 | **压测器由仓库内 Rust 原生压测工具实现**（固定版本 Cargo workspace 成员，确定性伪随机种子 + HTTP/2/1.1 + 精准直方图），不依赖外部工具安装；火焰图使用 `pprof` 进程内采样或专用容器/工具生成，避免宿主机内核 `perf` 权限阻塞 |

### 2.3 PostgreSQL 容器镜像版本兼容约束（关键）

宿主机已缓存镜像包括 `postgres:16-alpine`、`postgres:18.7-alpine`、`postgres:18.7`。由于宿主机客户端 `psql`/`pg_dump` 为 **17.12**：
- 若 `compose.yaml` 选用 `postgres:16-alpine`（推荐默认锁定版本），宿主机 `pg_dump 17.12` 与容器内 `pg_dump 16.x` 均可正常备份；
- 若选用 `postgres:18.7-alpine`，则 `cloudpilot` 备份子命令**必须**调用与服务端同大版本的 `pg_dump`（内置在 `cloudpilot` 镜像或通过 `postgres` 容器执行），禁止依赖低版本宿主机 `pg_dump 17.12` 直接 dump 18.x（`pg_dump` 会因服务端大版本更高而报错退出）。
- **契约决定**：统一固定 `compose.yaml` 与所有 `verify` 脚手架使用的 PostgreSQL 镜像标签与摘要（推荐 `postgres:16-alpine` 或在 `cloudpilot` 镜像内安装匹配版本 `postgresql-client`），并在 `OPS-01` 文档写明版本绑定关系。

---

## 3. 多代理并发编译预算与 `sccache` 策略

主机共 32 线程、102 GiB 可用内存、`teamwork` 模式同时存在 8–16 个工作树/代理槽位，若各代理无约束并发编译会导致 `rustc`/`ld` 争抢及链接期内存峰值叠爆。

1. **`sccache` 启用规范**：
   - 全局推荐在 `~/.cargo/config.toml` 或统一验证/构建封装中注入：
     - `RUSTC_WRAPPER=/usr/bin/sccache`
     - `SCCACHE_DIR=/home/debian/.cache/sccache`
     - `CARGO_INCREMENTAL=0`（`sccache` 不缓存增量单元，必须关闭以提升多工作树命中率）
   - 建议将 `SCCACHE_CACHE_SIZE` 从默认 `10G` 提升至 `20G`（磁盘剩余 2.1 TiB 充足），避免多阶段 7-crate + 依赖频繁淘汰缓存。
2. **工作树隔离与 `CARGO_TARGET_DIR`**：
   - 各并发工作树（`cp-wt/<task>`）保持各自独立 `target/`（已在 `.gitignore` 中排除），严禁多个并行代理共享同一 `CARGO_TARGET_DIR` 导致 `.cargo-lock` 锁死；跨工作树复用仅通过 `sccache` 实现。
3. **并发度预算（`CARGO_BUILD_JOBS`）**：
   - **并行开发波次（8–12 代理同时活跃）**：每代理设置 `CARGO_BUILD_JOBS=4`（总计上限约 32 并发编译单元），配合 `RUSTFLAGS="-C link-arg=-fuse-ld=lld"`。
   - **集成代理增量构建 / 单任务复核**：`CARGO_BUILD_JOBS=8`。
   - **关卡检查（GA / GE / 发布候选构建，其余代理空闲）**：`CARGO_BUILD_JOBS=16`（保留一半线程余量供容器/数据库与前端并发构建）。
   - **前端构建**：`pnpm` 限制单工作树 `--workspace-concurrency=2`、`NODE_OPTIONS="--max-old-space-size=4096"`。

---

## 4. 宿主机现有服务占用与端口/容器隔离方案

### 4.1 宿主机当前已占用端口与容器（严禁触碰）

经实测，`<dev-host-ip>` 上当前运行多个与本项目无关的容器与监听端口：
- **已有数据库与缓存**：
  - `local-env-postgres-1`（`127.0.0.1:54329`）、`eponu-v2-postgres-1`（`127.0.0.1:54330`）
  - `argus4-wt-*-pg`（`127.0.0.1:18112, 18194, 18204, 18214, 18234, 18294, 18302`）及 `argus4-wt-*-redis`（`18113, 18303`）
  - `gallant_chaplygin` / `gracious_panini` / `epic_bassi` / `elastic_cori` / `testcontainers-ryuk-*`（`0.0.0.0:33881-33888`）
  - `reefbeacon-ci-postgres` / `reefbeacon-ci-redis`
- **已有 Web / 认证 / 其他服务**：
  - **`0.0.0.0:8080`**（被 `nookrel-ui-preview` 占用！**CloudPilot 本地测试默认映射端口绝不可硬编码 `8080` 到宿主机**）
  - `127.0.0.1:3100`、`5037`、`18215-18216`（mailpit）、`32926`、`51619`、`52701`、`53635`、`57685`
  - Docker 已有网络：`local-env_default`、`eponu-v2_default`、`p14-mailnet-f42d9a`

### 4.2 CloudPilot 严格隔离策略

所有环境必须满足：
1. **禁止使用默认全局 `8080` 或 `5432` 宿主机直绑作为唯一测试入口**；Postgres 默认**仅在各自 Compose 私有内部网络可达**，仅在测试脚本需要宿主机直连时绑定 `127.0.0.1` 专属隔离端口。
2. **禁止全局 `docker system prune` / `docker network prune` / `docker volume prune`**；清理动作只能按当前 `COMPOSE_PROJECT_NAME` 与标签 `com.cloudpilot.run-id=<run-id>` 精确回收。
3. **分环境命名、网络、卷与端口规划（保留端口段 `24000–24999`）**：

| 运行模式 / 场景 | `COMPOSE_PROJECT_NAME` | 私有网络与卷 | App 宿主机绑定 | DB / 辅助服务宿主机绑定 | 生命周期与清理 |
| --- | --- | --- | --- | --- | --- |
| 默认部署样例（`.env.example`） | `cloudpilot` | `cloudpilot_internal` / `cloudpilot_pgdata` | `127.0.0.1:${CLOUDPILOT_PORT:-24080}:8080`（可配置为 `8080`/`80`/`443` 供干净生产主机使用） | DB 不暴露宿主机端口（仅内部 `5432`） | 持久运行；宿主机本机测试时通过 `.env` 设为 `24080` 避让 `nookrel-ui-preview` |
| `./scripts/verify local`（E/GE） | `cp-local-<run-id>` | 独立临时网络与匿名/前缀卷 | `127.0.0.1:<动态空闲端口 24100-24199>` | 优先容器内网直连；如需宿主机探测则绑定 `127.0.0.1:<动态空闲端口 24100-24199>` | `trap` 无论成败退出即 `compose down -v --remove-orphans` |
| `./scripts/verify operations`（E10/F02/F03） | `cp-ops-<run-id>` | 独立临时网络 + 独立持久化测试卷（测试重启保留） | `127.0.0.1:<动态端口 24200-24249>`，HTTPS/反代测试 `24250-24269` | 外部库测试实例 `127.0.0.1:<24270-24279>`；备份恢复沙盒库 `127.0.0.1:<24280-24289>` | 验证重启/升级/回退完成后统一 `compose down -v` |
| `./scripts/verify performance`（E09/F04） | `cp-perf-<run-id>` | 独立桥接网络（SUT 与压测器/模拟器隔离在不同 cgroup/cpuset） | `127.0.0.1:24300`（或动态端口 `24300-24349`） | DB 仅内网可达（需采集指标时走容器/只读接口），模拟器绑定 `127.0.0.1:24350-24359` | 全程脱离会话守护执行，归档后回收卷与容器 |
| `./scripts/verify live`（F01） | `cp-live-<run-id>` | 独立网络，绑定只读受限环境变量 | `127.0.0.1:24400-24449` | DB 仅内网可达 | 结束后执行 `F07` 清理云端与本地隔离环境 |

> 动态端口分配规则：脚本通过绑定探测（`ss -tuln` 检查 + TCP bind 试探）在指定区间内选取空闲端口并写入该次 `run-id` 的临时 `.env`，严禁并行测试之间硬编码冲突端口。

---

## 5. 外部凭据与外部主机就绪矩阵

### 5.1 当前真实环境实测结果

- **Shell 环境变量**：未配置任何 `AWS_*`、`DNS_*`、`CF_*`、`CLOUDFLARE_*`、`CLOUDPILOT_*`、`TELEGRAM_*`、`BARK_*`、`SMTP_*`、`DISCORD_*`、`WEBHOOK_*`、`GHCR_*`、`DOCKER_*` 测试变量。
- **`/etc/cloudpilot-test/live.env`**：**不存在**（`/etc/cloudpilot-test` 目录与 `live.env` 文件均 `No such file or directory`）。
- 遵循任务约束，本次盘点**未创建、未写入、未伪造**任何凭据或假环境文件。

### 5.2 各阶段可运行性与阻塞边界矩阵

| 阶段 / 任务 | 所需外部依赖 | 当前就绪状态 | 处理规则 |
| --- | --- | --- | --- |
| **阶段 A – E 全部任务**（含 `./scripts/verify local`、`E09 --mode smoke`、`E10` 本地运维、`E11` 校验、`GA–GE`） | 无外部云/DNS/通知凭据，仅需本机 Docker + PostgreSQL + Chromium + 确定性模拟器 | **100% 就绪（立即全部本地可运行）** | 严格按 `IMPLEMENTATION_PLAN.md` 连续自动推进直至 `GE` 全绿，严禁因阶段 F 外部项缺失而停顿等待 |
| **`F01`（`./scripts/verify live`）** | `/etc/cloudpilot-test/live.env`（或受限 env）注入：专用 AWS 测试 Access Key + AssumeRole ARN/External ID、2 个允许区域与费用上限；测试域名与 5 种 DNS 凭据（Cloudflare / Route53 / 阿里云 DNS / 腾讯云 DNSPod / 自定义 DNS Webhook）；5 种通知接收端（Telegram / Bark / Email SMTP / Discord / 自定义 Webhook） | **未就绪（`BLOCKED` 待注入）** | 进入 `F` 阶段若仍未配置，仅在无副作用预检确认缺失后标为 `BLOCKED` 并输出单条补跑命令；严禁伪造凭据或对未核实身份账号调用清理 |
| **`F07`（`./scripts/verify cleanup`）** | 依赖 `F01` 产生的 `live_manifest.json`（若 `F01` 未通过预检且零资源创建，则核对空清单） | **逻辑就绪** | 无条件触发；未通过预检时不向未核实 AWS 账号发起变更式清理 |
| **`F02`（`./scripts/verify operations` 原生 AMD64）** | 原生 `linux/amd64` 主机（本机即 `x86_64`） | **本地矩阵就绪**；若包含向远程仓库拉取/验证已发布多架构镜像则需镜像仓库凭据 | 本地构建+运维全链路可直接跑通；远程镜像拉取依 `GG` 仓库可用性判定 |
| **`F03`（`./scripts/verify operations` + 核心烟测 原生 ARM64）** | 独立原生 `linux/arm64` Linux 主机（含 Docker） | **未就绪（`BLOCKED`）** | 本机为 `x86_64` 且无 `qemu-aarch64-static`，不能替代原生 ARM64 验证；标记 `BLOCKED` 并给出在 ARM64 主机执行的单条命令 |
| **`F04`（`./scripts/verify performance` 完整 24h）** | 1) 受控 4 vCPU / 8 GiB SUT；2) 需求第 14 节要求压测器与模拟器在被测主机外同网段独立运行 | **单机 cgroup 隔离可运行；物理外置压测机未就绪** | 可在本机用 `cpuset`/`memory` 严格限制 SUT（4 vCPU / 8 GiB）并将压测器/模拟器隔离到不同 NUMA/CPU 核完成验证（须在报告显式注明“单机 NUMA/cgroup 隔离模拟外置压测”）；若发布门禁要求严格物理分离压测机，则该物理拓扑项单列待补测 |
| **`F05` / `F06`** | 候选镜像、加密测试备份 | **100% 本地就绪** | 基于候选提交与本地隔离容器完整执行 |
| **`GG`（多架构镜像发布与拉取核验）** | GHCR 或 Docker Hub 推送/读取凭据（`GHCR_TOKEN` / `DOCKERHUB_TOKEN`）及已发布的 `linux/amd64` + `linux/arm64` 镜像 | **未就绪（`BLOCKED` 待提供仓库凭据）** | 本地构建并校验双架构 OCI 产物与 SBOM/摘要；推送与远程双架构拉取在获取凭据后执行 |