# CloudFuse 遗留依赖清理清单与双许可证保留方案

- **任务编号**：`A03`（关联需求 `CF-01`，对应合规与交付校验 `B12`、`G02`）
- **上游基线**：`imengying/CloudFuse @ 3f2c97d1385a3899900b094575c923213d20c66e`
- **CloudPilot 许可证**：`Apache-2.0`（仓库根目录 `LICENSE`）
- **CloudFuse 上游许可证**：`MIT`（逐字副本见 `docs/upstream/cloudfuse_MIT_LICENSE.txt`）

---

## 1. 清理安全边界与在线资源保护声明（强制红线）

1. **严禁触碰任何线上 Cloudflare 资源**：本清理清单的唯一作用对象是 **CloudPilot 代码仓库、依赖树、构建脚本、配置文件与新交付 Docker 镜像**。**严禁**在清理、测试或发布过程中删除、修改或停用任何真实的线上 Cloudflare Workers、D1 数据库、Queues 队列、Pages 项目、Turnstile 站点、Zone 或 DNS 记录。
2. **明确区分「合法保留的 DNS 能力」与「废弃运行生态」**：
   - **保留并原生重构（仅作为可选 DNS 适配器）**：Cloudflare DNS API v4（`https://api.cloudflare.com/client/v4/zones/...`）、A / AAAA 双栈联动与 `proxied`/TTL 配置（归属 `crates/cp-providers/src/dns/cloudflare/`），以及项目许可证与第三方来源声明。
   - **彻底清除（不得出现在发布源码、依赖锁与镜像中）**：Cloudflare Workers 运行时、Wasm 编译目标、D1、Queues、Cron Triggers、Wrangler、Miniflare、Turnstile、Workers Assets、Pages 部署配置、旧版单管理员登录、手写 SigV4 签名及闲置云计算厂商实现。
3. **停用 Cloudflare DNS 独立验收要求**：在**未配置任何 Cloudflare 参数、关闭 Cloudflare DNS 开关、且网络层阻断对 Cloudflare 管理 API（`api.cloudflare.com`）与 `challenges.cloudflare.com` 访问**的环境中，CloudPilot 必须能够正常启动并完整通过核心端到端验收；Cloudflare DNS 另设独立的启用联调环境测试。

---

## 2. 全量清理检查清单

### 2.1 Cloudflare Workers 运行时与 Wasm 构建目标

| 清理项 | 上游来源（文件 / 符号 / 依赖） | 清理要求与原生替代 |
| --- | --- | --- |
| `worker` Rust SDK | `Cargo.toml`: `worker = { version = "0.9", features = ["d1", "queue"] }`；`src/lib.rs`: `#[event(fetch)]`, `#[event(scheduled)]`, `#[event(queue)]` | **不引入**。替换为原生 `tokio` + `axum` + `sqlx` + `reqwest (rustls)`；`crates/cloudpilot` 作为单一原生二进制启动。 |
| Wasm 目标与工具链 | `Cargo.toml`: `crate-type = ["cdylib"]`, `opt-level = "z"`, `strip = "debuginfo"`；`rust-toolchain.toml`: `wasm32-unknown-unknown`；`getrandom = { version = "0.4", features = ["wasm_js"] }` | **不引入**。使用原生 `linux/amd64` 与 `linux/arm64` 编译目标及系统 CSPRNG。 |
| `worker-build` 与打包校验 | `scripts/build-worker.sh`, `scripts/install-worker-build.sh`, `scripts/worker-build.Cargo.lock`, `scripts/check-bundle.ts` | **不引入**。改用根目录多阶段 `Dockerfile` 与 `cargo build --release --locked`；前端包体积门禁改由原生 Vite 产物校验（首屏核心 JS gzip ≤ 250 KiB）。 |
| Workers 异步/HTTP 垫片 | `src/runtime.rs` (`worker::Fetch`, `worker::Delay`, `worker::AbortController`), `src/http.rs` (`web_sys::ReadableStreamDefaultReader`), `src/logging.rs` (`worker::console_*`) | **不引入**。替换为 `reqwest` + `tokio::time::timeout` + `CancellationToken`、Axum `DefaultBodyLimit`、以及 `tracing` 结构化日志。 |

### 2.2 D1 数据库绑定、SQLite 迁移与 Queues / Cron Triggers

| 清理项 | 上游来源（文件 / 符号 / 依赖） | 清理要求与原生替代 |
| --- | --- | --- |
| D1 绑定与 SQLite 方言 | `wrangler.toml`: `[[d1_databases]]` (`binding = "DB"`)；`migrations/init_001.sql`；`src/db.rs`, `src/db/writes.rs`, `src/db/jobs.rs` 中的 `D1Database`, `D1PreparedStatement`, `JsValue`, `iif`, `json_each`, `printf`, `PRAGMA` | **不引入**。全量替换为 PostgreSQL 16+ + SQLx + 强制 RLS + 最小权限数据库角色（`migrations/*.sql`，`crates/cp-db`）。 |
| Cloudflare Queues & DLQ | `wrangler.toml`: `[[queues.producers]]`, `[[queues.consumers]]` (`cloudfuse-tasks`, `cloudfuse-tasks-dlq`)；`src/tasks.rs` (`TaskMessage`, `env.queue("TASKS")`, `send_batch`) | **不引入**。替换为 PostgreSQL 持久化任务表 + `FOR UPDATE SKIP LOCKED` + 租约心跳与发件箱（`crates/cp-jobs`）。 |
| Cron Triggers | `wrangler.toml`: `[triggers] crons = ["*/5 * * * *"]`；`src/lib.rs`: `#[event(scheduled)]`；`src/tasks.rs::dispatch_cron` | **不引入**。替换为 `cloudpilot` 进程内基于 `tokio` 的受控调度循环与持久化执行记录。 |

### 2.3 Wrangler、Miniflare、Workers Assets 与 Pages

| 清理项 | 上游来源（文件 / 符号 / 依赖） | 清理要求与原生替代 |
| --- | --- | --- |
| Wrangler 配置与脚本 | `wrangler.toml`；`scripts/deploy.ts`, `scripts/check-config.ts`；根 `package.json` 中的 `wrangler`、`db:migrate:*`、`deploy` 脚本与 `@cloudflare/workers-types`、`wrangler` 依赖 | **彻底清除**。由 `compose.yaml`、`Dockerfile`、`cloudpilot` 原生 CLI 子命令及 `./scripts/verify` 替代。 |
| Miniflare 测试框架 | `package.json`: `miniflare`, `workerd`；`tests/miniflare.ts`, `tests/worker.ts`, `tests/deploy.test.ts`, `tests/types.ts`, `tests/worker-module.d.ts` | **不引入**。业务回归用例提取后运行在 `tests/sim` + 真实 PostgreSQL + Axum 原生测试套件上。 |
| Workers Assets / Pages | `wrangler.toml`: `[assets]` (`run_worker_first = ["/api/*"]`)；`src/lib.rs`: `env.assets("ASSETS")`；`web/public/_headers`；`web/vite.config.ts` 中的 `127.0.0.1:8787` Wrangler 代理配置 | **不引入**。前端构建产物由原生 Rust 二进制（`crates/cloudpilot`）同源静态托管，开发代理指向本地 Axum 端口。 |

### 2.4 Turnstile 人机校验

| 清理项 | 上游来源（文件 / 符号 / 依赖） | 清理要求与原生替代 |
| --- | --- | --- |
| 后端 Turnstile 逻辑 | `src/lib.rs`: `TurnstileGate`, `turnstile_gate()`, `turnstile_site_key()`, `verify_turnstile()`, `https://challenges.cloudflare.com/turnstile/v0/siteverify`；`src/models.rs`: `TurnstileConfig`；`migrations/init_001.sql`: `settings( turnstile)` | **彻底清除**。登录安全改用本地 Argon2id + 速率限制 + TOTP + Passkey (WebAuthn) + 恢复码（`ID-01`）。 |
| 前端 Turnstile UI 与测试 | `web/src/components/LoginModal.ts`: `TurnstileApi`, `formatTurnstileError()`, `loadTurnstileScript()`, `challenges.cloudflare.com/turnstile/v0/api.js`；`web/src/components/SettingsModal.ts` Turnstile 标签页；`web/src/api/client.ts` `turnstile_*` 错误码；`web/src/__tests__/regressions.ts` Turnstile 用例 | **彻底清除**。确保前端产物和登录页零外部 Turnstile 脚本加载（满足离线/内网/阻断 Cloudflare 域下可登录）。 |

### 2.5 旧版认证、密钥脚本、手写签名与闲置云厂商实现

| 清理项 | 上游来源（文件 / 符号 / 依赖） | 清理要求与原生替代 |
| --- | --- | --- |
| 旧版单管理员登录与无状态会话 | `.dev.vars.example`: `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `MASTER_KEY` 环境变量说明；`src/lib.rs`: `verify_credentials`, `env_value`；`src/crypto.rs`: `SessionToken`, `MasterKey::from_env` 及短密钥拉伸降级逻辑 | **彻底清除**。改用多用户 RBAC（首次初始化管理员 + 邀请 + 过期/撤销）、受限文件挂载主密钥（不支持无密钥/短密钥宽松降级）及数据库会话/API 令牌。 |
| 旧构建/哈希脚本 | `scripts/build-ci.sh`, `scripts/build-versions.ts`, `scripts/hash-file.ts`, 根 `bun.lock`, `tsconfig.json` | **不引入**。由根目录 CI 流程与 `crates/` Cargo 工程替代。 |
| 手写 AWS SigV4 与 XML 截取 | `src/provider/lightsail/signing.rs` (`sign_v4`, `SignedRequest`, `SigningParts`)；`src/provider/lightsail.rs`: `extract_xml_tag`, `build_request`, `call`, `parse_response` | **不再作为生产请求层**（仅保留算法对照逻辑参考）。生产环境统一使用官方 `aws-sdk-lightsail` 与 `aws-sdk-sts`（`STS AssumeRole` + `ExternalId`）。 |
| 闲置云厂商计算实现（阿里云 CDT / ECS） | `src/provider/aliyun.rs` (`AliyunClient`, `AliyunCredentials`, `AliyunConfig`, `StopMode`, `CdtTraffic`)；`src/provider/mod.rs`: `ProviderId::AliyunCdt`；`Cargo.toml`: `sha1 = "0.11"`；`src/scheduler/mod.rs` 中的 `spot_keep_alive` / 阿里云 `stop_mode`；`src/provider/mod.rs::ProviderError::is_retryable` 中的 `InvalidTrafficDetails` 与 Cloudflare `http == 530` | **彻底清除**。CloudPilot 第 16 节明确仅构建与发布 AWS Lightsail 计算实现，构建树中禁止引入 `aws-sdk-ec2` 或阿里云 ECS/CDT 计算依赖（`sha1` 亦无必要引入）。<br>**特别注意**：`DNS-01` 范围内的**阿里云 DNS（`alidns`）与腾讯云 DNSPod 适配器属于本次交付范围**，与被清除的阿里云 CDT 计算实现互不混淆。 |

---

## 3. 自动化清理核查门禁（供 `B12` 与 `G02` 执行）

在阶段 B（`B12`）与阶段 G（`G02`）必须执行以下四维校验并保存证据：

1. **直接与传递依赖树扫描**：
   - Rust：`cargo metadata --locked` / `cargo tree` 中不得出现 `worker`、`worker-macros`、`wasm-bindgen`、`web-sys`、`js-sys`、`sha1`、`aws-sdk-ec2` 等闲置计算 SDK。
   - 前端：`web/package.json` 及锁文件中不得出现 `wrangler`、`miniflare`、`@cloudflare/workers-types`、`workerd`。
2. **源码与构建产物关键字扫描**：
   - 全仓库（排除 `docs/upstream/` 审计文档本身及 `compliance/` 声明）不得残留 `wrangler.toml`、`challenges.cloudflare.com`、`d1_databases`、`#[event(fetch)]`、`wasm32-unknown-unknown`、`aliyun_cdt`、`InvalidTrafficDetails`。
3. **Docker 镜像内容检查**：
   - 检查最终多架构发布镜像内部文件列表，不得包含 `.wasm`、`shim.mjs`、`wrangler`、`.dev.vars` 或任何构建期临时密钥。
4. **运行时出站网络请求验证**：
   - 在禁用 Cloudflare DNS 的验收环境中启动容器并运行核心全链路（创建、采集、限额、熔断、定时、通知、备份恢复），通过网络阻断/抓包确认对 `*.cloudflare.com` 的出站请求数为 **0**。

---

## 4. Apache-2.0 与 CloudFuse MIT 许可证保留方案

为同时遵守 CloudPilot 的 **Apache-2.0** 协议与 CloudFuse 的 **MIT** 协议（要求在所有副本或重要部分中保留版权声明与许可文本），源码仓库与发布容器镜像均必须按以下规范携带许可文件：

### 4.1 源码仓库保留文件布局

1. **`LICENSE`（仓库根目录，已有）**：完整保留 CloudPilot 的 Apache License 2.0 原文，严禁覆盖或删除。
2. **`docs/upstream/cloudfuse_MIT_LICENSE.txt`（本任务交付）**：与 `imengying/CloudFuse @ 3f2c97d1385a3899900b094575c923213d20c66e` 根目录 `LICENSE` **逐字节一致**的 MIT 原文（SHA-256: `fdd4dfea89674f5d482a1c66e16149b30b41b3afbdd68e20d3ba00fd5b659943`）。
3. **`NOTICE`（由 `B12` 在仓库根目录创建并随镜像打包）**：声明 CloudPilot 采用 Apache-2.0 许可，并明确列出源于 CloudFuse（MIT，`Copyright (c) 2026 CloudFuse contributors`，基线提交 `3f2c97d1385a3899900b094575c923213d20c66e`）的派生模块清单及对应目标路径（额度推导、账期窗口与配对聚合、Cron 计算、采集/共享池/熔断、DDNS 规则、Telegram/Bark 语义与图表交互）。
4. **`THIRD_PARTY_LICENSES.md` / `compliance/`（由 `B12` 生成，随 `G02` 核验）**：
   - 包含 `docs/upstream/cloudfuse_MIT_LICENSE.txt` 全文引用及版权声明；
   - 通过 `cargo-about` / `cargo-deny` 与前端依赖许可扫描汇总所有 Rust crate 与 npm 包的许可证清单及兼容性校验（拦截非兼容或 Copyleft 传染风险）。

### 4.2 发布容器镜像携带规范（`B09` + `B12`）

- 多阶段 `Dockerfile` 的运行阶段（`linux/amd64` 与 `linux/arm64`）必须把以下文件复制到镜像固定只读目录（例如 `/usr/local/share/doc/cloudpilot/` 或 `/app/licenses/`，确保非 root 用户可读）：
  - `/LICENSE`（Apache-2.0）
  - `/NOTICE`（含 CloudFuse 来源声明）
  - `/licenses/cloudfuse_MIT_LICENSE.txt`（CloudFuse MIT 逐字全文）
  - `/licenses/THIRD_PARTY_LICENSES.txt`（全量 Rust + 前端第三方依赖许可清单）
- `G02` 与 `B12` 验收脚本通过 `docker run --rm --entrypoint ls <image>` 与校验和比对确认镜像内许可文件完整、非空且与仓库版本一致。
