# Changelog / 更新日志

[English](#english) · [简体中文](#简体中文)

All notable changes to **CloudPilot** are documented in this file.

---

<a id="english"></a>

## English

### [v0.2.1] - 2026-04-13

#### Live AWS & Runtime Fixes
- **Cold-Start Auto-Migration**: `AppRuntime::connect` and `connect_with_retry` automatically apply embedded SQLx migrations when initializing against an empty or behind database (supporting `CP_MIGRATOR_DATABASE_URL` when configured), verified by `ops_cold_start_auto_migrates_empty_db`.
- **Background JobWorker Lightsail Wiring**: Wired `LightsailClient` into the runtime `JobWorker` via `.with_lightsail(...)` so asynchronous lifecycle, creation, and cloud reconciliation jobs execute against real AWS Lightsail endpoints.
- **AWS SDK Error Diagnostics & Firewall Transition Fallback**: Extracted real AWS service error messages (`err.message()`) and classified state/conflict (`OperationFailureException`, `InvalidResourceState`, `Conflict`, `AlreadyExists`, `ResourceInUse` -> `ResourceConflict`) and input/setup errors (`InvalidInput`, `AccountSetupInProgress`, `RegionSetupInProgress` -> `ValidationError`); `get_instance_firewall` gracefully falls back to cached rules (`stale_instance_transition`) while an instance is transitioning.
- **Real Lightsail UUID ARN & Untaggable StaticIp IAM Templates**: Updated `compute-create.json`, `compute-lifecycle.json`, and `compute-destroy-managed.json` to use account-scoped Lightsail UUID resource ARNs (`arn:aws:lightsail:*:${AWS_ACCOUNT_ID}:<Type>/*`) with `aws:ResourceTag/ManagedBy=CloudPilot`, separated untaggable `StaticIp` bind/unbind/release statements, and updated `StaticPolicyAnalyzer` and setup guidance accordingly.
- **Preflight Missing Quota Blocker & Localized Labels**: `preview_create` now explicitly emits `no_user_quota_configured` when a user has no quota policy configured, and `InstanceCreateView` maps all preflight blocker codes to clear localized Chinese guidance with field focus jump support.
- **SSH Blueprint Username Inference & KeyPairName Persistence**: Added `infer_linux_ssh_username` across AWS Lightsail Linux blueprints (`ec2-user`, `admin`, `centos`, `ubuntu`, `bitnami`), persisted `KeyPairName` and `ssh_key_id` across creation plans, job inputs, and inventory sync (`inst.ssh_key_name()`), and supported `KeyPairName`/`key_pair_name` lookup in `D02Repo`.
- **Creation Batch Polling & Localized Job Action Labels**: `InstanceCreateView` polls `getJob` for instance creation responses whose `status_url` targets `/api/v1/instances/batches/...` while preserving `getBatch` for lifecycle batches (`/api/v1/batches/...`); `InstanceDetailView` localizes all snake_case and dotted job action types.
- **Console UI & Asset Polish**: Added an inline SVG data-URI favicon in `web/index.html`, defined `.cp-mobile-card-row` flex layout globally for desktop and mobile card rows in `web/src/styles/base.css`, and added `pointer-events: none` to the custom toggle track in `UserDetailView.vue` to prevent switch click-through interception.
- **P0 Single-DSN PG17 Forced RLS Role Drop**: Updated `begin_rls_tx` (`crates/cp-db/src/db.rs`) to atomically drop superuser/`BYPASSRLS` connections via `set_config('role', <cp_app|cp_scanner|cp_system>, true)` inside the same transaction-local `set_config` statement, ensuring single-DSN Docker Compose deployments strictly enforce PostgreSQL 17 Forced RLS (verified by `ops_single_dsn_superuser_enforces_forced_rls`).
- **Synchronous `ResourceConflict` Permanent Fail & Transitional State Reconciliation**: Updated `classify_error` (`crates/cp-jobs/src/jobs/retry.rs`) so deterministic `ResourceConflict`, `QuotaExceeded`, and `NotBootstrapped` errors return `ErrorDisposition::PermanentFail` rather than escalating into `unknown_outcome` locks, and updated read-only reconciliation (`crates/cp-jobs/src/jobs/reconcile.rs`) to return `ConfirmedNotApplied` for `start`/`start_instance` while `Stopping` (and `stop`/`stop_instance` while `Pending`/`Rebooting`) when no matching operation was applied.

#### CI & Verification
- **Layered GitHub Actions CI Pipeline**: Refactored `.github/workflows/ci.yml` into 6 parallel layered jobs (`lint-and-unit`, `web`, `rust-integration-core`, `rust-integration-domain`, `acceptance-backend`, `e2e-perf-packaging`) covering every workspace crate and all 72 integration/acceptance test targets (`B01`–`B12`, `C01`–`C13`, `D01`–`D36`, `E01`–`E11`), with `web/dist` artifact handoff, QEMU + Docker Buildx multi-arch support (`linux/amd64` + `linux/arm64`), and dynamic Chromium binary discovery (`CP_CHROMIUM_BIN` fallback in `E09`).

### [v0.2.0] - 2026-04-12

#### Highlights
- **Complete Frontend Visual & Interaction Redesign**: Rebuilt all 55 business views across 6 domains (`console`, `compute`, `access`, `traffic`, `automation`, `integrations`), shared app shell, overlays, and responsive layouts from mobile (`320px`) to ultrawide (`1851px+`) + `200%` zoom with zero horizontal overflow.
- **Unified Design System**: Glacier canvas (`#EDF4F9`), fixed collapsible white sidebar (`264px` / `72px`), emerald brand identity (`BrandMark`), WCAG 2.1 AA typography and contrast tokens, and lazy-loaded ECharts 5 (`TrafficTrendChart`, `RegionDonutChart`, `CostBarChart`).
- **Performance & Quality**:
  - Initial entry JS bundle gzipped at **`61.59 KiB`** (well below the `250 KiB` budget); ECharts split into an async chunk.
  - Cold-cache `/overview` median LCP measured at **`344 ms`** (budget `<= 2500 ms`).
  - Frontend test suite expanded to **25 test files / 146 passing tests**; full Rust static contract suites (`C10`, `D23`–`D27`, `D35`), `C13` full-stack E2E, `E07` browser acceptance, `E09` LCP benchmark, and `CF-01` compliance audit passing.
- **Security & UX Hardening**:
  - Immediate credential wipe on `ReauthPromptModal` close/cancel/unmount and PEM wipe on `SshKeysView` unmount.
  - Role-downgrade state wipes in `SystemInfoView` and `ApiTokensView`.
  - Strict cross-module parity across `unmonitor` vs `destroy`, protection locks, stale batch preview detection, and mobile accessibility touch targets (`>= 44×44px`).
- **Multi-Arch Container Release**:
  - `ghcr.io/ksahdsambn/cloudpilot:v0.2.0` (`linux/amd64`, `linux/arm64`)
  - Digest: `sha256:7bc336798514364e52ff970b503aab9f9e03240421e28445217ecb1439d88a49`

### [v0.1.1] - 2026-04-11

- Fixed TOTP QR matrix encoding for version `>= 7` payloads.
- Eliminated spurious unauthenticated `401` banner on the login screen before sign-in.
- Fixed WebAuthn Passkey challenge options unwrapping for smoother passwordless authentication.

### [v0.1.0] - 2026-04-10

- Initial full-stack native Rust + Vue 3 + PostgreSQL 17 release of CloudPilot:
  - 7-crate acyclic Rust workspace (`cp-core` to `cloudpilot`) with 12 embedded SQLx migrations and Forced RLS multi-tenant isolation.
  - Dual AWS credential modes (IAM Access Key & STS `AssumeRole` with `ExternalId`), multi-region Lightsail lifecycle management, 14-dimensional atomic quotas.
  - 3-tier traffic metering (300s paired buckets, anti-double-halving for 6 half-allowance regions), circuit-breaker lock, and multi-gate safe auto-destroy countdown.
  - 5 DNS/DDNS adapters (Cloudflare, Route 53, Alibaba Cloud DNS, Tencent Cloud DNSPod, Signed Webhook) and 5 notification channels (Telegram, Bark, Email SMTP, Discord, Signed Webhook) with SSRF guard.
  - Cost Explorer, AWS Credits (no zero-filling on missing permission), AWS & panel budgets, append-only masked audit logs, and encrypted `.cpbak` backup/restore.

---

<a id="简体中文"></a>

## 简体中文

### [v0.2.1] - 2026-04-13

#### 实网 AWS 与运行时修复
- **冷启动自动迁移**：`AppRuntime::connect` 与 `connect_with_retry` 在连接空库或未就绪库时自动执行内嵌 SQLx 迁移（支持 `CP_MIGRATOR_DATABASE_URL` 独立迁移连接），并新增 `ops_cold_start_auto_migrates_empty_db` 验收测试。
- **后台 JobWorker 注入 LightsailClient**：运行时 `JobWorker` 显式装配 `.with_lightsail(...)`，修复异步创建与生命周期作业缺少 Lightsail 客户端的问题。
- **AWS SDK 错误语义提取与防火墙过渡态兜底**：在 Lightsail / ServiceQuotas 适配器中提取真实 AWS `err.message()`，准确区分状态冲突（`OperationFailureException` / `InvalidResourceState` 等 -> `ResourceConflict`）与参数/初始化错误（`InvalidInput` / `AccountSetupInProgress` 等 -> `ValidationError`）；实例处于状态切换期时，防火墙查询优雅降级返回缓存规则（`stale_instance_transition`）。
- **适配真实 Lightsail UUID ARN 与不可打标 StaticIp 的 IAM 模板**：更新 `compute-create.json`、`compute-lifecycle.json` 与 `compute-destroy-managed.json` 为账号作用域 UUID 资源 ARN（`arn:aws:lightsail:*:${AWS_ACCOUNT_ID}:<Type>/*`）叠加 `aws:ResourceTag/ManagedBy=CloudPilot` 条件，拆出不可打标的 `StaticIp` 绑定/解绑/释放语句，并同步更新 `StaticPolicyAnalyzer` 与权限引导说明。
- **创建预检缺失配额阻断与中文化提示**：`preview_create` 在用户未配置配额策略时显式返回 `no_user_quota_configured` 阻断项，前端 `InstanceCreateView` 为全部预检阻断码提供清晰中文说明与表单字段定位跳转。
- **Linux SSH 镜像用户名推断与 KeyPairName 持久化**：新增 `infer_linux_ssh_username` 覆盖各类 Lightsail Linux 蓝图（`ec2-user`、`admin`、`centos`、`ubuntu`、`bitnami`），并在创建计划、作业入参、库存同步（`inst.ssh_key_name()`）与 `D02Repo` 详情查询中完整持久化并读取 `KeyPairName` / `ssh_key_id`。
- **创建批次作业轮询与作业动作标签本地化**：`InstanceCreateView` 针对 `/api/v1/instances/batches/...` 创建响应改为轮询 `getJob`（保留 `/api/v1/batches/...` 生命周期批次的 `getBatch` 轮询）；`InstanceDetailView` 补全全部下划线与点分格式作业类型的中文动作标签。
- **控制台细节与样式修复**：`web/index.html` 内联 SVG Data-URI 图标消除默认 favicon 404；`web/src/styles/base.css` 全局补充 `.cp-mobile-card-row` 桌面端与移动端一致的 Flex 排版；`UserDetailView.vue` 为开关轨道添加 `pointer-events: none` 修复开关点击穿透拦截问题。
- **P0 单 DSN 超级用户连接强制降权以执行 PG17 Forced RLS**：更新 `begin_rls_tx`（`crates/cp-db/src/db.rs`），当连接角色具备 `rolsuper` 或 `rolbypassrls`（如默认 Docker Compose 单 DSN）时，在单条 `set_config` SQL 中原子降权至事务级 `cp_app` / `cp_scanner` / `cp_system`，杜绝超级用户绕过 PostgreSQL 17 强制 RLS，并新增 `ops_single_dsn_superuser_enforces_forced_rls` 回归测试。
- **同步 `ResourceConflict` 直接终态失败与过渡态对账修复**：更新 `classify_error`（`crates/cp-jobs/src/jobs/retry.rs`），使确定的 `ResourceConflict`、`QuotaExceeded`、`NotBootstrapped` 错误直接归类为 `PermanentFail` 而不再误触发 `unknown_outcome` 实例锁；同时更新只读对账逻辑（`crates/cp-jobs/src/jobs/reconcile.rs`），在实例处于 `Stopping` 且无开机操作时对 `start`/`start_instance` 返回 `ConfirmedNotApplied`（对称处理 `stop`/`stop_instance` 遇 `Pending`/`Rebooting`）。

#### CI 与工程质量
- **GitHub Actions 分层并行流水线重构**：将 `.github/workflows/ci.yml` 重构为 6 个并行分层作业（`lint-and-unit`、`web`、`rust-integration-core`、`rust-integration-domain`、`acceptance-backend`、`e2e-perf-packaging`），100% 覆盖全部 crate 与 72 个集成/验收测试目标（`B01`–`B12`、`C01`–`C13`、`D01`–`D36`、`E01`–`E11`），打通 `web/dist` 构建产物传递、QEMU + Docker Buildx 双架构（`linux/amd64` + `linux/arm64`）以及 `ubuntu-latest` 无头 Chromium 自动探测（含 `E09` `CP_CHROMIUM_BIN` 回退）。

### [v0.2.0] - 2026-04-12

#### 核心亮点
- **前端视觉与交互全面改版**：覆盖全部 6 大业务域（`console`、`compute`、`access`、`traffic`、`automation`、`integrations`）共 55 个业务视图、公共外壳、弹层与全响应式断点（`320px` 移动端至 `1851px+` 超宽屏及 `200%` 缩放全零横向溢出）。
- **统一视觉设计系统**：浅灰蓝画布（`#EDF4F9`）、可折叠白色固定侧栏（`264px` / `72px`）、翠绿折翼品牌标识（`BrandMark`）、WCAG 2.1 AA 对比度与排版体系，以及按需异步分包的 ECharts 5 图表组件。
- **性能与工程质量**：
  - 首屏核心 JS 压缩体积仅 **`61.59 KiB`**（远低于 `250 KiB` 红线），ECharts 独立按需异步加载。
  - 冷缓存登录后 `/overview` 5 次 LCP 中位数仅 **`344 ms`**（门槛 `<= 2500 ms`）。
  - 前端测试扩展至 **25 份测试套件 / 146 项用例全绿**；Rust 静态契约（`C10`、`D23`–`D27`、`D35`）、`C13` 全栈 E2E、`E07` 浏览器验收、`E09` 性能基准及 `CF-01` 合规审计全部通过。
- **安全与交互加固**：
  - 重认证弹窗关闭/取消/卸载即刻清除凭据，`SshKeysView` 卸载自动清除 PEM 敏感内容。
  - `SystemInfoView` 与 `ApiTokensView` 角色降级即刻清空管理员状态与密钥。
  - 严格贯彻「移除监控」与「销毁实例」隔离、批量预览失效提示与移动端 `>= 44×44px` 触控热区。
- **双架构镜像发布**：
  - `ghcr.io/ksahdsambn/cloudpilot:v0.2.0`（`linux/amd64`、`linux/arm64`）
  - 不可变摘要：`sha256:7bc336798514364e52ff970b503aab9f9e03240421e28445217ecb1439d88a49`

### [v0.1.1] - 2026-04-11

- 修复 TOTP 二维码在 Version `>= 7` 载荷下的编码问题。
- 修复未登录访问登录页时误显 `401` 错误横幅的问题。
- 修复 WebAuthn Passkey 挑战参数解包逻辑，提升无密码登录稳定性。

### [v0.1.0] - 2026-04-10

- CloudPilot 首个全栈原生 Rust + Vue 3 + PostgreSQL 17 正式版本：
  - 7 模块无环 Rust 工作区、12 份内嵌 SQLx 迁移与 PostgreSQL 17 强制 RLS 多租户隔离。
  - AWS 双凭据模式（Access Key 与 STS `AssumeRole` + `ExternalId`）、多区域 Lightsail 全生命周期管理、14 维原子并发配额。
  - 三级流量账本（300 秒配对桶与 6 个半额度区域防重复折半）、强制熔断锁与多层门禁自动销毁倒计时。
  - 5 种 DNS/DDNS 适配器（Cloudflare、Route 53、阿里云 DNS、腾讯云 DNSPod、自定义签名 Webhook）与 5 种通知渠道（Telegram、Bark、Email SMTP、Discord、自定义签名 Webhook）及出站 SSRF 防护。
  - Cost Explorer 费用趋势、AWS Credits 诚实降级（无权限绝不填零）、AWS 与面板预算、只追加脱敏审计日志及加密 `.cpbak` 备份恢复。
