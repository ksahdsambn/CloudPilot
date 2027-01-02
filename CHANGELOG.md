# Changelog / 更新日志

[English](#english) · [简体中文](#简体中文)

All notable changes to **CloudPilot** are documented in this file.

---

<a id="english"></a>

## English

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
