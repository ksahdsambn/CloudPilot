# CloudPilot 发布文档总览与交付核对清单（QA-01 / OPS-01）

CloudPilot 是基于原生 Rust（`axum` + `tokio` + `sqlx`）与 Vue 3 / TypeScript 构建的多租户 AWS Lightsail 控制平面，以双常驻服务（`cloudpilot` + PostgreSQL 17）通过 Docker Compose 独立运行。

本目录为阶段 E（任务 `E12`）交付的正式发布手册集合，所有命令、环境变量、HTTP 路由、请求头、错误码、IAM 策略、区域列表与安全门禁均已对照当前仓库源码逐项核验。

---

## 1. 发布文档导航

| 文档 | 目标受众 | 核心覆盖范围 |
| --- | --- | --- |
| [管理员手册 (`admin-guide.md`)](./admin-guide.md) | 平台超级管理员 (`super_admin`) | 首次冷启动引导 (`cloudpilot admin bootstrap` 15 分钟单次令牌)、强制 MFA（TOTP / Passkey / 恢复码）、RBAC 三角色（`super_admin` / `member` / `readonly`）、24 小时邀请、AWS Access Key 与 IAM Role + STS AssumeRole（External ID）、共享模式 B 账号授权、14 维用户配额与并发预留、主密钥/备份密钥保管与版本化轮换、审计日志导出与保留期 |
| [用户操作手册 (`user-guide.md`)](./user-guide.md) | 普通成员 (`member`) 与只读用户 (`readonly`) | 实例创建/批量/模板/快照/防火墙/SSH/RDP/静态 IP/IPv6/动态 IPv4 轮换、三级流量账本（实例 300s 桶 / 用户账本 / 账号-区域-等效规格共享池）与 6 个半额度区域防重复折半不变量、熔断锁与自动销毁安全门禁（3 次连续完整采样 + 预告受理门禁 + 可取消/延长倒计时 + 维护锁 + `unmonitor` 与 `destroy` 语义隔离）、IANA 时区排程与 DST 处理、5 种 DNS 适配器、5 种通知渠道与免打扰时段 |
| [开放 API 与最小 IAM 策略手册 (`api-and-iam-guide.md`)](./api-and-iam-guide.md) | 集成开发者、CI/CD 运维、AWS IAM 管理员 | `/api/v1/*` REST 与 `/api/v1/events/stream` SSE 规范、Cookie+CSRF 与 Bearer API 令牌（作用域/TTL/撤销/轮换/限流）、`Idempotency-Key` 24 小时幂等、5 分钟重认证与 `X-Confirmation-Token` 规范化 `params_digest`、统一错误包与速率限制、可部署的最小权限 AWS IAM JSON 策略模板与 `DeleteInstance`/`auto_destroy` 安全警告 |
| [部署、升级、回退与灾难恢复手册 (`operations-upgrade-recovery.md`)](./operations-upgrade-recovery.md) | SRE / 运维工程师 | `deploy/README.md` + `compose.yaml` + `deploy/compose.external-db.yaml` + Caddy/Nginx TLS + systemd 托管、本机 `localhost` 与正式域名（WebAuthn RP/Origin/Cookie 安全）双登录路径、双架构（`linux/amd64`, `linux/arm64`）镜像构建与 SPDX SBOM、一条命令滚动升级、不兼容迁移时的库与镜像匹配回退（`OPS-01`）、加密备份与干净主机隔离恢复演练（`OPS-02`，`RPO <= 24h`, `RTO <= 60m`）、恢复后全量会话/令牌吊销与未知任务对账、`/healthz` / `/readyz` / `/metrics` |
| [费用、配额降级与风险披露 (`cost-and-risk-disclosures.md`)](./cost-and-risk-disclosures.md) | 所有管理员与租户用户 | AWS Lightsail 关机仍计费警告、闲置未绑定静态 IP 与快照/磁盘持续计费、Cost Explorer (`ce:GetCostAndUsage` / `ce:GetCostForecast`) 按次查询计费（`$0.01`/页）与 24–48 小时账单延迟披露（严禁据此触发自动销毁）、`billing:GetCredits` `AccessDeniedException` 优雅降级、Service Quotas 未知态披露与静态套餐表降级说明、第 16 节唯一延期范围（多云扩展边界） |

### 仓库级配套参考文件

- 部署配置样例与引导脚本：`compose.yaml`、`.env.example`、`Dockerfile`、`scripts/init-secrets`、`scripts/verify`、`deploy/README.md`、`deploy/Caddyfile.example`、`deploy/nginx.conf.example`、`deploy/compose.external-db.yaml`、`deploy/systemd/cloudpilot-soak.service.example`
- HTTP 冻结契约：`design/http/openapi.yaml`、`design/http/README.md`、`design/http/ui-matrix.md`
- AWS IAM 策略模板：`design/aws/iam_policies/*.json`
- 上游追溯与许可证合规：`LICENSE`、`NOTICE`、`THIRD_PARTY_LICENSES`、`docs/upstream/cleanup_and_license.md`、`docs/upstream/source_mapping.md`、`docs/upstream/cloudfuse_MIT_LICENSE.txt`、`compliance/audit_deps.py`

---

## 2. 需求矩阵全覆盖清单（27 组需求与 173 项原子条款）

依据 `REQUIREMENTS.md` 与 `acceptance/requirements.json`（共 27 个需求组、173 条原子验收条款），下表汇总每组核验焦点与对应说明文档：

| 组别 | 需求主题 | 核心验收焦点 | 关联文档 |
| --- | --- | --- | --- |
| `CF-01` | 上游源码复用与清理 | 追溯 `imengying/CloudFuse @ 3f2c97d1385a3899900b094575c923213d20c66e`，保留 Apache-2.0 与 MIT 双许可；清除 Workers/D1/Queues/Turnstile/闲置 SDK，关闭 Cloudflare DNS 仍完整运行 | `docs/upstream/*`、`operations-upgrade-recovery.md` |
| `RT-01` | Rust 原生架构与数据一致性 | PostgreSQL 17 + SQLx 迁移 `0001..0012`、最小权限数据库角色、连接池卫生、租约恢复与事务一致性 | `operations-upgrade-recovery.md` |
| `ID-01` | 面板用户生命周期与认证 | 15 分钟单次 CLI 引导令牌、24 小时邀请、15 分钟密码重置、Argon2id、超级管理员强制 MFA（TOTP/Passkey/恢复码）、Cookie+CSRF | `admin-guide.md` |
| `ID-02` | 权限模型与共享模式 B | 三角色 RBAC（`super_admin` / `member` / `readonly`）、PostgreSQL 强制 RLS、跨租户统一 `404`、资源转移、撤权拦截排队任务 | `admin-guide.md`、`api-and-iam-guide.md` |
| `ID-03` | 14 维用户配额与并发预留 | 14 维硬上限、原子配额预留（20 路并发争抢 1 名额至多成功 1 次）、UTC 日/月重置、币种分列预算 | `admin-guide.md` |
| `AWS-01` | 云账号双模式凭据与 IAM 探测 | Access Key 与 IAM Role + STS AssumeRole (`ExternalId`)、9 维能力矩阵探测、会话缓存与预过期刷新、轮换与停用 | `admin-guide.md`、`api-and-iam-guide.md` |
| `AWS-02` | 多区域发现、配额与认领 | 多区域分页、失败区域保留历史、30 分钟增量同步 / 6 小时全量核验、未分配资源认领、外部标签不篡改归属 | `admin-guide.md`、`cost-and-risk-disclosures.md` |
| `VM-01` | 实例创建、批量与模板 | 套餐/镜像目录、费用预览、单台与批量创建、部分失败恢复、模板版本化与克隆、强制个人 SSH 公钥 | `user-guide.md` |
| `VM-02` | 实例操作与批量控制 | 列表/详情筛选、单台与批量启停/重启/刷新、越权目标整批拒绝、任务进度、取消与仅重试失败项 | `user-guide.md` |
| `VM-03` | 安全销毁与移除监控分离 | `unmonitor` 与 `destroy` 严格分离、保护锁、ARN/代次核验、销毁前快照、墓碑记录、关联资源清理与失败重试 | `user-guide.md`、`api-and-iam-guide.md` |
| `VM-04` | 配套网络与存储资源 | SSH 密钥一次性下载私钥、RDP 密码显式揭示、防火墙与模板、快照与策略恢复、磁盘挂载、静态 IP 绑定与迁移 | `user-guide.md` |
| `NET-01` | 流量采集与区域额度解析 | 300s 进出配对桶、日/小时重叠去重、UTC 账期、6 个半额度区域防重复折半、缺失样本不归零 | `user-guide.md` |
| `NET-02` | 三级账本与共享池对账 | 实例 / 用户 / 账号-区域-等效规格共享池三级账本、双栈规格合并（`_ipv6_` 归一化）、删除重建不丢失用量、完整度分类 | `user-guide.md` |
| `NET-03` | 多级流量策略、熔断与自动销毁 | 升序多级规则、熔断锁强制关机与拦截全部开机路径、跨月受控开机（15 分钟监控）、连续 3 次采样 + 预告回执 + 可取消 30 分钟倒计时 | `user-guide.md` |
| `JOB-01` | 持久化任务队列与崩溃恢复 | PostgreSQL `FOR UPDATE SKIP LOCKED`、租约心跳与过期接管、互斥锁按实例/代次隔离、`unconfirmed` 人工核验不重放云端副作用 | `operations-upgrade-recovery.md` |
| `JOB-02` | 定时排程与到期管理 | 5 段 Cron、IANA 时区、DST 跳变跳过/回拨仅执行 1 次、600s 错失窗口合并、到期销毁错过窗口转人工核验 | `user-guide.md` |
| `JOB-03` | 手动与自动换 IP | 仅运行中动态 IPv4 可轮换、静态 IP 与 IPv6-only 拒绝停机、至多 1 轮 Stop+Start、崩溃不重复停机、联动 DNS | `user-guide.md` |
| `DNS-01` | 5 种 DNS 适配器与 DDNS | Cloudflare / Route 53 / 阿里云 DNS / 腾讯云 DNSPod / 自定义 DNS Webhook、双栈收敛、冲突差异检测与撤回 | `user-guide.md`、`api-and-iam-guide.md` |
| `COST-01` | 费用、赠金与预算 | Cost Explorer 成本/预测、`billing:GetCredits`、AWS Budgets、面板预算、延迟账单与无权限状态明示、禁止据此销毁 | `cost-and-risk-disclosures.md`、`api-and-iam-guide.md` |
| `MSG-01` | 5 渠道通知中心与安全出站 | Telegram / Bark / Email / Discord / 自定义 Webhook、事务发件箱、免打扰时段与紧急例外、SSRF 出站 IP/重定向校验 | `user-guide.md`、`operations-upgrade-recovery.md` |
| `UI-01` | 中文响应式管理面板 | 11 个导航分区、OpenAPI 静态生成客户端、桌面/移动端可达、键盘焦点与无障碍、错误与禁用原因明示 | `user-guide.md`、`design/http/ui-matrix.md` |
| `API-01` | 开放 HTTP + SSE 接口 | `/api/v1/*` 与 OpenAPI 3.1.0、API 令牌范围与限流、24h `Idempotency-Key`、5m 重认证 + `X-Confirmation-Token`、统一错误体 | `api-and-iam-guide.md` |
| `LOG-01` | 审计追踪与脱敏导出 | 只追加操作审计、云 API / 登录 / 系统日志、AWS Request ID 关联、RLS 隔离与导出、严格秘密脱敏 | `admin-guide.md` |
| `OPS-01` | 容器化构建、部署、升级与回退 | 非 root 多阶段镜像（`amd64`/`arm64`）、`init-secrets` 幂等、本地与 HTTPS 路径、一条命令升级、库+镜像匹配回退 | `operations-upgrade-recovery.md` |
| `OPS-02` | 加密备份、隔离恢复与可观测性 | 每日加密 `.cpbak` 备份（>=7 份）、`RPO <= 24h` / `RTO <= 60m`、恢复后全量吊销与对账暂停、`/healthz`/`/readyz`/`/metrics` | `operations-upgrade-recovery.md` |
| `PERF-01` | 性能基线与 24h 长稳约束 | 4 vCPU / 8 GiB 约束下 200 RPS 读 / 10 RPS 动作入队、1,000 台 <= 240s 采集、24 小时无重启长稳、首屏 JS <= 250 KiB | `operations-upgrade-recovery.md` |
| `QA-01` | 统一验收与发布门禁 | `./scripts/verify` 六子命令、覆盖率与证据清单校验、云端资源零遗留清理、第 16 节多云边界核对 | 本文档第 3–5 节 |

---

## 3. 六条跨模块端到端闭环（`REQUIREMENTS.md` §15）

发布验收必须打通以下 6 条跨模块闭环（每步同时验证浏览器、开放 API、数据库、云调用、通知与审计）：

1. **闭环 1（身份 + 双凭据 + 共享模式 B 隔离）**：管理员首次引导并强制启用 MFA → 分别接入 Access Key 与 AssumeRole 凭据 → 同一云账号授权用户 A 与 B → A/B 用相同显示名称创建实例 → 验证 A 从列表/详情/API/SSE/导出均无法读取 B 对象（统一返回 `404`）→ 撤销 A 授权并拦截排队任务 → B 保持正常 → 管理员清理。
2. **闭环 2（单实例全生命周期 + 换 IP + DNS + 独立隔离）**：共享账号下两台实例配置不同域名、策略与通知渠道 → 用户 A 自助启停、重启、换 IP 与双栈 DNS 同步 → 注入 DNS 单侧失败并独立重试恢复 → 验证用户 B 的 DNS 记录与通知完全隔离；同步覆盖 `readonly` 只读限制、子域名授权边界与防火墙模板。
3. **闭环 3（流量计量 + 熔断锁 + 自动销毁安全门禁）**：采集入出 300s 流量桶 → 注入重复与缺失样本 → 触发预警与熔断强制关机 → 验证定时/API/批量/换 IP 启动路径全部服从熔断锁 → 验证 UTC 跨月与无新样本时的受控开机恢复；另设实例验证连续 3 次完整采样、预告受理回执、取消与提交竞争、快照失败、同名替换与真实销毁（无提前/重复销毁）。
4. **闭环 4（定时排程 + 到期延期/保护/DST + 预告失败阻断）**：定时销毁实例在倒计时期间依次验证延期、撤权、启用保护锁与跨月切换 → 确认纯到期规则不受流量账期影响 → 覆盖关机后延迟销毁的证据充分/不足分支 → 验证所有通知渠道均失败时绝对阻断自动销毁。
5. **闭环 5（故障注入 + 崩溃恢复 + 加密备份恢复防重放）**：在创建、换 IP、销毁与通知的关键阶段断开云端/断库/强杀执行器，以及在空环境恢复旧加密备份 → 核对配额预留归还、租约收敛、未知结果对账、已撤销授权不可复活及失效旧任务零自动重放。
6. **闭环 6（全量 DNS/通知适配器 + 费用/Credits/预算对账）**：Cloudflare、Route 53、阿里云 DNS、腾讯云 DNSPod、自定义 DNS Webhook 逐一在独立测试区域完成读写与撤回；Telegram、Bark、Email、Discord、自定义 Webhook 逐渠道实测接收端；核对 Cost Explorer、AWS Budgets 与 `billing:GetCredits`（含正常余额、空结果、以及 `AccessDeniedException` 显式未授权状态）。

---

## 4. 阶段 A–G 发布门禁与验收命令总览

依据 `IMPLEMENTATION_PLAN.md`，CloudPilot 交付经过 7 个不可跳过的阶段关卡：

| 关卡 | 阶段 | 放行核心判据 |
| --- | --- | --- |
| `GA` | 阶段 A（需求拆解与契约冻结） | 27 组需求拆解至 `acceptance/requirements.json`，上游映射 `docs/upstream/*`、PostgreSQL DDL 迁移、OpenAPI 3.1.0 (`design/http/openapi.yaml`)、状态机与测试向量全部冻结 |
| `GB` | 阶段 B（原生底座与合规底座） | 空库与重复迁移通过、RLS 连接复用零泄漏、`scripts/init-secrets` 与 `scripts/verify`（LF + `0755`）就绪、合规审计脚本与基础 CI 通过 |
| `GC` | 阶段 C（身份、账号、任务、审计） | 引导登录、Access Key / AssumeRole 发现、A/B 授权撤权、C12 统一命令总线收口所有写路径、无模拟夹具残留 |
| `GD` | 阶段 D（业务模块与联调接线） | Lightsail 全部能力、三级流量、熔断倒计时、5 种 DNS 与 5 种通知适配器、费用中心与前端无夹具生产构建联调通过 |
| `GE` | 阶段 E（独立联调、运维演练与候选冻结） | `cargo fmt --check`、全目标 `clippy -D warnings`、锁定依赖测试与发布构建、前端测试、依赖许可与漏洞审计、`./scripts/verify local` 全绿、双架构镜像与 SBOM 冻结，**本套发布文档 (`E12`) 交付核对完成** |
| `GF` | 阶段 F（同候选并行真实验收与清理） | 基于同一冻结候选执行 `./scripts/verify live`、AMD64/ARM64 `./scripts/verify operations`、`./scripts/verify performance`（含 24h 长稳）、空环境恢复演练，且无条件完成 `./scripts/verify cleanup` |
| `GG` | 阶段 G（证据复核与正式发布） | 27 组 100% 通过、6 条闭环全部通过、无遗留缺陷与未清理云端计费资源、`./scripts/verify release` 返回 `0`、双架构镜像签名与摘要核验完成 |

### 发布核验常用命令（仓库根目录执行）

```sh
# 1. 合规、许可、依赖树、秘密扫描与 Docker 交付审计（CF-01 / B12）
python3 compliance/audit_deps.py --require-docker

# 2. Compose 配置静态校验
docker compose config --quiet

# 3. 统一验收入口（由 scripts/verify 调用 cp-verify）
./scripts/verify local        # 干净检出本地全量集成与故障注入验收
./scripts/verify live         # 受控真实 AWS/DNS/通知联调（需测试白名单凭据）
./scripts/verify operations   # 干净部署、升级、回退与备份恢复矩阵
./scripts/verify performance  # 性能门槛与 24h 长稳压测（预压测使用 --mode smoke）
./scripts/verify cleanup      # 无条件逐区清点并清理测试云资源与复核延迟账单
./scripts/verify release      # 汇总证据清单并执行最终发布门禁判定
```
